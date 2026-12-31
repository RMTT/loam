use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use loam_core::codec::decode_parents;
use loam_core::{Cid, EventBlock, Hlc, MstKey};
use rusqlite::Connection;

use super::{ProjectedEventBlock, ReactorStatus};
use crate::error::LoamError;
use crate::storage::{
    META_COMPACTED_ANCHORS, META_COMPACTED_FRONTIER, canonicalize_cids, load_compacted_cids,
    load_last_compacted_hlc, load_rejected_cids, load_unanchored_rejected_blocks,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuarantineReason {
    AtOrBelowHorizon,
    UnanchoredParent,
}

impl QuarantineReason {
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AtOrBelowHorizon => "stale_tentative_at_or_below_horizon",
            Self::UnanchoredParent => "unanchored_stale_parent",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct AdmittedBlock {
    pub(crate) block: EventBlock,
    pub(crate) projected_parents: Option<Vec<Cid>>,
    pub(crate) certified_anchors: Vec<Cid>,
}

impl AdmittedBlock {
    pub(crate) fn effective_parents(&self) -> &[Cid] {
        self.projected_parents
            .as_deref()
            .unwrap_or(&self.block.parents)
    }
}

#[derive(Debug, Default)]
pub(crate) struct ValidatedProjectedBatch {
    pub(crate) admitted: Vec<AdmittedBlock>,
    pub(crate) quarantined: Vec<(EventBlock, QuarantineReason)>,
    pub(crate) duplicates: usize,
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct ValidatedBatch {
    pub(crate) admitted: Vec<EventBlock>,
    pub(crate) quarantined: Vec<(EventBlock, QuarantineReason)>,
    pub(crate) duplicates: usize,
}

#[derive(Debug, Clone, Copy)]
struct PendingEntry {
    hlc_ts: Hlc,
    missing_parents: usize,
}

/// In-memory causal dependency index backing Loam's Pipelined Causal Reactor.
///
/// Tracks `MaterializedSet`, `PendingPool`, `MissingCounter`, `ReverseListeners`, and
/// topologically ordered `ReadyQueue` (`(hlc_ts, cid)`), rehydrated from `_loam_history_log` on
/// database open.
// TODO: Replace full in-memory `known_hlcs`, `materialized`, and `rejected_cids` maps with a
// fixed-size LRU cache backed by SQLite PK lookups against `_loam_history_log(cid)` and
// `_loam_rejected_log(cid)` (every caller only does point lookups by `Cid` while holding
// `&Connection`). Keep only `anchored`, `pending_pool`, `reverse_listeners`, and `ready_queue`
// in RAM, drop the full `_loam_history_log` scan in `ReactorState::load` (using
// `idx_loam_history_pending` for `is_materialized = 0`), and return `Vec<(Hlc, Cid)>` from
// `plan_batch` so `commit_materialized_batch` avoids looking up `hlc_ts`.
#[derive(Debug, Default)]
pub(crate) struct ReactorState {
    materialized: HashSet<Cid>,
    anchored: HashSet<Cid>,
    rejected_cids: HashSet<Cid>,
    compacted_horizon: Option<Hlc>,
    known_hlcs: HashMap<Cid, Hlc>,
    pending_pool: HashMap<Cid, PendingEntry>,
    reverse_listeners: HashMap<Cid, Vec<Cid>>,
    ready_queue: BTreeSet<(Hlc, Cid)>,
    unanchored_rejected_waiters: HashMap<Cid, Vec<Cid>>,
    unanchored_rejected_missing: HashMap<Cid, (Hlc, HashSet<Cid>)>,
}

impl ReactorState {
    /// Rehydrates `MaterializedSet`, `PendingPool`, `ReverseListeners`, and `ReadyQueue` from
    /// persisted snapshot/compaction anchors, `_loam_rejected_log`, and `_loam_history_log`.
    pub(crate) fn load(conn: &Connection) -> Result<Self, LoamError> {
        let mut state = Self::default();

        let last_compacted = load_last_compacted_hlc(conn)?;
        if last_compacted > Hlc::ZERO {
            state.compacted_horizon = Some(last_compacted);
        }

        for cid in load_compacted_cids(conn, META_COMPACTED_FRONTIER)?
            .into_iter()
            .chain(load_compacted_cids(conn, META_COMPACTED_ANCHORS)?)
        {
            state.anchored.insert(cid);
            state.materialized.insert(cid);
        }

        for cid in load_rejected_cids(conn)? {
            state.rejected_cids.insert(cid);
        }

        {
            let mut stmt =
                conn.prepare("SELECT cid, hlc_ts, is_materialized FROM _loam_history_log")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (cid_bytes, hlc_bytes, is_mat) = row?;
                let cid = Cid::from_slice(&cid_bytes)?;
                let hlc_ts = Hlc::from_slice(&hlc_bytes)?;
                state.known_hlcs.insert(cid, hlc_ts);
                if is_mat != 0 {
                    state.materialized.insert(cid);
                }
            }
        }

        {
            let mut stmt = conn.prepare(
                "SELECT cid, COALESCE(projected_parents_blob, parents_blob), hlc_ts
                 FROM _loam_history_log
                 WHERE is_materialized = 0
                 ORDER BY hlc_ts ASC, cid ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            for row in rows {
                let (cid_bytes, parents_blob, hlc_bytes) = row?;
                let cid = Cid::from_slice(&cid_bytes)?;
                let parents = decode_parents(&parents_blob)?;
                let hlc_ts = Hlc::from_slice(&hlc_bytes)?;
                state.enqueue_unmaterialized(cid, hlc_ts, &parents);
            }
        }

        if let Some(horizon) = state.compacted_horizon {
            for block in load_unanchored_rejected_blocks(conn)? {
                if block.hlc_ts > horizon {
                    state.track_unanchored_rejected(&block);
                }
            }
        }

        Ok(state)
    }

    pub(crate) fn status(&self) -> ReactorStatus {
        ReactorStatus {
            ready: self.ready_queue.len(),
            pending: self.pending_pool.len(),
        }
    }

    pub(crate) fn known_hlcs(&self) -> &HashMap<Cid, Hlc> {
        &self.known_hlcs
    }

    pub(crate) fn is_pending(&self, cid: &Cid) -> bool {
        self.pending_pool.contains_key(cid)
    }

    pub(crate) fn is_known_or_compacted(&self, key: &MstKey) -> bool {
        self.known_hlcs.contains_key(&key.cid())
            || self.anchored.contains(&key.cid())
            || self.rejected_cids.contains(&key.cid())
            || self.compacted_horizon.is_some_and(|h| key.hlc_ts() <= h)
    }

    /// Simulates arrival of `newly_admitted` blocks and returns any quarantined `UnanchoredParent`
    /// block CIDs in `_loam_rejected_log` whose missing parents are now completely satisfied
    /// (including cascading chains among quarantined children) without mutating reactor state.
    pub(crate) fn collect_unblocked_rejected_cids(
        &self,
        newly_admitted: &[EventBlock],
    ) -> Vec<Cid> {
        if self.unanchored_rejected_missing.is_empty() {
            return Vec::new();
        }
        let mut queue: VecDeque<Cid> = VecDeque::new();
        let mut visited_parents: HashSet<Cid> = HashSet::new();
        let mut satisfied_children: HashSet<Cid> = HashSet::new();
        let mut cleared_counts: HashMap<Cid, usize> = HashMap::new();

        for (&child_cid, (child_hlc, missing)) in &self.unanchored_rejected_missing {
            if missing.is_empty()
                && self.compacted_horizon.is_none_or(|h| *child_hlc > h)
                && satisfied_children.insert(child_cid)
                && visited_parents.insert(child_cid)
            {
                queue.push_back(child_cid);
            }
        }

        for block in newly_admitted {
            if visited_parents.insert(block.cid) {
                queue.push_back(block.cid);
            }
        }

        while let Some(parent_cid) = queue.pop_front() {
            let Some(children) = self.unanchored_rejected_waiters.get(&parent_cid) else {
                continue;
            };
            for &child_cid in children {
                if satisfied_children.contains(&child_cid) {
                    continue;
                }
                let Some((child_hlc, missing)) = self.unanchored_rejected_missing.get(&child_cid)
                else {
                    continue;
                };
                if self.compacted_horizon.is_some_and(|h| *child_hlc <= h)
                    || !missing.contains(&parent_cid)
                {
                    continue;
                }
                let cleared = cleared_counts.entry(child_cid).or_insert(0);
                *cleared += 1;
                if *cleared == missing.len()
                    && satisfied_children.insert(child_cid)
                    && visited_parents.insert(child_cid)
                {
                    queue.push_back(child_cid);
                }
            }
        }

        satisfied_children.into_iter().collect()
    }

    pub(crate) fn filter_valid_readmitted(
        &self,
        mut candidates: Vec<EventBlock>,
        already_admitted: &[EventBlock],
    ) -> Vec<EventBlock> {
        candidates.sort_by_key(|b| (b.hlc_ts, b.cid));
        let already_admitted_hlcs: HashMap<Cid, Hlc> =
            already_admitted.iter().map(|b| (b.cid, b.hlc_ts)).collect();
        let mut accepted_hlcs: HashMap<Cid, Hlc> = HashMap::new();
        let mut out = Vec::new();

        for block in candidates {
            if block.verify().is_err()
                || self.known_hlcs.contains_key(&block.cid)
                || self.anchored.contains(&block.cid)
                || already_admitted_hlcs.contains_key(&block.cid)
                || accepted_hlcs.contains_key(&block.cid)
                || self.compacted_horizon.is_some_and(|h| block.hlc_ts <= h)
                || (!block.parents.is_empty() && block.hlc_ts == Hlc::ZERO)
            {
                continue;
            }

            let parents_ok = block.parents.iter().all(|&parent_cid| {
                if parent_cid == block.cid {
                    return false;
                }
                let known = self.materialized.contains(&parent_cid)
                    || self.known_hlcs.contains_key(&parent_cid)
                    || already_admitted_hlcs.contains_key(&parent_cid)
                    || accepted_hlcs.contains_key(&parent_cid);
                if !known {
                    return false;
                }
                if let Some(&parent_hlc) = self
                    .known_hlcs
                    .get(&parent_cid)
                    .or_else(|| already_admitted_hlcs.get(&parent_cid))
                    .or_else(|| accepted_hlcs.get(&parent_cid))
                    && parent_hlc >= block.hlc_ts
                {
                    return false;
                }
                true
            });

            if !parents_ok {
                continue;
            }

            if let Some(waiting_children) = self.reverse_listeners.get(&block.cid)
                && waiting_children.iter().any(|child_cid| {
                    self.pending_pool
                        .get(child_cid)
                        .is_some_and(|entry| block.hlc_ts >= entry.hlc_ts)
                })
            {
                continue;
            }

            accepted_hlcs.insert(block.cid, block.hlc_ts);
            out.push(block);
        }

        out
    }

    /// Returns the quarantine reason if an incoming block must be diverted into
    /// `_loam_rejected_log` rather than entering `_loam_history_log` / `PendingPool`.
    pub(crate) fn quarantine_reason_for_parents(
        &self,
        block_hlc: Hlc,
        dep_parents: &[Cid],
        is_stable: bool,
        admitted_in_batch: &HashSet<Cid>,
        certified_anchors: &HashSet<Cid>,
    ) -> Option<QuarantineReason> {
        if is_stable {
            return None;
        }
        let t_horizon = self.compacted_horizon?;
        if block_hlc <= t_horizon {
            return Some(QuarantineReason::AtOrBelowHorizon);
        }
        for &parent_cid in dep_parents {
            if !self.materialized.contains(&parent_cid)
                && !self.known_hlcs.contains_key(&parent_cid)
                && !admitted_in_batch.contains(&parent_cid)
                && !certified_anchors.contains(&parent_cid)
            {
                return Some(QuarantineReason::UnanchoredParent);
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn quarantine_reason(
        &self,
        block: &EventBlock,
        is_stable: bool,
        admitted_in_batch: &HashSet<Cid>,
    ) -> Option<QuarantineReason> {
        let empty = HashSet::new();
        self.quarantine_reason_for_parents(
            block.hlc_ts,
            &block.parents,
            is_stable,
            admitted_in_batch,
            &empty,
        )
    }

    /// Verifies CID, projection integrity, and strict causal clock monotonicity
    /// (`parent.hlc_ts < child.hlc_ts`) for an incoming batch of [`ProjectedEventBlock`]s,
    /// returning deduplicated admitted blocks, quarantined stale tentative blocks, and duplicate
    /// count without mutating reactor state.
    pub(crate) fn validate_and_filter_projected_batch(
        &self,
        blocks: Vec<ProjectedEventBlock>,
    ) -> Result<ValidatedProjectedBatch, LoamError> {
        struct PreparedBlock {
            block: EventBlock,
            projected_parents: Option<Vec<Cid>>,
            compacted_anchors: Vec<Cid>,
        }

        let mut unique_new: Vec<PreparedBlock> = Vec::with_capacity(blocks.len());
        let mut batch_hlcs: HashMap<Cid, Hlc> = HashMap::new();
        let mut duplicates = 0usize;

        for item in blocks {
            item.block.verify()?;
            if self.known_hlcs.contains_key(&item.block.cid)
                || self.anchored.contains(&item.block.cid)
                || batch_hlcs.contains_key(&item.block.cid)
            {
                duplicates += 1;
                continue;
            }
            let projected_parents = item.projected_parents.map(|raw| {
                let canon = canonicalize_cids(&raw);
                if canon == item.block.parents {
                    None
                } else {
                    Some(canon)
                }
            });
            let projected_parents = projected_parents.flatten();
            let compacted_anchors = canonicalize_cids(&item.compacted_anchors);
            {
                let dep_parents = projected_parents.as_deref().unwrap_or(&item.block.parents);
                for &anchor_cid in &compacted_anchors {
                    if !dep_parents.contains(&anchor_cid) {
                        return Err(LoamError::CausalViolation(format!(
                            "EventBlock {} compacted_anchor {} is not present in effective parents",
                            item.block.cid, anchor_cid
                        )));
                    }
                }
            }
            if !compacted_anchors.is_empty() && self.compacted_horizon.is_none() {
                return Err(LoamError::CausalViolation(format!(
                    "EventBlock {} supplied compacted_anchors on an uncompacted replica",
                    item.block.cid
                )));
            }
            batch_hlcs.insert(item.block.cid, item.block.hlc_ts);
            unique_new.push(PreparedBlock {
                block: item.block,
                projected_parents,
                compacted_anchors,
            });
        }

        for item in &unique_new {
            let dep_parents = item
                .projected_parents
                .as_deref()
                .unwrap_or(&item.block.parents);
            if (!item.block.parents.is_empty() || !dep_parents.is_empty())
                && item.block.hlc_ts == Hlc::ZERO
            {
                return Err(LoamError::CausalViolation(format!(
                    "non-root EventBlock {} cannot have Hlc::ZERO",
                    item.block.cid
                )));
            }
            for &parent_cid in dep_parents.iter().chain(item.block.parents.iter()) {
                if parent_cid == item.block.cid {
                    return Err(LoamError::CausalViolation(format!(
                        "EventBlock {} references itself as a parent",
                        item.block.cid
                    )));
                }
                if let Some(&parent_hlc) = self
                    .known_hlcs
                    .get(&parent_cid)
                    .or_else(|| batch_hlcs.get(&parent_cid))
                    && parent_hlc >= item.block.hlc_ts
                {
                    return Err(LoamError::CausalViolation(format!(
                        "EventBlock {} (hlc {:?}) must be strictly greater than parent {} (hlc {:?})",
                        item.block.cid, item.block.hlc_ts, parent_cid, parent_hlc
                    )));
                }
            }

            if let Some(waiting_children) = self.reverse_listeners.get(&item.block.cid) {
                for &child_cid in waiting_children {
                    if let Some(child_entry) = self.pending_pool.get(&child_cid)
                        && item.block.hlc_ts >= child_entry.hlc_ts
                    {
                        return Err(LoamError::CausalViolation(format!(
                            "parent EventBlock {} (hlc {:?}) must be strictly less than pending child {} (hlc {:?})",
                            item.block.cid, item.block.hlc_ts, child_cid, child_entry.hlc_ts
                        )));
                    }
                }
            }
        }

        if self.compacted_horizon.is_none() {
            let admitted = unique_new
                .into_iter()
                .map(|item| AdmittedBlock {
                    block: item.block,
                    projected_parents: item.projected_parents,
                    certified_anchors: Vec::new(),
                })
                .collect();
            return Ok(ValidatedProjectedBatch {
                admitted,
                quarantined: Vec::new(),
                duplicates,
            });
        }

        let horizon = self.compacted_horizon.expect("checked Some above");
        unique_new.sort_unstable_by_key(|b| (b.block.hlc_ts, b.block.cid));
        let mut admitted = Vec::with_capacity(unique_new.len());
        let mut quarantined = Vec::new();
        let mut admitted_in_batch = HashSet::with_capacity(unique_new.len());
        for item in unique_new {
            let dep_parents = item
                .projected_parents
                .as_deref()
                .unwrap_or(&item.block.parents);
            let mut certified_anchors: Vec<Cid> = Vec::new();
            if item.block.hlc_ts > horizon {
                for anchor_cid in item.compacted_anchors {
                    if let Some(&anchor_hlc) = self
                        .known_hlcs
                        .get(&anchor_cid)
                        .or_else(|| batch_hlcs.get(&anchor_cid))
                        && anchor_hlc > horizon
                    {
                        return Err(LoamError::CausalViolation(format!(
                            "EventBlock {} compacted_anchor {} (hlc {:?}) exceeds local horizon {:?}",
                            item.block.cid, anchor_cid, anchor_hlc, horizon
                        )));
                    }
                    let is_in_batch = batch_hlcs.contains_key(&anchor_cid);
                    let is_local_pending = self.known_hlcs.contains_key(&anchor_cid)
                        && !self.materialized.contains(&anchor_cid);
                    if !is_in_batch && !is_local_pending {
                        certified_anchors.push(anchor_cid);
                    }
                }
            }
            let certified_set: HashSet<Cid> = certified_anchors.iter().copied().collect();
            if let Some(reason) = self.quarantine_reason_for_parents(
                item.block.hlc_ts,
                dep_parents,
                false,
                &admitted_in_batch,
                &certified_set,
            ) {
                if self.rejected_cids.contains(&item.block.cid) {
                    duplicates += 1;
                } else {
                    quarantined.push((item.block, reason));
                }
            } else {
                admitted_in_batch.insert(item.block.cid);
                admitted.push(AdmittedBlock {
                    block: item.block,
                    projected_parents: item.projected_parents,
                    certified_anchors,
                });
            }
        }

        Ok(ValidatedProjectedBatch {
            admitted,
            quarantined,
            duplicates,
        })
    }

    #[cfg(test)]
    pub(crate) fn validate_and_filter_batch(
        &self,
        blocks: Vec<EventBlock>,
    ) -> Result<ValidatedBatch, LoamError> {
        let validated = self.validate_and_filter_projected_batch(
            blocks
                .into_iter()
                .map(ProjectedEventBlock::from_block)
                .collect(),
        )?;
        Ok(ValidatedBatch {
            admitted: validated.admitted.into_iter().map(|a| a.block).collect(),
            quarantined: validated.quarantined,
            duplicates: validated.duplicates,
        })
    }

    /// Registers newly persisted (`is_materialized = 0`) projected blocks into `ReadyQueue` or
    /// `PendingPool`, records certified compacted anchors, and records newly quarantined blocks
    /// after SQLite `COMMIT` succeeds.
    pub(crate) fn register_ingested_projected_batch(
        &mut self,
        admitted: &[AdmittedBlock],
        quarantined: &[(EventBlock, QuarantineReason)],
    ) -> (usize, usize) {
        for item in admitted {
            for &anchor_cid in &item.certified_anchors {
                self.anchored.insert(anchor_cid);
                self.clear_parent_from_waiters(anchor_cid);
                self.mark_materialized(anchor_cid);
            }
            self.rejected_cids.remove(&item.block.cid);
            self.remove_rejected_child(item.block.cid);
            self.clear_parent_from_waiters(item.block.cid);
        }
        for (block, reason) in quarantined {
            self.rejected_cids.insert(block.cid);
            if *reason == QuarantineReason::UnanchoredParent
                && self.compacted_horizon.is_none_or(|h| block.hlc_ts > h)
            {
                self.track_unanchored_rejected(block);
            }
        }
        let mut ready = 0usize;
        let mut pending = 0usize;
        for item in admitted {
            self.known_hlcs.insert(item.block.cid, item.block.hlc_ts);
            if self.enqueue_unmaterialized(
                item.block.cid,
                item.block.hlc_ts,
                item.effective_parents(),
            ) {
                ready += 1;
            } else {
                pending += 1;
            }
        }
        (ready, pending)
    }

    #[cfg(test)]
    pub(crate) fn register_ingested_batch(
        &mut self,
        admitted: &[EventBlock],
        quarantined: &[(EventBlock, QuarantineReason)],
    ) -> (usize, usize) {
        let wrapped: Vec<AdmittedBlock> = admitted
            .iter()
            .cloned()
            .map(|block| AdmittedBlock {
                block,
                projected_parents: None,
                certified_anchors: Vec::new(),
            })
            .collect();
        self.register_ingested_projected_batch(&wrapped, quarantined)
    }

    /// Registers a freshly committed local (`is_materialized = 1`) block into `MaterializedSet`.
    pub(crate) fn register_local_materialized(&mut self, cid: Cid, hlc_ts: Hlc) {
        self.known_hlcs.insert(cid, hlc_ts);
        self.mark_materialized(cid);
    }

    /// Seeds **Compacted Boundary Anchor**s and snapshot frontier [`Cid`]s into
    /// `MaterializedSet`, updates the compacted horizon floor, and unblocks waiting dependents.
    pub(crate) fn seed_anchors(
        &mut self,
        horizon_hlc: Hlc,
        anchors: impl IntoIterator<Item = Cid>,
    ) {
        if horizon_hlc > Hlc::ZERO {
            self.compacted_horizon = Some(
                self.compacted_horizon
                    .map_or(horizon_hlc, |prev| prev.max(horizon_hlc)),
            );
            self.prune_rejected_waiters_up_to(horizon_hlc);
        }
        for cid in anchors {
            self.anchored.insert(cid);
            self.clear_parent_from_waiters(cid);
            self.mark_materialized(cid);
        }
    }

    /// Updates reactor horizon, boundary anchors, and purged CID caches after compaction commits.
    pub(crate) fn apply_compaction(
        &mut self,
        horizon_hlc: Hlc,
        purged_cids: &[Cid],
        retained_anchors: &[Cid],
    ) {
        if horizon_hlc > Hlc::ZERO {
            self.compacted_horizon = Some(
                self.compacted_horizon
                    .map_or(horizon_hlc, |prev| prev.max(horizon_hlc)),
            );
        }
        self.anchored.clear();
        for &cid in retained_anchors {
            self.anchored.insert(cid);
            self.mark_materialized(cid);
        }
        for &cid in purged_cids {
            if !self.anchored.contains(&cid) {
                self.known_hlcs.remove(&cid);
                self.materialized.remove(&cid);
            }
        }
        self.prune_rejected_waiters_up_to(horizon_hlc);
    }

    /// Resets reactor DAG state from a verified Causal-Cut Bootstrap's frontier and boundary anchors,
    /// retaining archived/evicted CIDs in `rejected_cids`.
    pub(crate) fn reset_from_bootstrap(
        &mut self,
        horizon_hlc: Hlc,
        anchors: impl IntoIterator<Item = Cid>,
        evicted_rejected: impl IntoIterator<Item = Cid>,
    ) {
        self.materialized.clear();
        self.anchored.clear();
        self.known_hlcs.clear();
        self.pending_pool.clear();
        self.reverse_listeners.clear();
        self.ready_queue.clear();
        self.unanchored_rejected_waiters.clear();
        self.unanchored_rejected_missing.clear();
        self.rejected_cids.extend(evicted_rejected);
        self.compacted_horizon = (horizon_hlc > Hlc::ZERO).then_some(horizon_hlc);
        self.seed_anchors(horizon_hlc, anchors);
    }

    /// Plans up to `max_blocks` causally ready [`Cid`]s in ascending `(hlc_ts, cid)` topological
    /// order (including children unblocked by earlier blocks in the same batch) without mutating
    /// reactor state prior to SQLite `COMMIT`.
    pub(crate) fn plan_batch(&self, max_blocks: usize) -> Vec<Cid> {
        self.traverse_ready_batch(max_blocks, true).1
    }

    fn traverse_ready_batch(&self, max_blocks: usize, collect: bool) -> (usize, Vec<Cid>) {
        if max_blocks == 0 || self.ready_queue.is_empty() {
            return (0, Vec::new());
        }

        let mut count = 0usize;
        let mut batch = if collect {
            Vec::with_capacity(max_blocks.min(self.ready_queue.len() + self.pending_pool.len()))
        } else {
            Vec::new()
        };
        let mut ready_iter = self.ready_queue.iter().copied().peekable();
        let mut newly_ready: BTreeSet<(Hlc, Cid)> = BTreeSet::new();
        let mut decrements: HashMap<Cid, usize> = HashMap::new();

        while count < max_blocks {
            let next = match (ready_iter.peek().copied(), newly_ready.first().copied()) {
                (Some(a), Some(b)) => {
                    if a <= b {
                        ready_iter.next();
                        Some(a)
                    } else {
                        newly_ready.pop_first()
                    }
                }
                (Some(_), None) => ready_iter.next(),
                (None, Some(_)) => newly_ready.pop_first(),
                (None, None) => None,
            };
            let Some((_, cid)) = next else {
                break;
            };
            count += 1;
            if collect {
                batch.push(cid);
            }

            if let Some(children) = self.reverse_listeners.get(&cid) {
                for &child_cid in children {
                    if let Some(entry) = self.pending_pool.get(&child_cid) {
                        let decremented = decrements.entry(child_cid).or_insert(0);
                        *decremented += 1;
                        if *decremented == entry.missing_parents {
                            newly_ready.insert((entry.hlc_ts, child_cid));
                        }
                    }
                }
            }
        }

        (count, batch)
    }

    fn track_unanchored_rejected(&mut self, block: &EventBlock) {
        if self.unanchored_rejected_missing.contains_key(&block.cid) {
            return;
        }
        let mut missing = HashSet::new();
        for &parent_cid in &block.parents {
            if !self.materialized.contains(&parent_cid)
                && !self.known_hlcs.contains_key(&parent_cid)
            {
                missing.insert(parent_cid);
                self.unanchored_rejected_waiters
                    .entry(parent_cid)
                    .or_default()
                    .push(block.cid);
            }
        }
        if !missing.is_empty() {
            self.unanchored_rejected_missing
                .insert(block.cid, (block.hlc_ts, missing));
        }
    }

    fn remove_rejected_child(&mut self, child_cid: Cid) {
        if let Some((_, missing)) = self.unanchored_rejected_missing.remove(&child_cid) {
            for parent_cid in missing {
                if let Some(waiters) = self.unanchored_rejected_waiters.get_mut(&parent_cid) {
                    waiters.retain(|&c| c != child_cid);
                    if waiters.is_empty() {
                        self.unanchored_rejected_waiters.remove(&parent_cid);
                    }
                }
            }
        }
    }

    fn clear_parent_from_waiters(&mut self, parent_cid: Cid) {
        if let Some(children) = self.unanchored_rejected_waiters.remove(&parent_cid) {
            for child_cid in children {
                if let Some((_, missing)) = self.unanchored_rejected_missing.get_mut(&child_cid) {
                    missing.remove(&parent_cid);
                }
            }
        }
    }

    fn prune_rejected_waiters_up_to(&mut self, horizon_hlc: Hlc) {
        let stale: Vec<Cid> = self
            .unanchored_rejected_missing
            .iter()
            .filter_map(|(&cid, (hlc, _))| (*hlc <= horizon_hlc).then_some(cid))
            .collect();
        for cid in stale {
            self.remove_rejected_child(cid);
        }
    }

    /// Commits a previously planned batch of materialized [`Cid`]s after SQLite `COMMIT` succeeds,
    /// advancing `MaterializedSet`, `ReadyQueue`, and `PendingPool`.
    pub(crate) fn commit_materialized_batch(&mut self, batch: &[Cid]) {
        for &cid in batch {
            if let Some(&hlc_ts) = self.known_hlcs.get(&cid) {
                self.ready_queue.remove(&(hlc_ts, cid));
            }
            self.mark_materialized(cid);
        }
    }

    fn enqueue_unmaterialized(&mut self, cid: Cid, hlc_ts: Hlc, parents: &[Cid]) -> bool {
        let mut missing = 0usize;
        for &parent_cid in parents {
            if !self.materialized.contains(&parent_cid) {
                missing += 1;
                self.reverse_listeners
                    .entry(parent_cid)
                    .or_default()
                    .push(cid);
            }
        }
        if missing == 0 {
            self.ready_queue.insert((hlc_ts, cid));
            true
        } else {
            self.pending_pool.insert(
                cid,
                PendingEntry {
                    hlc_ts,
                    missing_parents: missing,
                },
            );
            false
        }
    }

    fn mark_materialized(&mut self, cid: Cid) {
        self.materialized.insert(cid);
        if let Some(children) = self.reverse_listeners.remove(&cid) {
            for child_cid in children {
                let mut promoted_hlc = None;
                if let Some(entry) = self.pending_pool.get_mut(&child_cid) {
                    entry.missing_parents = entry.missing_parents.saturating_sub(1);
                    if entry.missing_parents == 0 {
                        promoted_hlc = Some(entry.hlc_ts);
                    }
                }
                if let Some(child_hlc) = promoted_hlc {
                    self.pending_pool.remove(&child_cid);
                    self.ready_queue.insert((child_hlc, child_cid));
                }
            }
        }
    }
}

/// Computes the updated **MaterializedFrontier** after advancing the compacted horizon to
/// `horizon_hlc` with Authority `horizon_frontier`.
///
/// Retires pre-horizon tips (`hlc <= horizon_hlc` or unknown to `known_hlcs`), preserves surviving
/// post-horizon tips (`hlc > horizon_hlc`), and inserts any `horizon_frontier` [`Cid`] that is not
/// already an ancestor of a surviving post-horizon tip.
pub(crate) fn compute_retired_frontier<'a, F>(
    current_frontier: &BTreeSet<Cid>,
    horizon_hlc: Hlc,
    horizon_frontier: &[Cid],
    known_hlcs: &HashMap<Cid, Hlc>,
    parents_of: F,
) -> BTreeSet<Cid>
where
    F: Fn(Cid) -> &'a [Cid],
{
    if horizon_hlc == Hlc::ZERO && horizon_frontier.is_empty() {
        return current_frontier.clone();
    }

    let mut next_frontier: BTreeSet<Cid> = current_frontier
        .iter()
        .copied()
        .filter(|cid| known_hlcs.get(cid).is_some_and(|&hlc| hlc > horizon_hlc))
        .collect();

    let mut ancestors: HashSet<Cid> = HashSet::new();
    let mut stack: Vec<Cid> = next_frontier.iter().copied().collect();
    while let Some(tip) = stack.pop() {
        if !ancestors.insert(tip) {
            continue;
        }
        for &parent in parents_of(tip) {
            if !ancestors.contains(&parent) {
                stack.push(parent);
            }
        }
    }

    for &cid in horizon_frontier {
        if !ancestors.contains(&cid) {
            next_frontier.insert(cid);
        }
    }

    next_frontier
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

    use loam_core::{Cid, DocOp, EventBlock, Hlc, Id, NodeId, SyncMode, Value};
    use rusqlite::Connection;

    use super::{QuarantineReason, ReactorState, compute_retired_frontier};
    use crate::doc_state::PeerId;
    use crate::storage::{
        init_internal_tables, insert_history_block_with_projected_parents, merge_compacted_anchors,
        save_last_compacted_hlc,
    };

    fn make_block(parents: Vec<Cid>, hlc_ms: u64, key_suffix: &str) -> EventBlock {
        EventBlock::new(
            parents,
            BTreeMap::from([(
                Id::raw("items", format!("doc-{key_suffix}")),
                DocOp::Upsert(BTreeMap::from([(
                    "title".to_string(),
                    Value::Text(key_suffix.to_string()),
                )])),
            )]),
            Hlc::new(hlc_ms, 0),
            NodeId([0x01; 32]),
        )
        .expect("block")
    }

    #[test]
    fn quarantine_predicate_handles_horizon_equality_stability_and_boundary_anchors() {
        let horizon = Hlc::new(1_000, 0);
        let anchor = Cid([0xA1; 32]);
        let missing_parent = Cid([0xB2; 32]);
        let empty = HashSet::new();

        // 1. Uncompacted replica admits tentative pre-horizon and post-horizon blocks without quarantine.
        let uncompacted = ReactorState::default();
        let b_at = make_block(vec![missing_parent], 1_000, "at-uncomp");
        let b_above_unanchored = make_block(vec![missing_parent], 1_100, "above-uncomp");
        assert_eq!(uncompacted.quarantine_reason(&b_at, false, &empty), None);
        assert_eq!(
            uncompacted.quarantine_reason(&b_above_unanchored, false, &empty),
            None
        );

        // 2. Compacted replica quarantines tentative `hlc_ts < T`, `hlc_ts == T`, and unanchored
        //    post-horizon blocks, while admitting `is_stable == true` and anchored/in-batch chains.
        let mut compacted = ReactorState::default();
        compacted.seed_anchors(horizon, [anchor]);

        let b_below = make_block(vec![anchor], 999, "below");
        let b_exact = make_block(vec![anchor], 1_000, "exact");
        let b_anchored = make_block(vec![anchor], 1_001, "anchored");
        let b_missing = make_block(vec![missing_parent], 1_050, "missing");

        assert_eq!(
            compacted.quarantine_reason(&b_below, false, &empty),
            Some(QuarantineReason::AtOrBelowHorizon)
        );
        assert_eq!(
            compacted.quarantine_reason(&b_exact, false, &empty),
            Some(QuarantineReason::AtOrBelowHorizon)
        );
        assert_eq!(compacted.quarantine_reason(&b_exact, true, &empty), None);
        assert_eq!(
            compacted.quarantine_reason(&b_anchored, false, &empty),
            None
        );
        assert_eq!(
            compacted.quarantine_reason(&b_missing, false, &empty),
            Some(QuarantineReason::UnanchoredParent)
        );

        // 3. Batch partitioning admits child rooted in valid in-batch anchored parent while
        //    quarantining child rooted in an in-batch quarantined block.
        let valid_child = make_block(vec![b_anchored.cid], 1_200, "valid-child");
        let stale_child = make_block(vec![b_exact.cid], 1_250, "stale-child");
        let validated = compacted
            .validate_and_filter_batch(vec![
                stale_child.clone(),
                valid_child.clone(),
                b_anchored.clone(),
                b_exact.clone(),
                b_missing.clone(),
            ])
            .expect("validate batch");

        let admitted_cids: HashSet<Cid> = validated.admitted.iter().map(|b| b.cid).collect();
        assert_eq!(
            admitted_cids,
            HashSet::from([b_anchored.cid, valid_child.cid])
        );
        let quarantined_map: BTreeMap<Cid, QuarantineReason> = validated
            .quarantined
            .iter()
            .map(|(b, r)| (b.cid, *r))
            .collect();
        assert_eq!(
            quarantined_map,
            BTreeMap::from([
                (b_exact.cid, QuarantineReason::AtOrBelowHorizon),
                (b_missing.cid, QuarantineReason::UnanchoredParent),
                (stale_child.cid, QuarantineReason::UnanchoredParent),
            ])
        );

        // 4. Archived `rejected_cids` dedup vs re-admission:
        //    - Re-submitting an archived block that STILL fails quarantine counts as duplicate.
        //    - Re-submitting a previously evicted anchored post-horizon block (`hlc > T`, valid
        //      anchored parent) re-admits it cleanly and clears it from `rejected_cids`.
        compacted.reset_from_bootstrap(horizon, [anchor], [b_exact.cid, b_anchored.cid]);
        let resubmit = compacted
            .validate_and_filter_batch(vec![b_exact.clone(), b_anchored.clone()])
            .expect("validate resubmit");
        assert_eq!(resubmit.duplicates, 1);
        assert!(resubmit.quarantined.is_empty());
        assert_eq!(
            resubmit.admitted.iter().map(|b| b.cid).collect::<Vec<_>>(),
            vec![b_anchored.cid]
        );
        compacted.register_ingested_batch(&resubmit.admitted, &[]);
        assert!(!compacted.rejected_cids.contains(&b_anchored.cid));
        assert!(compacted.rejected_cids.contains(&b_exact.cid));
    }

    #[test]
    fn reactor_load_rehydrates_projected_parents_blob_and_compacted_anchors_across_reopen() {
        let conn = Connection::open_in_memory().expect("open");
        let node = NodeId([0x22; 32]);
        init_internal_tables(&conn, node, &SyncMode::Full).expect("init");
        conn.execute(
            "INSERT INTO _loam_peers (peer_id, node_id) VALUES (1, ?1)",
            [node.as_bytes()],
        )
        .expect("peer");
        let mut comp = zstd::bulk::Compressor::new(3).expect("zstd");

        let e1 = make_block(vec![], 100, "e1");
        let e2 = make_block(vec![e1.cid], 200, "e2");
        let e3 = make_block(vec![e2.cid], 300, "e3");
        let anchor_cid = e1.cid;

        // Persist e3 unmaterialized with projected_parents = [e1.cid] (skipping e2.cid).
        insert_history_block_with_projected_parents(
            &conn,
            &mut comp,
            &e3,
            PeerId(1),
            false,
            Some(&[e1.cid]),
        )
        .expect("insert e3");

        // Before anchor is registered, e3 must rehydrate as pending (waiting on projected parent e1).
        let state_before = ReactorState::load(&conn).expect("load before anchor");
        assert!(state_before.is_pending(&e3.cid));
        assert_eq!(state_before.status().ready, 0);
        assert_eq!(state_before.status().pending, 1);

        // Register anchor_cid and horizon, then reload: e3 must rehydrate as ready immediately
        // even though original parent e2.cid is absent.
        save_last_compacted_hlc(&conn, Hlc::new(150, 0)).expect("save horizon");
        merge_compacted_anchors(&conn, &[anchor_cid]).expect("merge anchors");

        let state_after = ReactorState::load(&conn).expect("load after anchor");
        assert!(!state_after.is_pending(&e3.cid));
        assert_eq!(state_after.status().ready, 1);
        assert_eq!(state_after.status().pending, 0);
        assert_eq!(state_after.plan_batch(10), vec![e3.cid]);
    }

    #[test]
    fn compute_retired_frontier_handles_empty_all_pre_mixed_and_ancestor_horizon_tips() {
        let c1 = Cid([0x01; 32]);
        let c2 = Cid([0x02; 32]);
        let c3 = Cid([0x03; 32]);
        let c4 = Cid([0x04; 32]);
        let horizon = Hlc::new(200, 0);
        let hlcs = HashMap::from([
            (c1, Hlc::new(100, 0)),
            (c2, Hlc::new(200, 0)),
            (c3, Hlc::new(300, 0)),
            (c4, Hlc::new(400, 0)),
        ]);
        let edges: HashMap<Cid, Vec<Cid>> =
            HashMap::from([(c2, vec![c1]), (c3, vec![c2]), (c4, vec![])]);
        let parents_of = |cid: Cid| edges.get(&cid).map(Vec::as_slice).unwrap_or(&[]);

        // 1. Empty frontier with empty horizon_frontier.
        assert!(
            compute_retired_frontier(&BTreeSet::new(), Hlc::ZERO, &[], &hlcs, parents_of)
                .is_empty()
        );

        // 2. All pre-horizon tips (c1, c2 <= horizon) retire c1 and install horizon tip c2.
        let all_pre =
            compute_retired_frontier(&BTreeSet::from([c1, c2]), horizon, &[c2], &hlcs, parents_of);
        assert_eq!(all_pre, BTreeSet::from([c2]));

        // 3. Mixed pre-horizon (c1) + surviving unrelated post-horizon tip (c4).
        let mixed =
            compute_retired_frontier(&BTreeSet::from([c1, c4]), horizon, &[c2], &hlcs, parents_of);
        assert_eq!(mixed, BTreeSet::from([c2, c4]));

        // 4. horizon_frontier tip (c2) already an ancestor of surviving post-horizon tip (c3 -> c2).
        let ancestor =
            compute_retired_frontier(&BTreeSet::from([c1, c3]), horizon, &[c2], &hlcs, parents_of);
        assert_eq!(ancestor, BTreeSet::from([c3]));
    }

    #[test]
    fn compacted_anchors_rejects_in_batch_post_horizon_and_skips_local_pending_parent() {
        use super::ProjectedEventBlock;
        use crate::LoamError;

        let horizon = Hlc::new(200, 0);
        let missing_root = Cid([0xFE; 32]);

        // 1. In-batch post-horizon block tagged in compacted_anchors must be rejected.
        let mut compacted = ReactorState::default();
        compacted.seed_anchors(horizon, []);
        let p_post = make_block(vec![], 250, "p-post");
        let child_post = make_block(vec![p_post.cid], 300, "c-post");
        let err = compacted
            .validate_and_filter_projected_batch(vec![
                ProjectedEventBlock::from_block(p_post.clone()),
                ProjectedEventBlock::with_projection(
                    child_post.clone(),
                    vec![p_post.cid],
                    vec![p_post.cid],
                ),
            ])
            .expect_err("in-batch post-horizon block must not be certified as compacted anchor");
        assert!(matches!(err, LoamError::CausalViolation(_)));

        // 2. Locally pending unmaterialized pre-horizon block tagged in compacted_anchors must
        //    NOT be prematurely marked materialized; child remains pending until parent finishes.
        let mut pending_reactor = ReactorState::default();
        let p_pre = make_block(vec![missing_root], 150, "p-pre");
        pending_reactor.known_hlcs.insert(p_pre.cid, p_pre.hlc_ts);
        pending_reactor.enqueue_unmaterialized(p_pre.cid, p_pre.hlc_ts, &p_pre.parents);
        pending_reactor.seed_anchors(horizon, []);
        assert!(pending_reactor.is_pending(&p_pre.cid));

        let child_pre = make_block(vec![p_pre.cid], 300, "c-pre");
        let validated = pending_reactor
            .validate_and_filter_projected_batch(vec![ProjectedEventBlock::with_projection(
                child_pre.clone(),
                vec![p_pre.cid],
                vec![p_pre.cid],
            )])
            .expect("validate child referencing local pending pre-horizon block");
        assert_eq!(validated.admitted.len(), 1);
        assert!(
            validated.admitted[0].certified_anchors.is_empty(),
            "local unmaterialized parent must not be certified as materialized"
        );
        let (ready, pending) = pending_reactor
            .register_ingested_projected_batch(&validated.admitted, &validated.quarantined);
        assert_eq!((ready, pending), (0, 1));
        assert!(pending_reactor.is_pending(&p_pre.cid));
        assert!(pending_reactor.is_pending(&child_pre.cid));
        assert!(!pending_reactor.materialized.contains(&p_pre.cid));
    }
}
