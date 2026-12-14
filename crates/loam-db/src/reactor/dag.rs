use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use loam_core::codec::decode_parents;
use loam_core::{Cid, EventBlock, Hlc, MstKey};
use rusqlite::Connection;

use super::ReactorStatus;
use crate::error::LoamError;
use crate::storage::{
    META_COMPACTED_ANCHORS, META_COMPACTED_FRONTIER, load_compacted_cids, load_last_compacted_hlc,
    load_latest_snapshot_anchors_if_at_least, load_rejected_cids, load_unanchored_rejected_blocks,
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
    pub(crate) shutdown: bool,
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
            .chain(load_latest_snapshot_anchors_if_at_least(
                conn,
                last_compacted,
            )?)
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
                "SELECT cid, parents_blob, hlc_ts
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

    pub(crate) fn has_ready_work(&self) -> bool {
        !self.ready_queue.is_empty()
    }

    pub(crate) fn is_pending(&self, cid: &Cid) -> bool {
        self.pending_pool.contains_key(cid)
    }

    /// Returns `true` iff at least `max_blocks` causally ready blocks can be materialized in a
    /// single batch (including descendants in `PendingPool` that cascade as earlier blocks in the
    /// batch materialize).
    pub(crate) fn has_full_batch(&self, max_blocks: usize) -> bool {
        if max_blocks == 0 {
            return false;
        }
        if self.ready_queue.len() >= max_blocks {
            return true;
        }
        if self.ready_queue.is_empty() {
            return false;
        }
        self.traverse_ready_batch(max_blocks, false).0 >= max_blocks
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
    pub(crate) fn quarantine_reason(
        &self,
        block: &EventBlock,
        is_stable: bool,
        admitted_in_batch: &HashSet<Cid>,
    ) -> Option<QuarantineReason> {
        if is_stable {
            return None;
        }
        let t_horizon = self.compacted_horizon?;
        if block.hlc_ts <= t_horizon {
            return Some(QuarantineReason::AtOrBelowHorizon);
        }
        for &parent_cid in &block.parents {
            if !self.materialized.contains(&parent_cid)
                && !self.known_hlcs.contains_key(&parent_cid)
                && !admitted_in_batch.contains(&parent_cid)
            {
                return Some(QuarantineReason::UnanchoredParent);
            }
        }
        None
    }

    /// Verifies CID and strict causal clock monotonicity (`parent.hlc_ts < child.hlc_ts`) for an
    /// incoming batch, returning deduplicated admitted blocks, quarantined stale tentative blocks,
    /// and the duplicate count without mutating reactor state.
    pub(crate) fn validate_and_filter_batch(
        &self,
        blocks: Vec<EventBlock>,
    ) -> Result<ValidatedBatch, LoamError> {
        let mut unique_new: Vec<EventBlock> = Vec::with_capacity(blocks.len());
        let mut batch_hlcs: HashMap<Cid, Hlc> = HashMap::new();
        let mut duplicates = 0usize;

        for block in blocks {
            block.verify()?;
            if self.known_hlcs.contains_key(&block.cid)
                || self.anchored.contains(&block.cid)
                || batch_hlcs.contains_key(&block.cid)
            {
                duplicates += 1;
                continue;
            }
            batch_hlcs.insert(block.cid, block.hlc_ts);
            unique_new.push(block);
        }

        for block in &unique_new {
            if !block.parents.is_empty() && block.hlc_ts == Hlc::ZERO {
                return Err(LoamError::CausalViolation(format!(
                    "non-root EventBlock {} cannot have Hlc::ZERO",
                    block.cid
                )));
            }
            for &parent_cid in &block.parents {
                if parent_cid == block.cid {
                    return Err(LoamError::CausalViolation(format!(
                        "EventBlock {} references itself as a parent",
                        block.cid
                    )));
                }
                if let Some(&parent_hlc) = self
                    .known_hlcs
                    .get(&parent_cid)
                    .or_else(|| batch_hlcs.get(&parent_cid))
                    && parent_hlc >= block.hlc_ts
                {
                    return Err(LoamError::CausalViolation(format!(
                        "EventBlock {} (hlc {:?}) must be strictly greater than parent {} (hlc {:?})",
                        block.cid, block.hlc_ts, parent_cid, parent_hlc
                    )));
                }
            }

            if let Some(waiting_children) = self.reverse_listeners.get(&block.cid) {
                for &child_cid in waiting_children {
                    if let Some(child_entry) = self.pending_pool.get(&child_cid)
                        && block.hlc_ts >= child_entry.hlc_ts
                    {
                        return Err(LoamError::CausalViolation(format!(
                            "parent EventBlock {} (hlc {:?}) must be strictly less than pending child {} (hlc {:?})",
                            block.cid, block.hlc_ts, child_cid, child_entry.hlc_ts
                        )));
                    }
                }
            }
        }

        if self.compacted_horizon.is_none() {
            return Ok(ValidatedBatch {
                admitted: unique_new,
                quarantined: Vec::new(),
                duplicates,
            });
        }

        unique_new.sort_unstable_by_key(|b| (b.hlc_ts, b.cid));
        let mut admitted = Vec::with_capacity(unique_new.len());
        let mut quarantined = Vec::new();
        let mut admitted_in_batch = HashSet::with_capacity(unique_new.len());
        for block in unique_new {
            if let Some(reason) = self.quarantine_reason(&block, false, &admitted_in_batch) {
                if self.rejected_cids.contains(&block.cid) {
                    duplicates += 1;
                } else {
                    quarantined.push((block, reason));
                }
            } else {
                admitted_in_batch.insert(block.cid);
                admitted.push(block);
            }
        }

        Ok(ValidatedBatch {
            admitted,
            quarantined,
            duplicates,
        })
    }

    /// Registers newly persisted (`is_materialized = 0`) blocks into `ReadyQueue` or `PendingPool`
    /// and records newly quarantined blocks after SQLite `COMMIT` succeeds.
    pub(crate) fn register_ingested_batch(
        &mut self,
        admitted: &[EventBlock],
        quarantined: &[(EventBlock, QuarantineReason)],
    ) -> (usize, usize) {
        for block in admitted {
            self.rejected_cids.remove(&block.cid);
            self.remove_rejected_child(block.cid);
            self.clear_parent_from_waiters(block.cid);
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
        for block in admitted {
            self.known_hlcs.insert(block.cid, block.hlc_ts);
            if self.enqueue_unmaterialized(block.cid, block.hlc_ts, &block.parents) {
                ready += 1;
            } else {
                pending += 1;
            }
        }
        (ready, pending)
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

    /// Resets reactor DAG state from a verified **SnapshotBlock**'s frontier and boundary anchors,
    /// retaining archived/evicted CIDs in `rejected_cids`.
    pub(crate) fn reset_from_snapshot(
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};

    use loam_core::{Cid, DocOp, EventBlock, Hlc, Id, NodeId, Value};

    use super::{QuarantineReason, ReactorState};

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
        compacted.reset_from_snapshot(horizon, [anchor], [b_exact.cid, b_anchored.cid]);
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
}
