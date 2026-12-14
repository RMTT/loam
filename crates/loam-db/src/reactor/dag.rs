use std::collections::{BTreeSet, HashMap, HashSet};

use loam_core::codec::decode_parents;
use loam_core::{Cid, EventBlock, Hlc};
use rusqlite::Connection;

use super::ReactorStatus;
use crate::error::LoamError;
use crate::storage::{
    META_COMPACTED_ANCHORS, META_COMPACTED_FRONTIER, load_compacted_cids,
    load_latest_snapshot_anchors,
};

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
    known_hlcs: HashMap<Cid, Hlc>,
    pending_pool: HashMap<Cid, PendingEntry>,
    reverse_listeners: HashMap<Cid, Vec<Cid>>,
    ready_queue: BTreeSet<(Hlc, Cid)>,
    pub(crate) shutdown: bool,
}

impl ReactorState {
    /// Rehydrates `MaterializedSet`, `PendingPool`, `ReverseListeners`, and `ReadyQueue` from
    /// persisted snapshot/compaction anchors and `_loam_history_log`.
    pub(crate) fn load(conn: &Connection) -> Result<Self, LoamError> {
        let mut state = Self::default();

        for cid in load_compacted_cids(conn, META_COMPACTED_FRONTIER)?
            .into_iter()
            .chain(load_compacted_cids(conn, META_COMPACTED_ANCHORS)?)
            .chain(load_latest_snapshot_anchors(conn)?)
        {
            state.anchored.insert(cid);
            state.materialized.insert(cid);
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
        if self.ready_queue.len() >= max_blocks {
            return true;
        }
        if self.ready_queue.is_empty() {
            return false;
        }
        self.plan_batch(max_blocks).len() >= max_blocks
    }

    /// Verifies CID and strict causal clock monotonicity (`parent.hlc_ts < child.hlc_ts`) for an
    /// incoming batch, returning deduplicated new blocks and the duplicate count without mutating
    /// reactor state.
    pub(crate) fn validate_and_filter_batch(
        &self,
        blocks: Vec<EventBlock>,
    ) -> Result<(Vec<EventBlock>, usize), LoamError> {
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

        Ok((unique_new, duplicates))
    }

    /// Registers newly persisted (`is_materialized = 0`) blocks into `ReadyQueue` or `PendingPool`
    /// after SQLite `COMMIT` succeeds.
    pub(crate) fn register_ingested_batch(&mut self, blocks: &[EventBlock]) -> (usize, usize) {
        let mut ready = 0usize;
        let mut pending = 0usize;
        for block in blocks {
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
    /// `MaterializedSet` and unblocks any waiting dependents in `PendingPool`.
    pub(crate) fn seed_anchors(&mut self, anchors: impl IntoIterator<Item = Cid>) {
        for cid in anchors {
            self.anchored.insert(cid);
            self.mark_materialized(cid);
        }
    }

    /// Resets reactor DAG state from a verified **SnapshotBlock**'s frontier and boundary anchors.
    pub(crate) fn reset_from_snapshot(&mut self, anchors: impl IntoIterator<Item = Cid>) {
        self.materialized.clear();
        self.anchored.clear();
        self.known_hlcs.clear();
        self.pending_pool.clear();
        self.reverse_listeners.clear();
        self.ready_queue.clear();
        self.seed_anchors(anchors);
    }

    /// Plans up to `max_blocks` causally ready [`Cid`]s in ascending `(hlc_ts, cid)` topological
    /// order (including children unblocked by earlier blocks in the same batch) without mutating
    /// reactor state prior to SQLite `COMMIT`.
    pub(crate) fn plan_batch(&self, max_blocks: usize) -> Vec<Cid> {
        if max_blocks == 0 || self.ready_queue.is_empty() {
            return Vec::new();
        }

        let mut batch =
            Vec::with_capacity(max_blocks.min(self.ready_queue.len() + self.pending_pool.len()));
        let mut ready_iter = self.ready_queue.iter().copied().peekable();
        let mut newly_ready: BTreeSet<(Hlc, Cid)> = BTreeSet::new();
        let mut decrements: HashMap<Cid, usize> = HashMap::new();

        while batch.len() < max_blocks {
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
            batch.push(cid);

            if let Some(children) = self.reverse_listeners.get(&cid) {
                for &child_cid in children {
                    if let Some(entry) = self.pending_pool.get(&child_cid) {
                        let count = decrements.entry(child_cid).or_insert(0);
                        *count += 1;
                        if *count == entry.missing_parents {
                            newly_ready.insert((entry.hlc_ts, child_cid));
                        }
                    }
                }
            }
        }

        batch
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
