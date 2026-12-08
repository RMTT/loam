use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use loam_core::codec::decode_parents;
use loam_core::{Cid, CoreError, EventBlock, Hlc, Id, LwwStamp, Value};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, OptionalExtension, params};

use crate::doc_state::{DocState, InlineMetaRow, PeerId};
use crate::error::LoamError;
use crate::hooks::value_ref_to_value;
use crate::schema::CollectionSchema;
use crate::storage::{
    CatalogEntry, CollectionCatalog, DocMetaStore, RollbackCache, load_frontier,
    load_history_block_by_cid, mark_history_block_materialized, save_frontier,
};
use crate::tx::value_to_sql;

/// Default maximum number of **EventBlock**s coalesced into one background reactor WAL batch.
pub const DEFAULT_REACTOR_BATCH_BLOCKS: usize = 50;

/// Default maximum micro-batching wait window for the background reactor WAL worker.
pub const DEFAULT_REACTOR_BATCH_WAIT: Duration = Duration::from_millis(25);

/// Configuration for the optional `std::thread` background WAL materialization worker.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use loam_db::{DEFAULT_REACTOR_BATCH_BLOCKS, DEFAULT_REACTOR_BATCH_WAIT, ReactorWorkerConfig};
///
/// let cfg = ReactorWorkerConfig::default();
/// assert_eq!(cfg.max_batch_blocks, DEFAULT_REACTOR_BATCH_BLOCKS);
/// assert_eq!(cfg.max_batch_wait, DEFAULT_REACTOR_BATCH_WAIT);
/// assert_eq!(cfg.max_batch_wait, Duration::from_millis(25));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReactorWorkerConfig {
    /// Maximum number of ready **EventBlock**s materialized per SQLite WAL transaction.
    /// When `ReadyQueue` reaches this threshold, the worker flushes immediately without waiting
    /// for [`Self::max_batch_wait`].
    pub max_batch_blocks: usize,
    /// Maximum coalescing delay after the first ready block arrives before flushing a partial
    /// micro-batch (`< max_batch_blocks`).
    pub max_batch_wait: Duration,
}

impl Default for ReactorWorkerConfig {
    fn default() -> Self {
        Self {
            max_batch_blocks: DEFAULT_REACTOR_BATCH_BLOCKS,
            max_batch_wait: DEFAULT_REACTOR_BATCH_WAIT,
        }
    }
}

/// Summary returned by [`crate::LoamDb::ingest_blocks`].
///
/// # Examples
///
/// ```
/// use loam_db::IngestReport;
///
/// let report = IngestReport {
///     ready: 1,
///     pending: 2,
///     duplicates: 0,
/// };
/// assert_eq!(report.ready, 1);
/// assert_eq!(report.pending, 2);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestReport {
    /// Number of new **EventBlock**s persisted and immediately ready to materialize.
    pub ready: usize,
    /// Number of new **EventBlock**s persisted as unmaterialized (`is_materialized = 0`)
    /// waiting in the pending pool for missing causal parents.
    pub pending: usize,
    /// Number of incoming **EventBlock**s already present in `_loam_history_log` (or duplicated
    /// within the same batch).
    pub duplicates: usize,
}

/// Snapshot of the causal reactor's unmaterialized queue depths returned by
/// [`crate::LoamDb::reactor_status`].
///
/// # Examples
///
/// ```
/// use loam_core::NodeId;
/// use loam_db::{LoamDb, ReactorStatus};
///
/// let db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// assert_eq!(db.reactor_status(), ReactorStatus { ready: 0, pending: 0 });
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReactorStatus {
    /// Number of persisted **EventBlock**s whose causal parents are all materialized and that are
    /// queued in `ReadyQueue`.
    pub ready: usize,
    /// Number of persisted **EventBlock**s parked in `PendingPool` waiting on missing causal
    /// parents.
    pub pending: usize,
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
    known_hlcs: HashMap<Cid, Hlc>,
    pending_pool: HashMap<Cid, PendingEntry>,
    reverse_listeners: HashMap<Cid, Vec<Cid>>,
    ready_queue: BTreeSet<(Hlc, Cid)>,
    shutdown: bool,
}

#[derive(Debug)]
struct SharedCommitState {
    frontier: BTreeSet<Cid>,
    meta_gen: u64,
}

/// Thread-safe coordinator shared between foreground [`crate::LoamDb`] and the optional
/// background WAL reactor worker.
///
/// Strict lock order to prevent deadlocks:
/// `write_lock` -> SQLite `BEGIN IMMEDIATE` -> `state` -> `catalog` -> `commit_state`.
///
/// All SQLite write transactions (foreground `tx`, `register_collection`, `ingest_blocks`,
/// `materialize_step`, and background worker batches) hold `write_lock` across both SQLite
/// `COMMIT` and the subsequent `state`/`commit_state` update so neither connection can ever
/// observe a partially committed frontier or stale `DocMetaStore` generation.
pub(crate) struct ReactorShared {
    write_lock: Mutex<()>,
    state: Mutex<ReactorState>,
    wake: Condvar,
    catalog: RwLock<CollectionCatalog>,
    commit_state: Mutex<SharedCommitState>,
}

impl ReactorShared {
    pub(crate) fn new(
        state: ReactorState,
        catalog: CollectionCatalog,
        frontier: BTreeSet<Cid>,
    ) -> Self {
        Self {
            write_lock: Mutex::new(()),
            state: Mutex::new(state),
            wake: Condvar::new(),
            catalog: RwLock::new(catalog),
            commit_state: Mutex::new(SharedCommitState {
                frontier,
                meta_gen: 0,
            }),
        }
    }

    pub(crate) fn lock_write(&self) -> MutexGuard<'_, ()> {
        // `write_lock` carries no inner Rust state (`()`); recovering from a user closure panic
        // inside `LoamDb::tx` is safe because `TxAbortGuard` rolls back SQLite and resets hooks
        // before unwinding out of the lock scope.
        self.write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn status(&self) -> ReactorStatus {
        self.state.lock().map(|r| r.status()).unwrap_or_default()
    }

    pub(crate) fn frontier(&self) -> Option<Vec<Cid>> {
        self.commit_state
            .lock()
            .ok()
            .map(|c| c.frontier.iter().copied().collect())
    }

    pub(crate) fn meta_gen(&self) -> Result<u64, LoamError> {
        Ok(self
            .commit_state
            .lock()
            .map_err(|_| LoamError::Internal("commit_state lock poisoned".to_string()))?
            .meta_gen)
    }

    pub(crate) fn validate_and_filter_batch(
        &self,
        blocks: Vec<EventBlock>,
    ) -> Result<(Vec<EventBlock>, usize), LoamError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
        guard.validate_and_filter_batch(blocks)
    }

    pub(crate) fn register_ingested_batch(
        &self,
        blocks: &[EventBlock],
    ) -> Result<(usize, usize, u64), LoamError> {
        let (ready, pending) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
            guard.register_ingested_batch(blocks)
        };
        let next_gen = self.bump_meta_gen()?;
        if ready > 0 {
            self.wake.notify_all();
        }
        Ok((ready, pending, next_gen))
    }

    pub(crate) fn record_local_tx_commit(
        &self,
        cid: Cid,
        hlc_ts: Hlc,
        frontier: BTreeSet<Cid>,
    ) -> Result<u64, LoamError> {
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
            guard.register_local_materialized(cid, hlc_ts);
        }
        let mut commit = self
            .commit_state
            .lock()
            .map_err(|_| LoamError::Internal("commit_state lock poisoned".to_string()))?;
        commit.frontier = frontier;
        commit.meta_gen = commit.meta_gen.wrapping_add(1);
        Ok(commit.meta_gen)
    }

    pub(crate) fn record_catalog_update(
        &self,
        catalog: CollectionCatalog,
    ) -> Result<u64, LoamError> {
        {
            let mut cat_guard = self
                .catalog
                .write()
                .map_err(|_| LoamError::Internal("catalog lock poisoned".to_string()))?;
            *cat_guard = catalog;
        }
        self.bump_meta_gen()
    }

    pub(crate) fn bump_meta_gen(&self) -> Result<u64, LoamError> {
        let mut commit = self
            .commit_state
            .lock()
            .map_err(|_| LoamError::Internal("commit_state lock poisoned".to_string()))?;
        commit.meta_gen = commit.meta_gen.wrapping_add(1);
        Ok(commit.meta_gen)
    }

    /// Executes one atomic materialization batch of up to `max_blocks` causally ready
    /// **EventBlock**s under `write_lock`.
    ///
    /// Shared by both foreground [`crate::LoamDb::materialize_step`] and the background WAL
    /// worker so locking, cache synchronization, rollback recovery, and commit-state updates stay
    /// strictly identical.
    pub(crate) fn execute_materialization_batch(
        &self,
        conn: &Connection,
        catalog_override: Option<&CollectionCatalog>,
        doc_meta: &mut RollbackCache<DocMetaStore>,
        seen_gen: &mut u64,
        max_blocks: usize,
    ) -> Result<Option<(usize, BTreeSet<Cid>)>, LoamError> {
        if max_blocks == 0 {
            return Ok(None);
        }

        let _write_guard = self.lock_write();

        let batch = {
            let guard = self
                .state
                .lock()
                .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
            guard.plan_batch(max_blocks)
        };
        if batch.is_empty() {
            return Ok(None);
        }

        let owned_catalog;
        let catalog = match catalog_override {
            Some(c) => c,
            None => {
                owned_catalog = self
                    .catalog
                    .read()
                    .map_err(|_| LoamError::Internal("catalog lock poisoned".to_string()))?
                    .clone();
                &owned_catalog
            }
        };

        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let mat_res = (|| -> Result<BTreeSet<Cid>, LoamError> {
            let current_gen = self.meta_gen()?;
            if current_gen != *seen_gen {
                doc_meta.replace(DocMetaStore::load(conn)?);
                *seen_gen = current_gen;
            }
            let meta_ref = doc_meta.ensure_loaded(|| DocMetaStore::load(conn))?;
            materialize_batch_in_tx(conn, catalog, meta_ref, &batch)
        })();

        let next_frontier = match mat_res {
            Ok(frontier) => frontier,
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                doc_meta.reload_best_effort(|| DocMetaStore::load(conn));
                return Err(err);
            }
        };

        if let Err(err) = conn.execute_batch("COMMIT;") {
            let _ = conn.execute_batch("ROLLBACK;");
            doc_meta.reload_best_effort(|| DocMetaStore::load(conn));
            return Err(LoamError::Sqlite(err));
        }

        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
            guard.commit_materialized_batch(&batch);
        }
        {
            let mut commit = self
                .commit_state
                .lock()
                .map_err(|_| LoamError::Internal("commit_state lock poisoned".to_string()))?;
            commit.frontier = next_frontier.clone();
            commit.meta_gen = commit.meta_gen.wrapping_add(1);
            *seen_gen = commit.meta_gen;
        }
        Ok(Some((batch.len(), next_frontier)))
    }
}

pub(crate) struct ReactorWorkerHandle {
    join_handle: Option<JoinHandle<Result<(), LoamError>>>,
}

impl ReactorWorkerHandle {
    pub(crate) fn spawn(
        conn: Connection,
        shared: Arc<ReactorShared>,
        config: ReactorWorkerConfig,
        initial_gen: u64,
    ) -> Result<Self, LoamError> {
        {
            let mut guard = shared
                .state
                .lock()
                .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
            guard.shutdown = false;
        }
        let doc_meta = RollbackCache::new(DocMetaStore::load(&conn)?);
        let batch_limit = config.max_batch_blocks.max(1);
        let batch_wait = config.max_batch_wait;

        let handle = std::thread::Builder::new()
            .name("loam-reactor-worker".to_string())
            .spawn(move || {
                run_worker_loop(conn, doc_meta, shared, batch_limit, batch_wait, initial_gen)
            })
            .map_err(|e| LoamError::Internal(format!("failed to spawn reactor worker: {e}")))?;

        Ok(Self {
            join_handle: Some(handle),
        })
    }

    pub(crate) fn stop(&mut self, shared: &ReactorShared) -> Result<(), LoamError> {
        if let Ok(mut guard) = shared.state.lock() {
            guard.shutdown = true;
        }
        shared.wake.notify_all();

        if let Some(handle) = self.join_handle.take() {
            return match handle.join() {
                Ok(res) => res,
                Err(_) => Err(LoamError::Internal(
                    "background reactor worker thread panicked".to_string(),
                )),
            };
        }
        Ok(())
    }
}

fn run_worker_loop(
    conn: Connection,
    mut doc_meta: RollbackCache<DocMetaStore>,
    shared: Arc<ReactorShared>,
    max_batch_blocks: usize,
    max_batch_wait: Duration,
    mut seen_gen: u64,
) -> Result<(), LoamError> {
    let mut batch_deadline: Option<Instant> = None;

    loop {
        let should_flush = {
            let mut guard = shared
                .state
                .lock()
                .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
            loop {
                if guard.shutdown {
                    break false;
                }
                let ready_len = guard.ready_queue.len();
                if ready_len >= max_batch_blocks {
                    batch_deadline = None;
                    break true;
                }
                if ready_len > 0 {
                    let deadline =
                        *batch_deadline.get_or_insert_with(|| Instant::now() + max_batch_wait);
                    let now = Instant::now();
                    if now >= deadline {
                        batch_deadline = None;
                        break true;
                    }
                    let wait_for = deadline.saturating_duration_since(now);
                    let (next_guard, _) = shared
                        .wake
                        .wait_timeout(guard, wait_for)
                        .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
                    guard = next_guard;
                } else {
                    batch_deadline = None;
                    guard = shared
                        .wake
                        .wait(guard)
                        .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
                }
            }
        };

        if !should_flush {
            return Ok(());
        }

        shared.execute_materialization_batch(
            &conn,
            None,
            &mut doc_meta,
            &mut seen_gen,
            max_batch_blocks,
        )?;
    }
}

impl ReactorState {
    /// Rehydrates `MaterializedSet`, `PendingPool`, `ReverseListeners`, and `ReadyQueue` from
    /// `_loam_history_log`.
    pub(crate) fn load(conn: &Connection) -> Result<Self, LoamError> {
        let mut state = Self::default();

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
            if self.known_hlcs.contains_key(&block.cid) || batch_hlcs.contains_key(&block.cid) {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocOrigin {
    Live,
    Dormant,
    Absent,
}

struct CachedDocEntry {
    state: DocState,
    origin: DocOrigin,
}

/// Materializes `batch_cids` into **Present Table**s, `_loam_dormant_state`, `_loam_history_log`,
/// and `_loam_meta['materialized_frontier']` inside the caller's active SQLite transaction.
///
/// Returns the updated **Materialized Frontier** to install in memory once `COMMIT` succeeds.
pub(crate) fn materialize_batch_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut DocMetaStore,
    batch_cids: &[Cid],
) -> Result<BTreeSet<Cid>, LoamError> {
    let mut frontier = load_frontier(conn)?;
    let mut touched_docs: HashMap<Id, CachedDocEntry> = HashMap::new();

    for &cid in batch_cids {
        let (block, is_stable) = load_history_block_by_cid(conn, cid)?;
        let stamp = LwwStamp::new(block.hlc_ts, block.node_id);

        for (doc_key, op) in &block.mutations {
            let (schema, entry) = catalog.get_entry(doc_key.collection())?;
            if !schema.replicated {
                return Err(LoamError::InvalidSchema(format!(
                    "cannot materialize remote EventBlock into local-only Collection '{}'",
                    schema.name
                )));
            }

            let cached = match touched_docs.entry(doc_key.clone()) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    let loaded = load_doc_state(conn, doc_meta, schema, entry, doc_key.as_str())?;
                    v.insert(loaded)
                }
            };
            cached.state.apply_doc_op(op, stamp, is_stable);
        }

        mark_history_block_materialized(conn, cid)?;
        for &parent_cid in &block.parents {
            frontier.remove(&parent_cid);
        }
        frontier.insert(block.cid);
    }

    for (doc_key, cached) in touched_docs {
        let (schema, entry) = catalog.get_entry(doc_key.collection())?;
        let doc_id = doc_key.as_str();
        let summary = cached.state.evaluate(schema);

        if summary.is_live {
            let live_stamps = cached.state.to_live_stamps(schema);
            let inline_meta = doc_meta.encode_inline_stamps(conn, &live_stamps, schema)?;
            upsert_live_doc(conn, schema, entry, doc_id, &inline_meta, &cached.state)?;
            if cached.origin == DocOrigin::Dormant {
                doc_meta.delete_dormant_row(conn, entry.id, doc_id)?;
            }
        } else {
            if cached.origin == DocOrigin::Live {
                let mut del_stmt = conn.prepare_cached(&entry.delete_live_doc_sql)?;
                del_stmt.execute(params![doc_id])?;
            }
            let state_bytes = cached.state.to_bytes()?;
            doc_meta.upsert_dormant_row(conn, entry.id, doc_id, summary, &state_bytes)?;
        }
    }

    save_frontier(conn, &frontier)?;
    Ok(frontier)
}

fn load_doc_state(
    conn: &Connection,
    doc_meta: &mut DocMetaStore,
    schema: &CollectionSchema,
    entry: &CatalogEntry,
    doc_id: &str,
) -> Result<CachedDocEntry, LoamError> {
    if let Some(live_state) = load_live_doc_state(conn, doc_meta, schema, entry, doc_id)? {
        return Ok(CachedDocEntry {
            state: live_state,
            origin: DocOrigin::Live,
        });
    }
    if let Some(blob) = doc_meta.load_dormant_blob(conn, entry.id, doc_id)? {
        return Ok(CachedDocEntry {
            state: DocState::from_bytes(&blob)?,
            origin: DocOrigin::Dormant,
        });
    }
    Ok(CachedDocEntry {
        state: DocState::default(),
        origin: DocOrigin::Absent,
    })
}

fn load_live_doc_state(
    conn: &Connection,
    doc_meta: &mut DocMetaStore,
    schema: &CollectionSchema,
    entry: &CatalogEntry,
    doc_id: &str,
) -> Result<Option<DocState>, LoamError> {
    let mut stmt = conn.prepare_cached(&entry.select_live_doc_sql)?;
    let row = stmt
        .query_row(params![doc_id], |r| {
            let hlc_bytes: Vec<u8> = r.get(0)?;
            let peer_id: i64 = r.get(1)?;
            let flags: i64 = r.get(2)?;
            let deltas: Option<Vec<u8>> = r.get(3)?;
            let mut decoded_vals = BTreeMap::new();
            let mut val_err: Option<String> = None;
            for (idx, field_def) in schema.fields.iter().enumerate() {
                let raw = r.get_ref(4 + idx)?;
                match value_ref_to_value(raw, field_def.field_type) {
                    Ok(v) => {
                        decoded_vals.insert(field_def.name.clone(), v);
                    }
                    Err(e) => {
                        val_err = Some(format!("column '{}.{}': {e}", schema.name, field_def.name));
                        break;
                    }
                }
            }
            Ok((hlc_bytes, peer_id, flags, deltas, decoded_vals, val_err))
        })
        .optional()?;

    let Some((hlc_bytes, peer_id, flags, deltas, values, val_err)) = row else {
        return Ok(None);
    };
    if let Some(err) = val_err {
        return Err(LoamError::Core(CoreError::InvalidEncoding(err)));
    }
    let inline = InlineMetaRow {
        base_hlc: Hlc::from_slice(&hlc_bytes)?,
        base_peer_id: PeerId(peer_id),
        flags,
        deltas,
    };
    let stamps = doc_meta.decode_inline_stamps(conn, &inline, schema)?;
    Ok(Some(DocState::from_live_stamps_and_values(
        &stamps, &values,
    )))
}

fn upsert_live_doc(
    conn: &Connection,
    schema: &CollectionSchema,
    entry: &CatalogEntry,
    doc_id: &str,
    inline_meta: &InlineMetaRow,
    doc_state: &DocState,
) -> Result<(), LoamError> {
    let hlc_bytes = inline_meta.base_hlc.to_bytes();
    let resolved_vals: Vec<Value> = schema
        .fields
        .iter()
        .map(|f| doc_state.resolved_field(&f.name).unwrap_or(Value::Null))
        .collect();

    let mut params_vec: Vec<ToSqlOutput<'_>> = Vec::with_capacity(5 + resolved_vals.len());
    params_vec.push(ToSqlOutput::Borrowed(ValueRef::Text(doc_id.as_bytes())));
    params_vec.push(ToSqlOutput::Borrowed(ValueRef::Blob(&hlc_bytes)));
    params_vec.push(ToSqlOutput::Borrowed(ValueRef::Integer(
        inline_meta.base_peer_id.0,
    )));
    params_vec.push(ToSqlOutput::Borrowed(ValueRef::Integer(inline_meta.flags)));
    params_vec.push(match inline_meta.deltas.as_deref() {
        Some(bytes) => ToSqlOutput::Borrowed(ValueRef::Blob(bytes)),
        None => ToSqlOutput::Borrowed(ValueRef::Null),
    });
    for val in &resolved_vals {
        params_vec.push(value_to_sql(val)?);
    }

    let mut stmt = conn.prepare_cached(&entry.upsert_live_doc_sql)?;
    stmt.execute(rusqlite::params_from_iter(params_vec))?;
    Ok(())
}
