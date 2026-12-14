mod dag;
mod materialize;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use loam_core::{Cid, EventBlock, Hlc, MstKey};
use rusqlite::Connection;

pub(crate) use self::dag::{QuarantineReason, ReactorState, ValidatedBatch};
use self::materialize::materialize_batch_in_tx;
use crate::error::LoamError;
use crate::storage::{CollectionCatalog, DocMetaStore, RollbackCache};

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
    /// When the causally ready subgraph reaches this threshold, the worker flushes immediately
    /// without waiting for [`Self::max_batch_wait`].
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
/// use loam_db::ReactorIngestReport;
///
/// let report = ReactorIngestReport {
///     ready: 1,
///     pending: 2,
///     duplicates: 0,
/// };
/// assert_eq!(report.ready, 1);
/// assert_eq!(report.pending, 2);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReactorIngestReport {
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

#[derive(Debug)]
struct SharedCommitState {
    frontier: BTreeSet<Cid>,
    commit_gen: u64,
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
    catalog: RwLock<Arc<CollectionCatalog>>,
    commit_state: Mutex<SharedCommitState>,
    worker_alive: AtomicBool,
    worker_error: Mutex<Option<String>>,
}

impl ReactorShared {
    pub(crate) fn new(
        state: ReactorState,
        catalog: Arc<CollectionCatalog>,
        frontier: BTreeSet<Cid>,
    ) -> Self {
        Self {
            write_lock: Mutex::new(()),
            state: Mutex::new(state),
            wake: Condvar::new(),
            catalog: RwLock::new(catalog),
            commit_state: Mutex::new(SharedCommitState {
                frontier,
                commit_gen: 0,
            }),
            worker_alive: AtomicBool::new(false),
            worker_error: Mutex::new(None),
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

    fn lock_state(&self) -> Result<MutexGuard<'_, ReactorState>, LoamError> {
        self.state
            .lock()
            .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))
    }

    fn lock_commit_state(&self) -> Result<MutexGuard<'_, SharedCommitState>, LoamError> {
        self.commit_state
            .lock()
            .map_err(|_| LoamError::Internal("commit_state lock poisoned".to_string()))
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

    pub(crate) fn commit_gen(&self) -> Result<u64, LoamError> {
        Ok(self.lock_commit_state()?.commit_gen)
    }

    pub(crate) fn validate_and_filter_batch(
        &self,
        blocks: Vec<EventBlock>,
    ) -> Result<ValidatedBatch, LoamError> {
        self.lock_state()?.validate_and_filter_batch(blocks)
    }

    pub(crate) fn is_worker_alive(&self) -> bool {
        self.worker_alive.load(Ordering::Acquire)
    }

    pub(crate) fn take_worker_error(&self) -> Option<String> {
        self.worker_error
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    fn set_worker_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.worker_error.lock() {
            *guard = err;
        }
    }

    fn catalog_ptr(&self) -> Result<usize, LoamError> {
        let guard = self
            .catalog
            .read()
            .map_err(|_| LoamError::Internal("catalog lock poisoned".to_string()))?;
        Ok(Arc::as_ptr(&*guard) as usize)
    }

    pub(crate) fn is_known_or_compacted(&self, key: &MstKey) -> Result<bool, LoamError> {
        Ok(self.lock_state()?.is_known_or_compacted(key))
    }

    pub(crate) fn collect_unblocked_rejected_cids(
        &self,
        newly_admitted: &[EventBlock],
    ) -> Result<Vec<Cid>, LoamError> {
        Ok(self
            .lock_state()?
            .collect_unblocked_rejected_cids(newly_admitted))
    }

    pub(crate) fn filter_valid_readmitted(
        &self,
        candidates: Vec<EventBlock>,
        already_admitted: &[EventBlock],
    ) -> Result<Vec<EventBlock>, LoamError> {
        Ok(self
            .lock_state()?
            .filter_valid_readmitted(candidates, already_admitted))
    }

    pub(crate) fn count_pending(&self, cids: &[Cid]) -> Result<usize, LoamError> {
        let guard = self.lock_state()?;
        Ok(cids.iter().filter(|cid| guard.is_pending(cid)).count())
    }

    pub(crate) fn register_ingested_batch(
        &self,
        admitted: &[EventBlock],
        quarantined: &[(EventBlock, QuarantineReason)],
        wake_worker: bool,
    ) -> Result<(usize, usize, u64), LoamError> {
        let (ready, pending, should_wake) = {
            let mut guard = self.lock_state()?;
            let (ready, pending) = guard.register_ingested_batch(admitted, quarantined);
            // Wake the worker if new roots entered ReadyQueue OR if new pending descendants
            // extended an already-ready subgraph (which may now cross the immediate-flush threshold).
            let should_wake = wake_worker && (ready > 0 || (pending > 0 && guard.has_ready_work()));
            (ready, pending, should_wake)
        };
        let next_gen = self.bump_commit_gen()?;
        if should_wake {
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
        let should_wake = {
            let mut guard = self.lock_state()?;
            guard.register_local_materialized(cid, hlc_ts);
            guard.has_ready_work()
        };
        let mut commit = self.lock_commit_state()?;
        commit.frontier = frontier;
        commit.commit_gen = commit.commit_gen.wrapping_add(1);
        let gen_now = commit.commit_gen;
        drop(commit);
        if should_wake {
            self.wake.notify_all();
        }
        Ok(gen_now)
    }

    pub(crate) fn apply_compaction(
        &self,
        horizon_hlc: Hlc,
        purged_cids: &[Cid],
        retained_anchors: &[Cid],
    ) -> Result<u64, LoamError> {
        let should_wake = {
            let mut guard = self.lock_state()?;
            guard.apply_compaction(horizon_hlc, purged_cids, retained_anchors);
            guard.has_ready_work()
        };
        let next_gen = self.bump_commit_gen()?;
        if should_wake {
            self.wake.notify_all();
        }
        Ok(next_gen)
    }

    pub(crate) fn reset_from_snapshot(
        &self,
        horizon_hlc: Hlc,
        frontier: BTreeSet<Cid>,
        anchors: impl IntoIterator<Item = Cid>,
        evicted_rejected: impl IntoIterator<Item = Cid>,
    ) -> Result<u64, LoamError> {
        self.lock_state()?
            .reset_from_snapshot(horizon_hlc, anchors, evicted_rejected);
        let mut commit = self.lock_commit_state()?;
        commit.frontier = frontier;
        commit.commit_gen = commit.commit_gen.wrapping_add(1);
        Ok(commit.commit_gen)
    }

    pub(crate) fn record_catalog_update(
        &self,
        catalog: Arc<CollectionCatalog>,
    ) -> Result<u64, LoamError> {
        {
            let mut cat_guard = self
                .catalog
                .write()
                .map_err(|_| LoamError::Internal("catalog lock poisoned".to_string()))?;
            *cat_guard = catalog;
        }
        let next_gen = self.bump_commit_gen()?;
        self.wake.notify_all();
        Ok(next_gen)
    }

    fn bump_commit_gen(&self) -> Result<u64, LoamError> {
        let mut commit = self.lock_commit_state()?;
        commit.commit_gen = commit.commit_gen.wrapping_add(1);
        Ok(commit.commit_gen)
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
        let write_guard = self.lock_write();
        self.execute_materialization_batch_locked(
            &write_guard,
            conn,
            catalog_override,
            doc_meta,
            seen_gen,
            max_blocks,
        )
    }

    pub(crate) fn execute_materialization_batch_locked(
        &self,
        _write_guard: &MutexGuard<'_, ()>,
        conn: &Connection,
        catalog_override: Option<&CollectionCatalog>,
        doc_meta: &mut RollbackCache<DocMetaStore>,
        seen_gen: &mut u64,
        max_blocks: usize,
    ) -> Result<Option<(usize, BTreeSet<Cid>)>, LoamError> {
        if max_blocks == 0 {
            return Ok(None);
        }

        let batch = self.lock_state()?.plan_batch(max_blocks);
        if batch.is_empty() {
            return Ok(None);
        }

        let shared_catalog: Arc<CollectionCatalog>;
        let catalog =
            match catalog_override {
                Some(c) => c,
                None => {
                    shared_catalog =
                        Arc::clone(&*self.catalog.read().map_err(|_| {
                            LoamError::Internal("catalog lock poisoned".to_string())
                        })?);
                    shared_catalog.as_ref()
                }
            };

        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let mat_res = (|| -> Result<BTreeSet<Cid>, LoamError> {
            let current_gen = self.commit_gen()?;
            let meta_ref = doc_meta.ensure_loaded(|| DocMetaStore::load(conn))?;
            if current_gen != *seen_gen {
                meta_ref.refresh_has_dormant(conn)?;
            }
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

        self.lock_state()?.commit_materialized_batch(&batch);
        {
            let mut commit = self.lock_commit_state()?;
            commit.frontier = next_frontier.clone();
            commit.commit_gen = commit.commit_gen.wrapping_add(1);
            *seen_gen = commit.commit_gen;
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
        mut config: ReactorWorkerConfig,
        initial_gen: u64,
    ) -> Result<Self, LoamError> {
        shared.lock_state()?.shutdown = false;
        shared.set_worker_error(None);
        shared.worker_alive.store(true, Ordering::Release);
        let doc_meta = match DocMetaStore::load(&conn) {
            Ok(meta) => RollbackCache::new(meta),
            Err(err) => {
                shared.worker_alive.store(false, Ordering::Release);
                return Err(err);
            }
        };
        config.max_batch_blocks = config.max_batch_blocks.max(1);

        let shared_for_thread = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("loam-reactor-worker".to_string())
            .spawn(move || run_worker_loop(conn, doc_meta, shared_for_thread, config, initial_gen))
            .inspect_err(|_| {
                shared.worker_alive.store(false, Ordering::Release);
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

struct WorkerAliveGuard(Arc<ReactorShared>);

impl Drop for WorkerAliveGuard {
    fn drop(&mut self) {
        self.0.worker_alive.store(false, Ordering::Release);
    }
}

fn is_transient_sqlite_busy(err: &LoamError) -> bool {
    matches!(
        err,
        LoamError::Sqlite(rusqlite::Error::SqliteFailure(ffi_err, _))
            if matches!(
                ffi_err.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

fn run_worker_loop(
    conn: Connection,
    mut doc_meta: RollbackCache<DocMetaStore>,
    shared: Arc<ReactorShared>,
    config: ReactorWorkerConfig,
    mut seen_gen: u64,
) -> Result<(), LoamError> {
    let _alive_guard = WorkerAliveGuard(Arc::clone(&shared));
    let mut batch_deadline: Option<Instant> = None;

    loop {
        let should_flush = {
            let mut guard = shared.lock_state()?;
            loop {
                if guard.shutdown {
                    break false;
                }
                if guard.has_full_batch(config.max_batch_blocks) {
                    batch_deadline = None;
                    break true;
                }
                if guard.has_ready_work() {
                    let deadline = *batch_deadline
                        .get_or_insert_with(|| Instant::now() + config.max_batch_wait);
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

        let catalog_before = shared.catalog_ptr()?;
        match shared.execute_materialization_batch(
            &conn,
            None,
            &mut doc_meta,
            &mut seen_gen,
            config.max_batch_blocks,
        ) {
            Ok(_) => {}
            Err(ref err) if is_transient_sqlite_busy(err) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(LoamError::UnknownSchemaItem(_)) => {
                let mut guard = shared.lock_state()?;
                while !guard.shutdown && shared.catalog_ptr()? == catalog_before {
                    guard = shared
                        .wake
                        .wait(guard)
                        .map_err(|_| LoamError::Internal("reactor lock poisoned".to_string()))?;
                }
            }
            Err(err) => {
                shared.set_worker_error(Some(err.to_string()));
                return Err(err);
            }
        }
    }
}
