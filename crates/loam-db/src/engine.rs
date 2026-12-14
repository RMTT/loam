use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use loam_core::{
    Cid, Clock, CoreError, DocOp, EventBlock, Hlc, Id, LwwStamp, Mst, MstKey, MstRangeEntry,
    NodeId, SubtreeSummary, SystemClock,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::authority::LoamAuthority;
use crate::doc_state::{DocState, InlineMetaRow};
use crate::document::Document;
use crate::error::LoamError;
use crate::hooks::{CoalescedTx, HookState, install_hooks};
use crate::mst_store::{
    SqliteMstStore, insert_mst_key_in_tx, insert_mst_keys_in_tx, load_or_heal_mst,
    read_sync_root_hash, rebuild_mst_tx, reload_mst,
};
use crate::ops::{Reader, Writer, impl_inherent_read, impl_inherent_write, sealed};
use crate::reactor::{
    DEFAULT_REACTOR_BATCH_BLOCKS, ReactorIngestReport, ReactorShared, ReactorState, ReactorStatus,
    ReactorWorkerConfig, ReactorWorkerHandle,
};
use crate::reader::LoamReader;
use crate::schema::CollectionSchema;
use crate::storage::{
    CollectionCatalog, DocMetaStore, OPS_ZSTD_LEVEL, RollbackCache, STMT_CACHE_CAPACITY,
    check_storage_format_version, delete_rejected_block_in_tx, init_internal_tables,
    insert_history_block, insert_rejected_block_in_tx, load_frontier, load_max_persisted_hlc,
    load_registered_schemas, load_rejected_blocks_by_cids, promote_extra_fields_on_upgrade,
    save_frontier, update_inline_meta_row, upsert_collection_schema, with_immediate_tx,
};
use crate::sync::{IngestReport, LoamSync};
use crate::tx::LoamTx;

/// SQLite WAL durability mode configured via [`LoamConfig::with_synchronous`].
///
/// # Examples
///
/// ```
/// use loam_core::NodeId;
/// use loam_db::{LoamConfig, WalSynchronous};
///
/// let cfg = LoamConfig::new(NodeId([1u8; 32]))
///     .with_synchronous(WalSynchronous::Full)
///     .with_wal_autocheckpoint(8_000);
/// assert_eq!(cfg.synchronous, WalSynchronous::Full);
/// assert_eq!(cfg.wal_autocheckpoint, 8_000);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WalSynchronous {
    /// `PRAGMA synchronous = NORMAL` — fast local-first default; fsyncs on WAL checkpoint.
    #[default]
    Normal,
    /// `PRAGMA synchronous = FULL` — fsyncs every transaction commit to disk.
    Full,
}

impl WalSynchronous {
    const fn pragma_str(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
        }
    }
}

/// SQLite WAL checkpoint mode passed to [`LoamDb::wal_checkpoint`].
///
/// # Examples
///
/// ```
/// use loam_db::WalCheckpointMode;
///
/// assert_eq!(WalCheckpointMode::default(), WalCheckpointMode::Full);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WalCheckpointMode {
    /// `PRAGMA wal_checkpoint(PASSIVE)` — checkpoints frames without waiting for readers/writers.
    Passive,
    /// `PRAGMA wal_checkpoint(FULL)` — waits for readers and checkpoints all current frames.
    #[default]
    Full,
    /// `PRAGMA wal_checkpoint(RESTART)` — checkpoints all frames and resets WAL write position.
    Restart,
    /// `PRAGMA wal_checkpoint(TRUNCATE)` — checkpoints all frames and truncates `-wal` to 0 bytes.
    Truncate,
}

impl WalCheckpointMode {
    const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Passive => "PRAGMA wal_checkpoint(PASSIVE)",
            Self::Full => "PRAGMA wal_checkpoint(FULL)",
            Self::Restart => "PRAGMA wal_checkpoint(RESTART)",
            Self::Truncate => "PRAGMA wal_checkpoint(TRUNCATE)",
        }
    }
}

/// Outcome returned by [`LoamDb::wal_checkpoint`].
///
/// # Examples
///
/// ```
/// use loam_core::NodeId;
/// use loam_db::{LoamDb, WalCheckpointMode};
///
/// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// let status = db.wal_checkpoint(WalCheckpointMode::Passive).unwrap();
/// assert!(!status.busy);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalCheckpointStatus {
    /// `true` if checkpointing was blocked from completing by an active reader or writer.
    pub busy: bool,
    /// Total frames present in the WAL file (`-1` when not in WAL mode, e.g. in-memory database).
    pub log_frames: i32,
    /// Frames checkpointed back to the main database file (`-1` when not in WAL mode).
    pub checkpointed_frames: i32,
}

/// Default `PRAGMA wal_autocheckpoint` page threshold (~16 MiB at 4 KiB pages) so bursts coalesce
/// hot B-tree pages in the WAL before flushing once to the main database file.
pub const DEFAULT_WAL_AUTOCHECKPOINT: u32 = 4_000;

/// Configuration for opening a [`LoamDb`] replica.
#[derive(Clone)]
pub struct LoamConfig {
    /// Unique 32-byte replica identity (e.g., an Ed25519 public key).
    pub node_id: NodeId,
    /// Physical wall-clock source for Hybrid Logical Clock generation.
    pub clock: Arc<dyn Clock>,
    /// SQLite `PRAGMA synchronous` mode for file-backed WAL databases (defaults to [`WalSynchronous::Normal`]).
    pub synchronous: WalSynchronous,
    /// SQLite `PRAGMA wal_autocheckpoint` page threshold for file-backed WAL databases
    /// (defaults to [`DEFAULT_WAL_AUTOCHECKPOINT`]; `0` disables automatic checkpointing).
    pub wal_autocheckpoint: u32,
    /// Optional maximum allowed physical clock drift ahead of `clock.now_ms()` (in milliseconds)
    /// when ingesting remote **EventBlock**s (`None` allows unbounded HLC forward drift).
    pub max_clock_drift_ms: Option<u64>,
}

impl std::fmt::Debug for LoamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoamConfig")
            .field("node_id", &self.node_id)
            .field("synchronous", &self.synchronous)
            .field("wal_autocheckpoint", &self.wal_autocheckpoint)
            .field("max_clock_drift_ms", &self.max_clock_drift_ms)
            .finish_non_exhaustive()
    }
}

impl LoamConfig {
    /// Creates a default configuration for `node_id` using [`SystemClock`],
    /// [`WalSynchronous::Normal`], [`DEFAULT_WAL_AUTOCHECKPOINT`], and no max clock drift cap.
    #[must_use]
    pub fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            clock: Arc::new(SystemClock),
            synchronous: WalSynchronous::Normal,
            wal_autocheckpoint: DEFAULT_WAL_AUTOCHECKPOINT,
            max_clock_drift_ms: None,
        }
    }

    /// Replaces the physical wall-clock implementation (e.g. [`loam_core::ManualClock`]).
    #[must_use]
    pub fn with_clock<C: Clock + 'static>(mut self, clock: Arc<C>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the SQLite `PRAGMA synchronous` durability mode for file-backed WAL databases.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::{LoamConfig, WalSynchronous};
    ///
    /// let cfg = LoamConfig::new(NodeId([1u8; 32])).with_synchronous(WalSynchronous::Full);
    /// assert_eq!(cfg.synchronous, WalSynchronous::Full);
    /// ```
    #[must_use]
    pub const fn with_synchronous(mut self, synchronous: WalSynchronous) -> Self {
        self.synchronous = synchronous;
        self
    }

    /// Sets the SQLite `PRAGMA wal_autocheckpoint` threshold in pages for file-backed WAL databases.
    ///
    /// Values exceeding `i32::MAX` are clamped to `i32::MAX` when applied to SQLite so checkpointing
    /// is never silently disabled by signed integer wraparound.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamConfig;
    ///
    /// let cfg = LoamConfig::new(NodeId([1u8; 32])).with_wal_autocheckpoint(8_000);
    /// assert_eq!(cfg.wal_autocheckpoint, 8_000);
    /// ```
    #[must_use]
    pub const fn with_wal_autocheckpoint(mut self, pages: u32) -> Self {
        self.wal_autocheckpoint = pages;
        self
    }

    /// Sets an optional maximum future clock drift allowance (in milliseconds ahead of the local
    /// clock) enforced when ingesting remote **EventBlock**s.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamConfig;
    ///
    /// let cfg = LoamConfig::new(NodeId([1u8; 32])).with_max_clock_drift_ms(Some(60_000));
    /// assert_eq!(cfg.max_clock_drift_ms, Some(60_000));
    /// ```
    #[must_use]
    pub const fn with_max_clock_drift_ms(mut self, max_drift_ms: Option<u64>) -> Self {
        self.max_clock_drift_ms = max_drift_ms;
        self
    }
}

/// Embedded local-first KV-CRDT **Document** database with SQL **Present Table** projections.
///
/// # Examples
///
/// ```
/// use loam_core::{FieldType, Fields, Id, NodeId};
/// use loam_db::{CollectionSchema, FieldDef, LoamDb};
///
/// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false)),
/// )
/// .unwrap();
/// let id = db.create_raw("notes", &Fields::new().set("body", "hello")).unwrap();
/// assert!(db.get(&id).unwrap().is_some());
/// ```
pub struct LoamDb {
    pub(crate) conn: Connection,
    db_path: Option<PathBuf>,
    config: LoamConfig,
    hook_state: Arc<Mutex<HookState>>,
    pub(crate) catalog: CollectionCatalog,
    pub(crate) cache: ReplicaCache,
    zstd_compressor: zstd::bulk::Compressor<'static>,
    pub(crate) mst: RollbackCache<Mst>,
    pub(crate) reactor: Arc<ReactorShared>,
    worker: Option<ReactorWorkerHandle>,
    query_only_depth: Cell<usize>,
}

pub(crate) struct ReplicaCache {
    pub(crate) doc_meta: RollbackCache<DocMetaStore>,
    pub(crate) frontier: BTreeSet<Cid>,
    pub(crate) hlc: Hlc,
    pub(crate) seen_commit_gen: u64,
}

impl ReplicaCache {
    fn sync_in_tx(&mut self, conn: &Connection, reactor: &ReactorShared) -> Result<(), LoamError> {
        let current_gen = reactor.commit_gen()?;
        if current_gen != self.seen_commit_gen {
            self.doc_meta
                .ensure_loaded(|| DocMetaStore::load(conn))?
                .refresh_has_dormant(conn)?;
            self.frontier = load_frontier(conn)?;
            self.hlc.observe(load_max_persisted_hlc(conn)?);
            self.seen_commit_gen = current_gen;
        }
        Ok(())
    }
}

impl LoamDb {
    /// Opens or initializes a file-backed [`LoamDb`] in SQLite WAL mode.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite cannot open/initialize the file or stored metadata is invalid.
    pub fn open(path: impl AsRef<Path>, node_id: NodeId) -> Result<Self, LoamError> {
        Self::open_with_config(path, LoamConfig::new(node_id))
    }

    /// Opens or initializes a file-backed [`LoamDb`] with custom [`LoamConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite cannot open/initialize the file or stored metadata is invalid.
    pub fn open_with_config(path: impl AsRef<Path>, config: LoamConfig) -> Result<Self, LoamError> {
        let path_buf = path.as_ref().to_path_buf();
        let conn = Connection::open(&path_buf)?;
        Self::init_connection(conn, Some(path_buf), config)
    }

    /// Opens an in-memory [`LoamDb`] replica.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite fails to initialize schema tables.
    pub fn open_in_memory(node_id: NodeId) -> Result<Self, LoamError> {
        Self::open_in_memory_with_config(LoamConfig::new(node_id))
    }

    /// Opens an in-memory [`LoamDb`] replica with custom [`LoamConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite fails to initialize schema tables.
    pub fn open_in_memory_with_config(config: LoamConfig) -> Result<Self, LoamError> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn, None, config)
    }

    fn init_connection(
        conn: Connection,
        db_path: Option<PathBuf>,
        config: LoamConfig,
    ) -> Result<Self, LoamError> {
        conn.set_prepared_statement_cache_capacity(STMT_CACHE_CAPACITY);
        conn.pragma_update(None, "busy_timeout", 5000)?;
        check_storage_format_version(&conn)?;

        if db_path.is_some() {
            configure_wal_pragmas(&conn, &config, true)?;
        }

        init_internal_tables(&conn)?;
        let mst = load_or_heal_mst(&conn)?;

        let hook_state = Arc::new(Mutex::new(HookState::default()));
        install_hooks(&conn, &hook_state);

        let catalog = CollectionCatalog::load(&conn)?;
        {
            let mut guard = hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.schemas = Arc::clone(catalog.schemas());
        }

        let doc_meta = DocMetaStore::load(&conn)?;
        let zstd_compressor = zstd::bulk::Compressor::new(OPS_ZSTD_LEVEL).map_err(|e| {
            LoamError::Internal(format!("failed to initialize zstd compressor: {e}"))
        })?;
        let hlc = load_max_persisted_hlc(&conn)?;
        let frontier = load_frontier(&conn)?;
        let reactor = Arc::new(ReactorShared::new(
            ReactorState::load(&conn)?,
            Arc::new(catalog.clone()),
            frontier.clone(),
        ));

        Ok(Self {
            conn,
            db_path,
            config,
            hook_state,
            catalog,
            cache: ReplicaCache {
                doc_meta: RollbackCache::new(doc_meta),
                frontier,
                hlc,
                seen_commit_gen: 0,
            },
            zstd_compressor,
            mst: RollbackCache::new(mst),
            reactor,
            worker: None,
            query_only_depth: Cell::new(0),
        })
    }

    /// Registers a `#[collection(...)]` **Document** type and creates (or safely upgrades) its
    /// **Present Table**, secondary indexes, and `<collection>_meta` view.
    ///
    /// Safe additive changes—adding new nullable fields or new non-unique secondary indexes—are
    /// applied automatically via `ALTER TABLE ADD COLUMN` / `CREATE INDEX`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::InvalidSchema`] if the schema violates **Present Table** rules or
    /// attempts a breaking change against an existing registration, or [`LoamError::Sqlite`] if
    /// DDL execution or catalog persistence fails.
    pub fn register<D: Document>(&mut self) -> Result<(), LoamError> {
        self.register_collection(&D::schema())
    }

    /// Declaratively registers (or safely upgrades) a **Collection**'s **Present Table**, indexes,
    /// and `<collection>_meta` view.
    ///
    /// Safe additive changes—adding new nullable fields or new non-unique secondary indexes—are
    /// applied atomically inside a SQLite transaction.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::InvalidSchema`] if the schema defines secondary `UNIQUE` or
    /// `FOREIGN KEY` constraints or attempts a breaking change against an already-registered
    /// schema, or [`LoamError::Sqlite`] if DDL execution or catalog persistence fails.
    pub fn register_collection(&mut self, schema: &CollectionSchema) -> Result<(), LoamError> {
        schema.validate()?;
        let existing_schema = self.catalog.schemas().get(&schema.name).cloned();
        let (target_schema, ddl_statements) = if let Some(existing) = &existing_schema {
            let Some(upgrade) = existing.plan_additive_upgrade(schema)? else {
                return Ok(());
            };
            (upgrade.merged, upgrade.ddl)
        } else {
            if let Some(conflict) = self
                .catalog
                .schemas()
                .keys()
                .find(|k| k.eq_ignore_ascii_case(&schema.name))
            {
                return Err(LoamError::InvalidSchema(format!(
                    "Collection '{}' collides case-insensitively with already-registered Collection '{conflict}'",
                    schema.name
                )));
            }
            (schema.clone(), schema.ddl_statements_for_create())
        };

        // SQLite index names are database-wide and ASCII case-insensitive; prevent silent
        // cross-collection collisions before running DDL.
        for idx in &target_schema.indexes {
            for (other_col, other_schema) in self.catalog.schemas().iter() {
                if other_col == &target_schema.name {
                    continue;
                }
                if let Some(conflict) = other_schema
                    .indexes
                    .iter()
                    .find(|i| i.name.eq_ignore_ascii_case(&idx.name))
                {
                    return Err(LoamError::InvalidSchema(format!(
                        "index '{}' on Collection '{}' collides with index '{}' on Collection '{other_col}'",
                        idx.name, target_schema.name, conflict.name
                    )));
                }
            }
        }

        let schema_blob = target_schema.to_bytes()?;
        let reactor = Arc::clone(&self.reactor);
        let _write_guard = reactor.lock_write();
        let conn = &self.conn;
        let cache = &mut self.cache;
        let apply_res = with_immediate_tx(conn, |conn| {
            cache.sync_in_tx(conn, &reactor)?;
            let doc_meta = cache.doc_meta.ensure_loaded(|| DocMetaStore::load(conn))?;
            if existing_schema.is_none() {
                for check_name in [
                    target_schema.name.as_str(),
                    &format!("{}_meta", target_schema.name),
                ] {
                    let conflict: Option<String> = conn
                        .query_row(
                            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND LOWER(name) = LOWER(?1) LIMIT 1",
                            params![check_name],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(existing_obj) = conflict {
                        return Err(LoamError::InvalidSchema(format!(
                            "cannot register Collection '{}': SQLite object '{existing_obj}' already exists",
                            target_schema.name
                        )));
                    }
                }
            }
            for ddl in &ddl_statements {
                conn.execute_batch(ddl)?;
            }
            if let Some(existing) = &existing_schema {
                promote_extra_fields_on_upgrade(conn, doc_meta, existing, &target_schema)?;
            }
            upsert_collection_schema(conn, &target_schema.name, &schema_blob)
        });
        let col_id = match apply_res {
            Ok(id) => id,
            Err(err) => {
                self.cache
                    .doc_meta
                    .reload_best_effort(|| DocMetaStore::load(&self.conn));
                return Err(err);
            }
        };

        let shared = self.catalog.upsert(target_schema, col_id);
        self.cache.seen_commit_gen =
            reactor.record_catalog_update(Arc::new(self.catalog.clone()))?;
        let mut guard = self
            .hook_state
            .lock()
            .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
        guard.schemas = shared;
        Ok(())
    }

    impl_inherent_read!();
    impl_inherent_write!();

    /// Executes an atomic, panic-safe local read-write transaction over **Collection**s,
    /// returning the closure's value directly.
    ///
    /// All **Document** and field mutations executed via key-addressed methods or raw SQL are
    /// intercepted via SQLite's C `sqlite3_preupdate_hook`, coalesced into a single immutable
    /// [`EventBlock`] anchored to the **Materialized Frontier** (elided on no-op or local-only
    /// transactions), and committed in one SQLite WAL frame.
    ///
    /// # Errors
    ///
    /// Rolls back all SQLite and buffered hook state on error and returns [`LoamError`].
    pub fn tx<F, R>(&mut self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&mut LoamTx<'_>) -> Result<R, LoamError>,
    {
        let reactor = Arc::clone(&self.reactor);
        let _write_guard = reactor.lock_write();
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        if let Err(err) = self.sync_from_worker_in_tx() {
            return Err(self.abort_tx(err));
        }

        let out = {
            let tx_guard = TxAbortGuard {
                conn: &self.conn,
                hook_state: &self.hook_state,
            };
            let lock_ok = if let Ok(mut guard) = self.hook_state.lock() {
                guard.reset_tx();
                guard.capture_enabled = true;
                true
            } else {
                false
            };
            if !lock_ok {
                drop(tx_guard);
                return Err(self.abort_tx(LoamError::Internal("hook_state poisoned".to_string())));
            }
            let mut tx_handle = LoamTx::new(
                tx_guard.conn,
                self.catalog.schemas(),
                &*self.config.clock,
                &self.hook_state,
                &self.query_only_depth,
            );
            let user_res = f(&mut tx_handle);
            tx_guard.disarm_capture();
            match user_res {
                Ok(val) => {
                    tx_guard.keep_open();
                    val
                }
                Err(err) => {
                    drop(tx_guard);
                    self.recover_after_rollback();
                    return Err(err);
                }
            }
        };

        let coalesced_res = {
            let mut guard = self
                .hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.take_coalesced()
        };
        let coalesced = match coalesced_res {
            Ok(c) => c,
            Err(err) => return Err(self.abort_tx(err)),
        };

        if !coalesced.restore_noop_meta.is_empty()
            && let Err(err) = self.restore_noop_inline_meta(&coalesced.restore_noop_meta)
        {
            return Err(self.abort_tx(err));
        }

        if coalesced.mutations.is_empty() {
            if let Err(e) = self.conn.execute_batch("COMMIT;") {
                return Err(self.abort_tx(LoamError::Sqlite(e)));
            }
            return Ok(out);
        }

        match self.seal_local_mutations(coalesced) {
            Ok((next_frontier, block_cid, block_hlc)) => {
                if let Err(e) = self.conn.execute_batch("COMMIT;") {
                    return Err(self.abort_tx(LoamError::Sqlite(e)));
                }
                self.cache.frontier = next_frontier.clone();
                self.cache.seen_commit_gen =
                    reactor.record_local_tx_commit(block_cid, block_hlc, next_frontier)?;
                Ok(out)
            }
            Err(err) => Err(self.abort_tx(err)),
        }
    }

    fn abort_tx(&mut self, err: LoamError) -> LoamError {
        let _ = self.conn.execute_batch("ROLLBACK;");
        self.recover_after_rollback();
        err
    }

    fn restore_noop_inline_meta(
        &self,
        entries: &[(loam_core::Id, InlineMetaRow)],
    ) -> Result<(), LoamError> {
        for (key, meta) in entries {
            let (_, entry) = self.catalog.get_entry(key.collection())?;
            update_inline_meta_row(
                &self.conn,
                &entry.update_inline_meta_sql,
                key.as_str(),
                meta,
            )?;
        }
        Ok(())
    }

    pub(crate) fn sync_from_worker_in_tx(&mut self) -> Result<(), LoamError> {
        self.cache.sync_in_tx(&self.conn, &self.reactor)
    }

    pub(crate) fn recover_after_rollback(&mut self) {
        let conn = &self.conn;
        self.mst.reload_best_effort(|| reload_mst(conn));
        self.cache
            .doc_meta
            .reload_best_effort(|| DocMetaStore::load(conn));
    }

    pub(crate) fn current_hlc(&self) -> Result<Hlc, LoamError> {
        Ok(self.cache.hlc.max(load_max_persisted_hlc(&self.conn)?))
    }

    fn seal_local_mutations(
        &mut self,
        coalesced: CoalescedTx,
    ) -> Result<(BTreeSet<Cid>, Cid, Hlc), LoamError> {
        let conn = &self.conn;
        let mst = self.mst.ensure_loaded(|| reload_mst(conn))?;
        let doc_meta = self
            .cache
            .doc_meta
            .ensure_loaded(|| DocMetaStore::load(conn))?;

        let mut mutations = coalesced.mutations;
        let mut revived_dormant: HashMap<Id, DocState> = HashMap::new();
        for (key, op) in &mut mutations {
            if coalesced.updated_meta.contains_key(key) || matches!(op, DocOp::DeleteDoc) {
                continue;
            }
            let (_, entry) = self.catalog.get_entry(key.collection())?;
            if let Some(blob) = doc_meta.load_dormant_blob(conn, entry.id, key.as_str())? {
                let dormant = DocState::from_bytes(&blob)?;
                dormant.rewrite_revival_op(op);
                revived_dormant.insert(key.clone(), dormant);
            }
        }

        let hlc = self.cache.hlc.tick(self.config.clock.now_ms())?;
        let parents: Vec<Cid> = self.cache.frontier.iter().copied().collect();
        let block = EventBlock::new(parents, mutations, hlc, self.config.node_id)?;
        let stamp = LwwStamp::new(block.hlc_ts, block.node_id);
        let local_peer_id = doc_meta.intern_peer(conn, block.node_id)?;

        for (key, op) in &block.mutations {
            let collection = key.collection();
            let doc_id = key.as_str();
            let (schema, entry) = self.catalog.get_entry(collection)?;
            let collection_id = entry.id;

            match op {
                DocOp::Upsert(_) | DocOp::Patch { .. } => {
                    let inline_meta = if let Some(old_inline) = coalesced.updated_meta.get(key) {
                        doc_meta
                            .advance_live_inline_meta(conn, old_inline, schema, entry, op, stamp)?
                    } else if let Some(mut dormant) = revived_dormant.remove(key) {
                        dormant.apply_doc_op(op, stamp, false);
                        let live_stamps = dormant.to_live_stamps(schema);
                        doc_meta.delete_dormant_row(conn, collection_id, doc_id)?;
                        doc_meta.encode_inline_stamps(conn, &live_stamps, schema)?
                    } else {
                        InlineMetaRow::fresh_live(
                            block.hlc_ts,
                            local_peer_id,
                            schema.fields.len(),
                            false,
                        )?
                    };
                    update_inline_meta_row(
                        conn,
                        &entry.update_inline_meta_sql,
                        doc_id,
                        &inline_meta,
                    )?;
                }
                DocOp::DeleteDoc => {
                    let deleted = coalesced.deleted_docs.get(key).ok_or_else(|| {
                        LoamError::Internal(format!(
                            "missing pre-delete capture for '{collection}:{doc_id}'"
                        ))
                    })?;
                    let old_stamps = doc_meta.decode_inline_stamps(conn, &deleted.meta, schema)?;
                    let mut dormant =
                        DocState::from_live_stamps_and_values(&old_stamps, &deleted.baseline);
                    dormant.apply_delete(stamp, false);
                    let summary = dormant.evaluate(schema);
                    let state_bytes = dormant.to_bytes()?;
                    doc_meta.upsert_dormant_row(
                        conn,
                        collection_id,
                        doc_id,
                        summary,
                        &state_bytes,
                    )?;
                }
            }
        }

        insert_history_block(conn, &mut self.zstd_compressor, &block, local_peer_id, true)?;

        insert_mst_key_in_tx(conn, mst, MstKey::new(block.hlc_ts, block.cid))?;

        let mut next_frontier = BTreeSet::new();
        next_frontier.insert(block.cid);
        save_frontier(conn, &next_frontier)?;

        Ok((next_frontier, block.cid, block.hlc_ts))
    }

    /// Returns the configuration used to open this [`LoamDb`] replica.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::{DEFAULT_WAL_AUTOCHECKPOINT, LoamDb};
    ///
    /// let db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert_eq!(db.config().wal_autocheckpoint, DEFAULT_WAL_AUTOCHECKPOINT);
    /// ```
    #[must_use]
    pub const fn config(&self) -> &LoamConfig {
        &self.config
    }

    /// Returns a transport-agnostic [`LoamSync`] handle for inspecting the **Materialized
    /// Frontier**, exporting delta **EventBlock**s, and loading remote **EventBlock**s.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.sync().frontier().is_empty());
    /// ```
    pub const fn sync(&mut self) -> LoamSync<'_> {
        LoamSync { db: self }
    }

    /// Returns a [`LoamAuthority`] handle for pinning an optional **Authority**, preparing and
    /// applying blind-relay pushes/pulls, advancing the **Stability Horizon**, syncing
    /// `_loam_authority` consensus KV records, and leaving an Authority cleanly.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.authority().authority_id().unwrap().is_none());
    /// ```
    pub const fn authority(&mut self) -> LoamAuthority<'_> {
        LoamAuthority::new(self)
    }

    pub(crate) fn with_mst_store<T>(
        &mut self,
        f: impl FnOnce(&mut Mst, &mut SqliteMstStore<'_>) -> Result<T, CoreError>,
    ) -> Result<T, LoamError> {
        let conn = &self.conn;
        let mst = self.mst.ensure_loaded(|| reload_mst(conn))?;
        let mut store = SqliteMstStore::new(conn);
        Ok(f(mst, &mut store)?)
    }

    pub(crate) fn mst_root_summary(&mut self) -> Result<SubtreeSummary, LoamError> {
        let conn = &self.conn;
        let mst = self.mst.ensure_loaded(|| reload_mst(conn))?;
        Ok(mst.root_summary())
    }

    /// Returns the current counts of causally ready and pending unmaterialized **EventBlock**s in
    /// the reactor.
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
    ///
    /// # Panics
    ///
    /// Does not panic; returns zeroed status if the internal reactor lock were poisoned.
    #[must_use]
    pub fn reactor_status(&self) -> ReactorStatus {
        self.reactor.status()
    }

    /// Starts the optional `std::thread` background WAL materialization worker with default
    /// micro-batching settings (50 blocks / 25ms).
    ///
    /// The worker opens its own dedicated SQLite WAL connection and automatically materializes
    /// causally ready **EventBlock**s as they arrive via [`Self::ingest_blocks`]. Stopping happens
    /// via [`Self::stop_reactor_worker`] or automatically when this [`LoamDb`] is dropped.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let dir = tempfile::tempdir().unwrap();
    /// let mut db = LoamDb::open(dir.path().join("worker.db"), NodeId([1u8; 32])).unwrap();
    /// db.start_reactor_worker().unwrap();
    /// db.stop_reactor_worker().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::WorkerUnavailable`] if this [`LoamDb`] is not file-backed,
    /// [`LoamError::Internal`] if a worker is already running or thread spawning fails, or
    /// [`LoamError::Sqlite`] if the worker WAL connection cannot be opened.
    pub fn start_reactor_worker(&mut self) -> Result<(), LoamError> {
        self.start_reactor_worker_with_config(ReactorWorkerConfig::default())
    }

    /// Starts the optional `std::thread` background WAL materialization worker with custom
    /// [`ReactorWorkerConfig`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use loam_core::NodeId;
    /// use loam_db::{LoamDb, ReactorWorkerConfig};
    ///
    /// let dir = tempfile::tempdir().unwrap();
    /// let mut db = LoamDb::open(dir.path().join("worker_cfg.db"), NodeId([1u8; 32])).unwrap();
    /// db.start_reactor_worker_with_config(ReactorWorkerConfig {
    ///     max_batch_blocks: 50,
    ///     max_batch_wait: Duration::from_millis(25),
    /// })
    /// .unwrap();
    /// db.stop_reactor_worker().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::WorkerUnavailable`] if this [`LoamDb`] is not file-backed,
    /// [`LoamError::Internal`] if a worker is already running or thread spawning fails, or
    /// [`LoamError::Sqlite`] if the worker WAL connection cannot be opened.
    pub fn start_reactor_worker_with_config(
        &mut self,
        config: ReactorWorkerConfig,
    ) -> Result<(), LoamError> {
        if let Some(mut existing) = self.worker.take() {
            if self.reactor.is_worker_alive() {
                self.worker = Some(existing);
                return Err(LoamError::Internal(
                    "background reactor worker is already running".to_string(),
                ));
            }
            let _ = existing.stop(&self.reactor);
            let _ = self.reactor.take_worker_error();
        }
        let Some(path) = &self.db_path else {
            return Err(LoamError::WorkerUnavailable(
                "background reactor worker requires a file-backed LoamDb".to_string(),
            ));
        };

        let worker_conn = Connection::open(path)?;
        worker_conn.set_prepared_statement_cache_capacity(STMT_CACHE_CAPACITY);
        worker_conn.pragma_update(None, "busy_timeout", 5000)?;
        configure_wal_pragmas(&worker_conn, &self.config, false)?;

        let initial_gen = self.reactor.commit_gen()?;
        let handle = ReactorWorkerHandle::spawn(
            worker_conn,
            Arc::clone(&self.reactor),
            config,
            initial_gen,
        )?;
        self.worker = Some(handle);
        Ok(())
    }

    /// Signals the background WAL reactor worker to shut down, joins its thread, and returns any
    /// error encountered by the worker.
    ///
    /// Calling this method when no worker is running is a no-op and returns `Ok(())`.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// db.stop_reactor_worker().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the background worker exited with an error or panicked.
    pub fn stop_reactor_worker(&mut self) -> Result<(), LoamError> {
        if let Some(mut handle) = self.worker.take() {
            return handle.stop(&self.reactor);
        }
        Ok(())
    }

    /// Verifies, deduplicates, and crash-safely persists incoming remote [`EventBlock`]s into
    /// `_loam_history_log` (`is_materialized = 0`) and the **MST** in a single WAL transaction,
    /// enqueuing causally ready blocks and parking blocks with missing parents in `PendingPool`.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::{LoamDb, ReactorIngestReport};
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// let report = db.ingest_blocks(Vec::new()).unwrap();
    /// assert_eq!(report, ReactorIngestReport::default());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Core`] if any block fails CID or structural verification,
    /// [`LoamError::CausalViolation`] if any parent-child edge violates `parent.hlc_ts < child.hlc_ts`,
    /// or [`LoamError::Sqlite`] if persistence fails.
    pub fn ingest_blocks(
        &mut self,
        blocks: impl IntoIterator<Item = EventBlock>,
    ) -> Result<ReactorIngestReport, LoamError> {
        let incoming: Vec<EventBlock> = blocks.into_iter().collect();
        if incoming.is_empty() {
            return Ok(ReactorIngestReport::default());
        }
        let reactor = Arc::clone(&self.reactor);
        let write_guard = reactor.lock_write();
        let (_new_cids, report) =
            self.ingest_blocks_locked(&reactor, &write_guard, incoming, true)?;
        Ok(report)
    }

    /// Atomically ingests `blocks` and drains all causally ready blocks under one continuous
    /// `write_lock` guard so a running background reactor worker cannot interleave between staging
    /// and materialization.
    pub(crate) fn load_blocks_atomic(
        &mut self,
        blocks: impl IntoIterator<Item = EventBlock>,
    ) -> Result<IngestReport, LoamError> {
        let incoming: Vec<EventBlock> = blocks.into_iter().collect();
        let reactor = Arc::clone(&self.reactor);
        let write_guard = reactor.lock_write();
        self.load_blocks_atomic_locked(&reactor, &write_guard, incoming)
    }

    pub(crate) fn load_blocks_atomic_locked(
        &mut self,
        reactor: &ReactorShared,
        write_guard: &MutexGuard<'_, ()>,
        incoming: Vec<EventBlock>,
    ) -> Result<IngestReport, LoamError> {
        if incoming.is_empty() {
            return Ok(IngestReport::default());
        }

        for block in &incoming {
            for key in block.mutations.keys() {
                let (schema, _) = self.catalog.get_entry(key.collection())?;
                if !schema.replicated {
                    return Err(LoamError::InvalidSchema(format!(
                        "cannot materialize remote EventBlock into local-only Collection '{}'",
                        schema.name
                    )));
                }
            }
        }

        let (new_cids, staged) =
            self.ingest_blocks_locked(reactor, write_guard, incoming, false)?;
        if new_cids.is_empty() {
            return Ok(IngestReport {
                applied: 0,
                pending: 0,
                duplicates: staged.duplicates,
            });
        }

        let mut applied = 0usize;
        while let Some((batch_applied, next_frontier)) = reactor
            .execute_materialization_batch_locked(
                write_guard,
                &self.conn,
                Some(&self.catalog),
                &mut self.cache.doc_meta,
                &mut self.cache.seen_commit_gen,
                DEFAULT_REACTOR_BATCH_BLOCKS,
            )?
        {
            self.cache.frontier = next_frontier;
            applied += batch_applied;
        }

        let pending = reactor.count_pending(&new_cids)?;
        Ok(IngestReport {
            applied,
            pending,
            duplicates: staged.duplicates,
        })
    }

    fn validate_remote_block_hlc(
        &self,
        block_hlc: Hlc,
        checked_hlc: &mut Hlc,
    ) -> Result<(), LoamError> {
        if block_hlc.physical_ms == u64::MAX {
            return Err(LoamError::Core(CoreError::InvalidHlc(
                "HLC physical_ms u64::MAX is reserved".to_string(),
            )));
        }
        if let Some(max_drift) = self.config.max_clock_drift_ms {
            checked_hlc.observe_bounded(block_hlc, self.config.clock.now_ms(), max_drift)?;
        } else {
            checked_hlc.observe(block_hlc);
        }
        Ok(())
    }

    fn ingest_blocks_locked(
        &mut self,
        reactor: &ReactorShared,
        _write_guard: &MutexGuard<'_, ()>,
        incoming: Vec<EventBlock>,
        wake_worker: bool,
    ) -> Result<(Vec<Cid>, ReactorIngestReport), LoamError> {
        let validated = reactor.validate_and_filter_batch(incoming)?;
        let duplicates = validated.duplicates;
        let mut all_admitted = validated.admitted;
        let quarantined = validated.quarantined;
        if all_admitted.is_empty() && quarantined.is_empty() {
            return Ok((
                Vec::new(),
                ReactorIngestReport {
                    ready: 0,
                    pending: 0,
                    duplicates,
                },
            ));
        }

        let mut checked_hlc = self.cache.hlc;
        for block in &all_admitted {
            self.validate_remote_block_hlc(block.hlc_ts, &mut checked_hlc)?;
        }
        for (q_block, _) in &quarantined {
            self.validate_remote_block_hlc(q_block.hlc_ts, &mut checked_hlc)?;
        }

        let unblocked_candidates = reactor.collect_unblocked_rejected_cids(&all_admitted)?;

        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        if let Err(err) = self.sync_from_worker_in_tx() {
            return Err(self.abort_tx(err));
        }
        let persist_res = (|| -> Result<Hlc, LoamError> {
            let conn = &self.conn;
            for (q_block, reason) in &quarantined {
                insert_rejected_block_in_tx(conn, q_block, reason.as_str())?;
            }
            if !unblocked_candidates.is_empty() {
                let candidates = load_rejected_blocks_by_cids(conn, &unblocked_candidates)?;
                let readmitted = reactor.filter_valid_readmitted(candidates, &all_admitted)?;
                for block in readmitted {
                    if self
                        .validate_remote_block_hlc(block.hlc_ts, &mut checked_hlc)
                        .is_ok()
                    {
                        all_admitted.push(block);
                    }
                }
            }
            if !all_admitted.is_empty() {
                let mst = self.mst.ensure_loaded(|| reload_mst(conn))?;
                let doc_meta = self
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;

                for block in &all_admitted {
                    delete_rejected_block_in_tx(conn, block.cid)?;
                    let peer_id = doc_meta.intern_peer(conn, block.node_id)?;
                    insert_history_block(conn, &mut self.zstd_compressor, block, peer_id, false)?;
                }
                insert_mst_keys_in_tx(
                    conn,
                    mst,
                    all_admitted.iter().map(|b| MstKey::new(b.hlc_ts, b.cid)),
                )?;
            }
            Ok(checked_hlc)
        })();

        let final_hlc = match persist_res {
            Ok(hlc) => hlc,
            Err(err) => return Err(self.abort_tx(err)),
        };
        if let Err(err) = self.conn.execute_batch("COMMIT;") {
            return Err(self.abort_tx(LoamError::Sqlite(err)));
        }

        self.cache.hlc = final_hlc;
        let new_cids: Vec<Cid> = all_admitted.iter().map(|b| b.cid).collect();
        let (ready, pending, next_gen) =
            reactor.register_ingested_batch(&all_admitted, &quarantined, wake_worker)?;
        self.cache.seen_commit_gen = next_gen;

        Ok((
            new_cids,
            ReactorIngestReport {
                ready,
                pending,
                duplicates,
            },
        ))
    }

    /// Materializes up to `max_blocks` causally ready **EventBlock**s from `ReadyQueue` in a
    /// single atomic SQLite WAL transaction in ascending `(hlc_ts, cid)` topological order.
    ///
    /// Updates **Present Table**s (including inline `_loam_*` CRDT metadata),
    /// `_loam_dormant_state`, `_loam_history_log.is_materialized = 1`, and the
    /// **Materialized Frontier**, then cascades newly unblocked dependents from `PendingPool`
    /// into `ReadyQueue`.
    ///
    /// Returns the number of **EventBlock**s materialized (`0` when no causally ready blocks are
    /// queued or `max_blocks == 0`).
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert_eq!(db.materialize_step(50).unwrap(), 0);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if a referenced **Collection** is unregistered or local-only, or if
    /// SQLite fails while applying or committing the batch (in which case all SQLite and reactor
    /// state rolls back atomically).
    pub fn materialize_step(&mut self, max_blocks: usize) -> Result<usize, LoamError> {
        let reactor = Arc::clone(&self.reactor);
        let Some((applied, next_frontier)) = reactor.execute_materialization_batch(
            &self.conn,
            Some(&self.catalog),
            &mut self.cache.doc_meta,
            &mut self.cache.seen_commit_gen,
            max_blocks,
        )?
        else {
            return Ok(0);
        };
        self.cache.frontier = next_frontier;
        Ok(applied)
    }

    /// Repeatedly drains all currently causally ready **EventBlock**s (including cascaded
    /// dependents) until `ReadyQueue` is empty, returning the total count materialized.
    ///
    /// Blocks in `PendingPool` with missing causal ancestors remain parked and do not block
    /// ready subgraphs.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert_eq!(db.flush_reactor().unwrap(), 0);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if any ready batch fails to materialize or commit.
    pub fn flush_reactor(&mut self) -> Result<usize, LoamError> {
        let mut total = 0usize;
        loop {
            let applied = self.materialize_step(DEFAULT_REACTOR_BATCH_BLOCKS)?;
            if applied == 0 {
                return Ok(total);
            }
            total += applied;
        }
    }

    /// Returns the 32-byte canonical SHA-256 root hash of the replica's **MST**.
    ///
    /// Two replicas containing identical sets of [`EventBlock`]s in `_loam_history_log` always
    /// produce the same root hash regardless of write order.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{EMPTY_ROOT_HASH, NodeId};
    /// use loam_db::LoamDb;
    ///
    /// let db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert_eq!(db.sync_root_hash().unwrap(), EMPTY_ROOT_HASH);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta['mst_meta']` cannot be queried or contains malformed
    /// metadata.
    pub fn sync_root_hash(&self) -> Result<[u8; 32], LoamError> {
        read_sync_root_hash(&self.conn)
    }

    /// Queries the replica's **MST** over inclusive 42-byte [`MstKey`] bounds
    /// `[lower, upper]` in ascending `(hlc_ts, cid)` order, backed by the hot 512-node LRU cache
    /// and pinned right spine.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{FieldType, Fields, NodeId};
    /// use loam_db::{CollectionSchema, FieldDef, LoamDb};
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// db.register_collection(
    ///     &CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false)),
    /// )
    /// .unwrap();
    /// db.create_raw("notes", &Fields::new().set("body", "hello")).unwrap();
    /// assert_eq!(db.mst_range(None, None).unwrap().len(), 1);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if loading or verifying a backing `_mst_nodes` page fails.
    pub fn mst_range(
        &mut self,
        lower: Option<MstKey>,
        upper: Option<MstKey>,
    ) -> Result<Vec<MstRangeEntry>, LoamError> {
        self.with_mst_store(|mst, store| mst.range_with_node_meta(store, lower, upper))
    }

    /// Reconstructs `_mst_nodes` and `_loam_meta['mst_meta']` in $O(n)$ linear time from
    /// `_loam_history_log`
    /// via a sorted right-spine pass and returns the resulting canonical 32-byte `sync_root_hash`.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{EMPTY_ROOT_HASH, NodeId};
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert_eq!(db.rebuild_mst().unwrap(), EMPTY_ROOT_HASH);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_history_log` contains malformed keys or SQLite persistence
    /// fails.
    pub fn rebuild_mst(&mut self) -> Result<[u8; 32], LoamError> {
        let reactor = Arc::clone(&self.reactor);
        let _write_guard = reactor.lock_write();
        let rebuilt = rebuild_mst_tx(&self.conn)?;
        let hash = rebuilt.root_hash();
        self.mst.replace(rebuilt);
        Ok(hash)
    }

    /// Checkpoints the SQLite Write-Ahead Log using `mode` (`PRAGMA wal_checkpoint(...)`).
    ///
    /// On an in-memory database (where WAL mode is inactive), SQLite returns `log_frames = -1`
    /// and `checkpointed_frames = -1` with `busy = false`.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::{LoamDb, WalCheckpointMode};
    ///
    /// let dir = tempfile::tempdir().unwrap();
    /// let mut db = LoamDb::open(dir.path().join("ckpt.db"), NodeId([1u8; 32])).unwrap();
    /// let status = db.wal_checkpoint(WalCheckpointMode::Truncate).unwrap();
    /// assert!(!status.busy);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Sqlite`] if SQLite cannot execute the checkpoint pragma.
    pub fn wal_checkpoint(
        &mut self,
        mode: WalCheckpointMode,
    ) -> Result<WalCheckpointStatus, LoamError> {
        let reactor = Arc::clone(&self.reactor);
        let _write_guard = matches!(
            mode,
            WalCheckpointMode::Full | WalCheckpointMode::Restart | WalCheckpointMode::Truncate
        )
        .then(|| reactor.lock_write());
        let (busy, log_frames, checkpointed_frames): (i32, i32, i32) =
            self.conn.query_row(mode.pragma_sql(), [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        Ok(WalCheckpointStatus {
            busy: busy != 0,
            log_frames,
            checkpointed_frames,
        })
    }

    /// Rebuilds and compacts the SQLite database file in place (`VACUUM;`), reclaiming free pages
    /// without emitting **EventBlock**s or invalidating in-memory caches.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// db.vacuum().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Sqlite`] if SQLite cannot complete `VACUUM` (e.g. an active concurrent
    /// transaction holds a lock or disk space is insufficient).
    pub fn vacuum(&mut self) -> Result<(), LoamError> {
        let reactor = Arc::clone(&self.reactor);
        let _write_guard = reactor.lock_write();
        self.conn.execute_batch("VACUUM;")?;
        Ok(())
    }

    /// Opens an independent read-only SQLite WAL [`LoamReader`] (`PRAGMA query_only = ON`).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::ReaderUnavailable`] if this [`LoamDb`] is not file-backed.
    pub fn open_reader(&self) -> Result<LoamReader, LoamError> {
        let Some(path) = &self.db_path else {
            return Err(LoamError::ReaderUnavailable(
                "concurrent WAL reader requires a file-backed LoamDb".to_string(),
            ));
        };
        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.set_prepared_statement_cache_capacity(STMT_CACHE_CAPACITY);
        reader.pragma_update(None, "query_only", true)?;
        reader.pragma_update(None, "busy_timeout", 5000)?;
        let schemas = load_registered_schemas(&reader)?;
        Ok(LoamReader::new(reader, schemas))
    }
}

impl Drop for LoamDb {
    fn drop(&mut self) {
        if let Some(mut handle) = self.worker.take() {
            let _ = handle.stop(&self.reactor);
        }
    }
}

impl sealed::ReaderSealed for LoamDb {
    fn read_ctx(&self) -> sealed::DocReadCtx<'_> {
        sealed::DocReadCtx {
            conn: &self.conn,
            schemas: sealed::SchemaSource::Borrowed(self.catalog.schemas()),
            query_only_depth: Some(&self.query_only_depth),
        }
    }
}

impl Reader for LoamDb {}

impl sealed::WriterSealed for LoamDb {
    fn with_write_tx<F, R>(&mut self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&mut LoamTx<'_>) -> Result<R, LoamError>,
    {
        self.tx(f)
    }
}

impl Writer for LoamDb {}

fn configure_wal_pragmas(
    conn: &Connection,
    config: &LoamConfig,
    set_journal_mode: bool,
) -> Result<(), LoamError> {
    if set_journal_mode {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", config.synchronous.pragma_str())?;
    let clamped_ckpt = i32::try_from(config.wal_autocheckpoint).unwrap_or(i32::MAX);
    conn.pragma_update(None, "wal_autocheckpoint", clamped_ckpt)?;
    Ok(())
}

struct TxAbortGuard<'a> {
    conn: &'a Connection,
    hook_state: &'a Arc<Mutex<HookState>>,
}

impl TxAbortGuard<'_> {
    fn disarm_capture(&self) {
        if let Ok(mut guard) = self.hook_state.lock() {
            guard.capture_enabled = false;
        }
    }

    fn keep_open(self) {
        std::mem::forget(self);
    }
}

impl Drop for TxAbortGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.hook_state.lock() {
            guard.capture_enabled = false;
            guard.reset_tx();
        }
        let _ = self.conn.execute_batch("ROLLBACK;");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use loam_core::{FieldType, Fields, NodeId};
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    use crate::{CollectionSchema, FieldDef, LoamDb};

    #[test]
    fn seal_local_mutations_executes_zero_selects_for_live_rows() {
        let mut db = LoamDb::open_in_memory(NodeId([0x44; 32])).expect("open");
        db.register_collection(
            &CollectionSchema::new("items")
                .field(FieldDef::new("title", FieldType::Text, false))
                .field(FieldDef::new("score", FieldType::Integer, false)),
        )
        .expect("register");

        // Warmup write interns the local peer once in `_loam_peers`.
        let warmup_id = db
            .create_raw("items", &Fields::new().set("title", "warm").set("score", 1))
            .expect("warmup create");

        // Install a SQLite authorizer and clear the statement cache so any SELECT prepared
        // during live insert or live update (including `seal_local_mutations`) is counted.
        db.conn.flush_prepared_statement_cache();
        let select_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&select_count);
        db.conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            if matches!(ctx.action, AuthAction::Select) {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            Authorization::Allow
        }));

        let id2 = db
            .create_raw("items", &Fields::new().set("title", "live").set("score", 2))
            .expect("live create");
        db.patch(&id2, Fields::new().set("score", 3))
            .expect("live patch");
        db.patch(&warmup_id, Fields::new().set("title", "warm2"))
            .expect("live patch warmup");

        assert_eq!(
            select_count.load(Ordering::SeqCst),
            0,
            "live insert and live patch must execute zero SQL SELECT statements (including in seal_local_mutations)"
        );
    }
}
