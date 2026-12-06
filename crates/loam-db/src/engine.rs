use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use loam_core::codec::{decode_parents, encode_parents};
use loam_core::{
    Cid, Clock, CoreError, DocOp, EventBlock, Hlc, LwwStamp, Mst, MstKey, MstRangeEntry, NodeId,
    SystemClock,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::doc_state::{DocStamps, DocState, InlineMetaRow};
use crate::document::Document;
use crate::error::LoamError;
use crate::hooks::{CoalescedTx, HookState, install_hooks};
use crate::mst_store::{
    SqliteMstStore, init_mst_tables, insert_mst_key_in_tx, load_or_heal_mst, read_sync_root_hash,
    rebuild_mst_tx, reload_mst,
};
use crate::ops::{Reader, Writer, impl_inherent_read, impl_inherent_write, sealed};
use crate::reader::LoamReader;
use crate::schema::{
    CollectionSchema, DOC_ID_COLUMN, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COLUMN, LOAM_HLC_COLUMN,
    LOAM_PEER_COLUMN,
};
use crate::tx::LoamTx;

const OPS_BLOB_TAG_RAW: u8 = 0x00;
const OPS_BLOB_TAG_ZSTD: u8 = 0x01;
const OPS_ZSTD_LEVEL: i32 = 3;

#[derive(Debug, Default)]
struct PeerCache {
    node_to_id: HashMap<NodeId, i64>,
    id_to_node: HashMap<i64, NodeId>,
}

impl PeerCache {
    fn load(conn: &Connection) -> Result<Self, LoamError> {
        let mut cache = Self::default();
        let mut stmt = conn.prepare("SELECT peer_id, node_id FROM _loam_peers")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (peer_id, node_bytes) = row?;
            let node_id = NodeId::from_slice(&node_bytes)?;
            cache.node_to_id.insert(node_id, peer_id);
            cache.id_to_node.insert(peer_id, node_id);
        }
        Ok(cache)
    }

    fn intern(&mut self, conn: &Connection, node_id: NodeId) -> Result<i64, CoreError> {
        if let Some(&id) = self.node_to_id.get(&node_id) {
            return Ok(id);
        }
        let mut insert_stmt = conn
            .prepare_cached("INSERT OR IGNORE INTO _loam_peers (node_id) VALUES (?1)")
            .map_err(|e| CoreError::InvalidEncoding(format!("sqlite peer insert: {e}")))?;
        insert_stmt
            .execute(params![node_id.0.as_slice()])
            .map_err(|e| CoreError::InvalidEncoding(format!("sqlite peer insert exec: {e}")))?;
        let mut select_stmt = conn
            .prepare_cached("SELECT peer_id FROM _loam_peers WHERE node_id = ?1")
            .map_err(|e| CoreError::InvalidEncoding(format!("sqlite peer select: {e}")))?;
        let peer_id: i64 = select_stmt
            .query_row(params![node_id.0.as_slice()], |r| r.get(0))
            .map_err(|e| CoreError::InvalidEncoding(format!("sqlite peer select exec: {e}")))?;
        self.node_to_id.insert(node_id, peer_id);
        self.id_to_node.insert(peer_id, node_id);
        Ok(peer_id)
    }

    fn resolve(&mut self, conn: &Connection, peer_id: i64) -> Result<NodeId, CoreError> {
        if let Some(&node_id) = self.id_to_node.get(&peer_id) {
            return Ok(node_id);
        }
        let mut select_stmt = conn
            .prepare_cached("SELECT node_id FROM _loam_peers WHERE peer_id = ?1")
            .map_err(|e| CoreError::InvalidEncoding(format!("sqlite peer resolve: {e}")))?;
        let node_bytes: Vec<u8> = select_stmt
            .query_row(params![peer_id], |r| r.get(0))
            .map_err(|e| {
                CoreError::InvalidEncoding(format!("unknown interned peer_id {peer_id}: {e}"))
            })?;
        let node_id = NodeId::from_slice(&node_bytes)?;
        self.node_to_id.insert(node_id, peer_id);
        self.id_to_node.insert(peer_id, node_id);
        Ok(node_id)
    }
}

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
}

impl std::fmt::Debug for LoamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoamConfig")
            .field("node_id", &self.node_id)
            .field("synchronous", &self.synchronous)
            .field("wal_autocheckpoint", &self.wal_autocheckpoint)
            .finish_non_exhaustive()
    }
}

impl LoamConfig {
    /// Creates a default configuration for `node_id` using [`SystemClock`],
    /// [`WalSynchronous::Normal`], and [`DEFAULT_WAL_AUTOCHECKPOINT`].
    #[must_use]
    pub fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            clock: Arc::new(SystemClock),
            synchronous: WalSynchronous::Normal,
            wal_autocheckpoint: DEFAULT_WAL_AUTOCHECKPOINT,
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
    conn: Connection,
    db_path: Option<PathBuf>,
    config: LoamConfig,
    hlc: Hlc,
    hook_state: Arc<Mutex<HookState>>,
    schemas: Arc<HashMap<String, CollectionSchema>>,
    collection_ids: HashMap<String, i64>,
    peers: PeerCache,
    has_dormant: bool,
    caches_need_reload: bool,
    frontier: BTreeSet<Cid>,
    mst: Mst,
    mst_needs_reload: bool,
    query_only_depth: Cell<usize>,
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
        conn.pragma_update(None, "busy_timeout", 5000)?;
        check_or_init_storage_format_version(&conn)?;

        if db_path.is_some() {
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "synchronous", config.synchronous.pragma_str())?;
            let clamped_ckpt = i32::try_from(config.wal_autocheckpoint).unwrap_or(i32::MAX);
            conn.pragma_update(None, "wal_autocheckpoint", clamped_ckpt)?;
        }

        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let init_res = (|| -> Result<(), LoamError> {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS _loam_peers (
                    peer_id INTEGER PRIMARY KEY,
                    node_id BLOB NOT NULL UNIQUE
                ) STRICT;

                CREATE TABLE IF NOT EXISTS _loam_history_log (
                    cid BLOB PRIMARY KEY NOT NULL,
                    parents_blob BLOB NOT NULL,
                    ops_blob BLOB NOT NULL,
                    hlc_ts BLOB NOT NULL,
                    peer_id INTEGER NOT NULL,
                    is_stable INTEGER NOT NULL DEFAULT 0,
                    is_materialized INTEGER NOT NULL DEFAULT 0
                ) STRICT;
                CREATE INDEX IF NOT EXISTS idx_loam_history_hlc ON _loam_history_log(hlc_ts, cid);
                CREATE INDEX IF NOT EXISTS idx_loam_history_pending ON _loam_history_log(hlc_ts) WHERE is_materialized = 0;

                CREATE TABLE IF NOT EXISTS _loam_dormant_state (
                    collection_id INTEGER NOT NULL,
                    doc_id TEXT NOT NULL,
                    updated_hlc BLOB NOT NULL,
                    updated_peer_id INTEGER NOT NULL,
                    is_stable INTEGER NOT NULL DEFAULT 0,
                    state_blob BLOB NOT NULL,
                    PRIMARY KEY (collection_id, doc_id)
                ) STRICT, WITHOUT ROWID;

                CREATE TABLE IF NOT EXISTS _loam_collections (
                    collection_id INTEGER PRIMARY KEY,
                    collection TEXT NOT NULL UNIQUE,
                    schema_blob BLOB NOT NULL
                ) STRICT;

                CREATE TABLE IF NOT EXISTS _loam_meta (
                    key TEXT PRIMARY KEY NOT NULL,
                    value BLOB NOT NULL
                ) STRICT;",
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO _loam_meta (key, value) VALUES ('storage_format_version', ?1)",
                params![STORAGE_FORMAT_VERSION.to_be_bytes().as_slice()],
            )?;
            init_mst_tables(&conn)?;
            conn.execute_batch("COMMIT;")?;
            Ok(())
        })();
        if let Err(err) = init_res {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(err);
        }

        let mst = load_or_heal_mst(&conn)?;

        let hook_state = Arc::new(Mutex::new(HookState::default()));
        install_hooks(&conn, &hook_state);

        let (loaded_schemas, collection_ids) = load_registered_collections_with_ids(&conn)?;
        let schemas = Arc::new(loaded_schemas);
        {
            let mut guard = hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.schemas = Arc::clone(&schemas);
        }

        let peers = PeerCache::load(&conn)?;
        let has_dormant = load_has_dormant(&conn)?;

        let max_hlc_blob: Option<Vec<u8>> =
            conn.query_row("SELECT MAX(hlc_ts) FROM _loam_history_log", [], |r| {
                r.get(0)
            })?;
        let hlc = match max_hlc_blob {
            Some(bytes) => Hlc::from_slice(&bytes)?,
            None => Hlc::ZERO,
        };

        let frontier = load_frontier(&conn)?;

        Ok(Self {
            conn,
            db_path,
            config,
            hlc,
            hook_state,
            schemas,
            collection_ids,
            peers,
            has_dormant,
            caches_need_reload: false,
            frontier,
            mst,
            mst_needs_reload: false,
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

    /// Declaratively registers (or safely upgrades) a **Collection**'s pure-domain **Present
    /// Table**, indexes, and `<collection>_meta` view.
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
        let (target_schema, ddl_statements) = if let Some(existing) = self.schemas.get(&schema.name)
        {
            let Some(upgrade) = existing.plan_additive_upgrade(schema)? else {
                return Ok(());
            };
            (upgrade.merged, upgrade.ddl)
        } else {
            if let Some(conflict) = self
                .schemas
                .keys()
                .find(|k| k.eq_ignore_ascii_case(&schema.name))
            {
                return Err(LoamError::InvalidSchema(format!(
                    "Collection '{}' collides case-insensitively with already-registered Collection '{conflict}'",
                    schema.name
                )));
            }
            (schema.clone(), schema.ddl_statements())
        };

        // SQLite index names are database-wide and ASCII case-insensitive; prevent silent
        // cross-collection collisions before running DDL.
        for idx in &target_schema.indexes {
            for (other_col, other_schema) in self.schemas.iter() {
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
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let apply_res = (|| -> Result<i64, LoamError> {
            for ddl in &ddl_statements {
                self.conn.execute_batch(ddl)?;
            }
            self.conn.execute(
                "INSERT INTO _loam_collections (collection, schema_blob) VALUES (?1, ?2)
                 ON CONFLICT(collection) DO UPDATE SET schema_blob = excluded.schema_blob",
                params![target_schema.name, schema_blob],
            )?;
            let col_id: i64 = self.conn.query_row(
                "SELECT collection_id FROM _loam_collections WHERE collection = ?1",
                params![target_schema.name],
                |r| r.get(0),
            )?;
            self.conn.execute_batch("COMMIT;")?;
            Ok(col_id)
        })();
        let col_id = match apply_res {
            Ok(id) => id,
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        };

        self.collection_ids
            .insert(target_schema.name.clone(), col_id);
        let mut next_schemas = (*self.schemas).clone();
        next_schemas.insert(target_schema.name.clone(), target_schema);
        let shared = Arc::new(next_schemas);
        self.schemas = Arc::clone(&shared);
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
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        {
            let mut guard = self
                .hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.reset_tx();
            guard.capture_enabled = true;
        }

        let out = {
            let tx_guard = TxAbortGuard {
                conn: &self.conn,
                hook_state: &self.hook_state,
            };
            let mut tx_handle = LoamTx::new(
                tx_guard.conn,
                &self.schemas,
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
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                self.recover_after_rollback();
                return Err(err);
            }
        };

        if !coalesced.restore_noop_meta.is_empty()
            && let Err(err) = self.restore_noop_inline_meta(&coalesced.restore_noop_meta)
        {
            let _ = self.conn.execute_batch("ROLLBACK;");
            self.recover_after_rollback();
            return Err(err);
        }

        if coalesced.mutations.is_empty() {
            if let Err(e) = self.conn.execute_batch("COMMIT;") {
                let _ = self.conn.execute_batch("ROLLBACK;");
                self.recover_after_rollback();
                return Err(LoamError::Sqlite(e));
            }
            return Ok(out);
        }

        match self.seal_local_mutations(coalesced) {
            Ok(next_frontier) => {
                if let Err(e) = self.conn.execute_batch("COMMIT;") {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    self.recover_after_rollback();
                    return Err(LoamError::Sqlite(e));
                }
                self.frontier = next_frontier;
                Ok(out)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                self.recover_after_rollback();
                Err(err)
            }
        }
    }

    fn restore_noop_inline_meta(
        &self,
        entries: &[(loam_core::Id, InlineMetaRow)],
    ) -> Result<(), LoamError> {
        for (key, meta) in entries {
            let collection = key.collection();
            let schema = self.schemas.get(collection).ok_or_else(|| {
                LoamError::UnknownSchemaItem(format!("unregistered Collection '{collection}'"))
            })?;
            update_inline_meta_row(&self.conn, &schema.name, key.as_str(), meta)?;
        }
        Ok(())
    }

    fn recover_after_rollback(&mut self) {
        match reload_mst(&self.conn) {
            Ok(reloaded) => {
                self.mst = reloaded;
                self.mst_needs_reload = false;
            }
            Err(_) => {
                self.mst_needs_reload = true;
            }
        }
        match (PeerCache::load(&self.conn), load_has_dormant(&self.conn)) {
            (Ok(peers), Ok(has_dormant)) => {
                self.peers = peers;
                self.has_dormant = has_dormant;
                self.caches_need_reload = false;
            }
            _ => {
                self.caches_need_reload = true;
            }
        }
    }

    fn ensure_mst_loaded(&mut self) -> Result<(), LoamError> {
        if self.mst_needs_reload {
            self.mst = reload_mst(&self.conn)?;
            self.mst_needs_reload = false;
        }
        Ok(())
    }

    fn ensure_caches_loaded(&mut self) -> Result<(), LoamError> {
        if self.caches_need_reload {
            self.peers = PeerCache::load(&self.conn)?;
            self.has_dormant = load_has_dormant(&self.conn)?;
            self.caches_need_reload = false;
        }
        Ok(())
    }

    fn seal_local_mutations(&mut self, coalesced: CoalescedTx) -> Result<BTreeSet<Cid>, LoamError> {
        self.ensure_mst_loaded()?;
        self.ensure_caches_loaded()?;
        let hlc = self.hlc.tick(self.config.clock.now_ms())?;
        let parents: Vec<Cid> = self.frontier.iter().copied().collect();
        let block = EventBlock::new(parents, coalesced.mutations, hlc, self.config.node_id)?;
        let stamp = LwwStamp::new(block.hlc_ts, block.node_id);
        let local_peer_id = self.peers.intern(&self.conn, block.node_id)?;

        for (key, op) in &block.mutations {
            let collection = key.collection();
            let doc_id = key.as_str();
            let schema = self.schemas.get(collection).ok_or_else(|| {
                LoamError::UnknownSchemaItem(format!("unregistered Collection '{collection}'"))
            })?;
            let collection_id = *self.collection_ids.get(collection).ok_or_else(|| {
                LoamError::UnknownSchemaItem(format!("missing collection_id for '{collection}'"))
            })?;

            match op {
                DocOp::Upsert(changed_fields) => {
                    let inline_meta = if let Some(old_inline) = coalesced.pre_tx_meta.get(key) {
                        let mut stamps =
                            DocStamps::from_inline_meta(old_inline, schema, &mut |pid| {
                                self.peers.resolve(&self.conn, pid)
                            })?;
                        stamps.apply_field_stamps(changed_fields.keys().cloned(), stamp, false);
                        stamps
                            .to_inline_meta(schema, &mut |nid| self.peers.intern(&self.conn, nid))?
                    } else {
                        let dormant_blob: Option<Vec<u8>> = if self.has_dormant {
                            let mut stmt = self.conn.prepare_cached(
                                "SELECT state_blob FROM _loam_dormant_state
                                 WHERE collection_id = ?1 AND doc_id = ?2",
                            )?;
                            stmt.query_row(params![collection_id, doc_id], |r| r.get(0))
                                .optional()?
                        } else {
                            None
                        };
                        if let Some(blob) = dormant_blob {
                            let mut dormant = DocState::from_bytes(&blob)?;
                            dormant.apply_upsert(changed_fields, stamp, false);
                            let live_stamps = dormant.into_live_stamps(schema);
                            let mut del_stmt = self.conn.prepare_cached(
                                "DELETE FROM _loam_dormant_state
                                 WHERE collection_id = ?1 AND doc_id = ?2",
                            )?;
                            del_stmt.execute(params![collection_id, doc_id])?;
                            self.has_dormant = load_has_dormant(&self.conn)?;
                            live_stamps.to_inline_meta(schema, &mut |nid| {
                                self.peers.intern(&self.conn, nid)
                            })?
                        } else {
                            InlineMetaRow::fresh_live(
                                block.hlc_ts,
                                local_peer_id,
                                schema.fields.len(),
                                false,
                            )?
                        }
                    };

                    update_inline_meta_row(&self.conn, &schema.name, doc_id, &inline_meta)?;
                }
                DocOp::DeleteDoc => {
                    let old_inline = coalesced.pre_tx_meta.get(key).ok_or_else(|| {
                        LoamError::Internal(format!(
                            "missing pre-delete inline metadata for '{collection}:{doc_id}'"
                        ))
                    })?;
                    let old_values = coalesced.deleted_baselines.get(key).ok_or_else(|| {
                        LoamError::Internal(format!(
                            "missing pre-delete domain baseline for '{collection}:{doc_id}'"
                        ))
                    })?;
                    let old_stamps = DocStamps::from_inline_meta(old_inline, schema, &mut |pid| {
                        self.peers.resolve(&self.conn, pid)
                    })?;
                    let mut dormant =
                        DocState::from_live_stamps_and_values(&old_stamps, old_values);
                    dormant.apply_delete(stamp, false);
                    let summary = dormant.evaluate(schema);
                    let updated_peer_id = self.peers.intern(&self.conn, summary.updated_by)?;
                    let state_bytes = dormant.to_bytes()?;
                    let mut ins_dormant = self.conn.prepare_cached(
                        "INSERT INTO _loam_dormant_state
                         (collection_id, doc_id, updated_hlc, updated_peer_id, is_stable, state_blob)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT(collection_id, doc_id) DO UPDATE SET
                            updated_hlc = excluded.updated_hlc,
                            updated_peer_id = excluded.updated_peer_id,
                            is_stable = excluded.is_stable,
                            state_blob = excluded.state_blob",
                    )?;
                    ins_dormant.execute(params![
                        collection_id,
                        doc_id,
                        summary.updated_hlc.to_bytes().as_slice(),
                        updated_peer_id,
                        i64::from(summary.is_stable),
                        state_bytes,
                    ])?;
                    self.has_dormant = true;
                }
            }
        }

        let parents_blob = block.encode_parents_blob()?;
        let raw_ops_blob = block.encode_ops_blob()?;
        let stored_ops_blob = encode_stored_ops_blob(&raw_ops_blob)?;
        let mut hist_stmt = self.conn.prepare_cached(
            "INSERT INTO _loam_history_log
             (cid, parents_blob, ops_blob, hlc_ts, peer_id, is_stable, is_materialized)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
        )?;
        hist_stmt.execute(params![
            block.cid.0.as_slice(),
            parents_blob,
            stored_ops_blob,
            block.hlc_ts.to_bytes().as_slice(),
            local_peer_id,
        ])?;

        insert_mst_key_in_tx(
            &self.conn,
            &mut self.mst,
            MstKey::new(block.hlc_ts, block.cid),
        )?;

        let mut next_frontier = BTreeSet::new();
        next_frontier.insert(block.cid);
        save_frontier(&self.conn, &next_frontier)?;

        Ok(next_frontier)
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

    /// Returns the sorted CIDs currently forming the replica's **Materialized Frontier**.
    #[must_use]
    pub fn materialized_frontier(&self) -> Vec<Cid> {
        self.frontier.iter().copied().collect()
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
    /// Returns [`LoamError`] if `_mst_meta` cannot be queried or contains malformed metadata.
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
        self.ensure_mst_loaded()?;
        let mut store = SqliteMstStore::new(&self.conn);
        Ok(self.mst.range_with_node_meta(&mut store, lower, upper)?)
    }

    /// Reconstructs `_mst_nodes` and `_mst_meta` in $O(n)$ linear time from `_loam_history_log`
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
        let rebuilt = rebuild_mst_tx(&self.conn)?;
        let hash = rebuilt.root_hash();
        self.mst = rebuilt;
        self.mst_needs_reload = false;
        Ok(hash)
    }

    /// Exports all [`EventBlock`]s stored in `_loam_history_log` ordered by `(hlc_ts, cid)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite or stored block verification fails.
    pub fn export_blocks(&self) -> Result<Vec<EventBlock>, LoamError> {
        let mut stmt = self.conn.prepare(
            "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id
             FROM _loam_history_log h
             JOIN _loam_peers p ON p.peer_id = h.peer_id
             ORDER BY h.hlc_ts ASC, h.cid ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let cid_vec: Vec<u8> = row.get(0)?;
            let parents_blob: Vec<u8> = row.get(1)?;
            let ops_blob: Vec<u8> = row.get(2)?;
            let hlc_blob: Vec<u8> = row.get(3)?;
            let node_vec: Vec<u8> = row.get(4)?;
            Ok((cid_vec, parents_blob, ops_blob, hlc_blob, node_vec))
        })?;

        let mut blocks = Vec::new();
        for item in rows {
            let (cid_vec, parents_blob, stored_ops_blob, hlc_blob, node_vec) = item?;
            let cid = Cid::from_slice(&cid_vec)?;
            let node_id = NodeId::from_slice(&node_vec)?;
            let hlc_ts = Hlc::from_slice(&hlc_blob)?;
            let raw_ops_blob = decode_stored_ops_blob(&stored_ops_blob)?;
            blocks.push(EventBlock::from_stored_parts(
                cid,
                &parents_blob,
                &raw_ops_blob,
                hlc_ts,
                node_id,
            )?);
        }
        Ok(blocks)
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
        reader.pragma_update(None, "query_only", true)?;
        reader.pragma_update(None, "busy_timeout", 5000)?;
        let schemas = load_registered_collections(&reader)?;
        Ok(LoamReader::new(reader, schemas))
    }
}

impl sealed::ReaderSealed for LoamDb {
    fn read_ctx(&self) -> sealed::DocReadCtx<'_> {
        sealed::DocReadCtx {
            conn: &self.conn,
            schemas: &self.schemas,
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

const STORAGE_FORMAT_VERSION: u32 = 2;

fn check_or_init_storage_format_version(conn: &Connection) -> Result<(), LoamError> {
    let has_table = |name: &str| -> Result<bool, LoamError> {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![name],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    };

    if has_table("_loam_doc_state")? {
        return Err(LoamError::IncompatibleStorageFormat(
            "database uses legacy _loam_doc_state format (expected storage_format_version 2)"
                .to_string(),
        ));
    }

    if has_table("_loam_meta")? {
        let raw: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM _loam_meta WHERE key = 'storage_format_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(bytes) => {
                if bytes.len() != 4 {
                    return Err(LoamError::IncompatibleStorageFormat(format!(
                        "malformed storage_format_version ({} bytes)",
                        bytes.len()
                    )));
                }
                let found = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                if found != STORAGE_FORMAT_VERSION {
                    return Err(LoamError::IncompatibleStorageFormat(format!(
                        "unsupported storage_format_version {found} (expected {STORAGE_FORMAT_VERSION})"
                    )));
                }
            }
            None => {
                if has_table("_loam_history_log")? || has_table("_loam_collections")? {
                    return Err(LoamError::IncompatibleStorageFormat(
                        "legacy database missing storage_format_version (expected version 2)"
                            .to_string(),
                    ));
                }
            }
        }
    } else if has_table("_loam_history_log")? || has_table("_loam_collections")? {
        return Err(LoamError::IncompatibleStorageFormat(
            "legacy database missing _loam_meta/storage_format_version (expected version 2)"
                .to_string(),
        ));
    }
    Ok(())
}

fn update_inline_meta_row(
    conn: &Connection,
    table_name: &str,
    doc_id: &str,
    meta: &InlineMetaRow,
) -> Result<(), LoamError> {
    let update_sql = format!(
        "UPDATE \"{table_name}\"
         SET \"{hlc}\" = ?1, \"{peer}\" = ?2, \"{flags}\" = ?3, \"{deltas}\" = ?4
         WHERE \"{id_col}\" = ?5",
        hlc = LOAM_HLC_COLUMN,
        peer = LOAM_PEER_COLUMN,
        flags = LOAM_FLAGS_COLUMN,
        deltas = LOAM_DELTAS_COLUMN,
        id_col = DOC_ID_COLUMN,
    );
    let mut stmt = conn.prepare_cached(&update_sql)?;
    stmt.execute(params![
        meta.base_hlc.to_bytes().as_slice(),
        meta.base_peer_id,
        meta.flags,
        meta.deltas.as_deref(),
        doc_id,
    ])?;
    Ok(())
}

fn encode_stored_ops_blob(raw: &[u8]) -> Result<Vec<u8>, LoamError> {
    let compressed = zstd::bulk::compress(raw, OPS_ZSTD_LEVEL).map_err(|e| {
        LoamError::Core(CoreError::InvalidEncoding(format!(
            "zstd ops_blob compression failed: {e}"
        )))
    })?;
    if compressed.len() < raw.len() {
        let mut out = Vec::with_capacity(1 + compressed.len());
        out.push(OPS_BLOB_TAG_ZSTD);
        out.extend_from_slice(&compressed);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(OPS_BLOB_TAG_RAW);
        out.extend_from_slice(raw);
        Ok(out)
    }
}

fn decode_stored_ops_blob(stored: &[u8]) -> Result<Cow<'_, [u8]>, LoamError> {
    let (&tag, payload) = stored.split_first().ok_or_else(|| {
        LoamError::Core(CoreError::InvalidEncoding(
            "empty ops_blob in _loam_history_log".to_string(),
        ))
    })?;
    match tag {
        OPS_BLOB_TAG_RAW => Ok(Cow::Borrowed(payload)),
        OPS_BLOB_TAG_ZSTD => {
            let decompressed = zstd::stream::decode_all(payload).map_err(|e| {
                LoamError::Core(CoreError::InvalidEncoding(format!(
                    "zstd ops_blob decompression failed: {e}"
                )))
            })?;
            Ok(Cow::Owned(decompressed))
        }
        other => Err(LoamError::Core(CoreError::InvalidEncoding(format!(
            "unknown ops_blob compression tag 0x{other:02x}"
        )))),
    }
}

fn load_has_dormant(conn: &Connection) -> Result<bool, LoamError> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM _loam_dormant_state)",
        [],
        |r| r.get(0),
    )?;
    Ok(exists != 0)
}

type LoadedCollections = (HashMap<String, CollectionSchema>, HashMap<String, i64>);

fn load_registered_collections_with_ids(conn: &Connection) -> Result<LoadedCollections, LoamError> {
    let mut schemas = HashMap::new();
    let mut ids = HashMap::new();
    let mut stmt = conn.prepare("SELECT collection_id, schema_blob FROM _loam_collections")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    for row in rows {
        let (col_id, blob) = row?;
        let schema = CollectionSchema::from_bytes(&blob)?;
        ids.insert(schema.name.clone(), col_id);
        schemas.insert(schema.name.clone(), schema);
    }
    Ok((schemas, ids))
}

fn load_registered_collections(
    conn: &Connection,
) -> Result<HashMap<String, CollectionSchema>, LoamError> {
    Ok(load_registered_collections_with_ids(conn)?.0)
}

pub(crate) fn load_frontier(conn: &Connection) -> Result<BTreeSet<Cid>, LoamError> {
    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM _loam_meta WHERE key = 'materialized_frontier'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        None => Ok(BTreeSet::new()),
        Some(bytes) => Ok(decode_parents(&bytes)?.into_iter().collect()),
    }
}

pub(crate) fn save_frontier(conn: &Connection, frontier: &BTreeSet<Cid>) -> Result<(), LoamError> {
    let vec: Vec<Cid> = frontier.iter().copied().collect();
    let blob = encode_parents(&vec)?;
    conn.execute(
        "INSERT INTO _loam_meta (key, value) VALUES ('materialized_frontier', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![blob],
    )?;
    Ok(())
}
