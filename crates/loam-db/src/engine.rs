use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use loam_core::codec::{decode_parents, encode_parents};
use loam_core::{
    Cid, Clock, DocOp, EventBlock, Hlc, Id, LwwStamp, Mst, MstKey, MstRangeEntry, NodeId,
    SystemClock,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::doc_state::DocState;
use crate::document::Document;
use crate::error::LoamError;
use crate::hooks::{HookState, install_hooks};
use crate::mst_store::{
    SqliteMstStore, init_mst_tables, insert_mst_key_in_tx, load_or_heal_mst, read_sync_root_hash,
    rebuild_mst_tx, reload_mst,
};
use crate::ops::{Reader, Writer, impl_inherent_read, impl_inherent_write, sealed};
use crate::reader::LoamReader;
use crate::schema::CollectionSchema;
use crate::tx::LoamTx;

/// Configuration for opening a [`LoamDb`] replica.
#[derive(Clone)]
pub struct LoamConfig {
    /// Unique 32-byte replica identity (e.g., an Ed25519 public key).
    pub node_id: NodeId,
    /// Physical wall-clock source for Hybrid Logical Clock generation.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for LoamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoamConfig")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl LoamConfig {
    /// Creates a default configuration for `node_id` using [`SystemClock`].
    #[must_use]
    pub fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            clock: Arc::new(SystemClock),
        }
    }

    /// Replaces the physical wall-clock implementation (e.g. [`loam_core::ManualClock`]).
    #[must_use]
    pub fn with_clock<C: Clock + 'static>(mut self, clock: Arc<C>) -> Self {
        self.clock = clock;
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
    frontier: BTreeSet<Cid>,
    mst: Mst,
    mst_needs_reload: bool,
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
        if db_path.is_some() {
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        conn.pragma_update(None, "busy_timeout", 5000)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _loam_history_log (
                cid BLOB PRIMARY KEY NOT NULL,
                parents_blob BLOB NOT NULL,
                ops_blob BLOB NOT NULL,
                hlc_ts BLOB NOT NULL,
                node_id BLOB NOT NULL,
                is_stable INTEGER NOT NULL DEFAULT 0,
                is_materialized INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_loam_history_hlc ON _loam_history_log(hlc_ts);
            CREATE INDEX IF NOT EXISTS idx_loam_history_pending ON _loam_history_log(is_materialized, hlc_ts);

            CREATE TABLE IF NOT EXISTS _loam_doc_state (
                collection TEXT NOT NULL,
                doc_id TEXT NOT NULL,
                is_live INTEGER NOT NULL,
                updated_hlc BLOB NOT NULL,
                updated_by BLOB NOT NULL,
                is_stable INTEGER NOT NULL DEFAULT 0,
                state_blob BLOB NOT NULL,
                PRIMARY KEY (collection, doc_id)
            );

            CREATE TABLE IF NOT EXISTS _loam_collections (
                collection TEXT PRIMARY KEY NOT NULL,
                schema_blob BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS _loam_meta (
                key TEXT PRIMARY KEY NOT NULL,
                value BLOB NOT NULL
            );",
        )?;

        init_mst_tables(&conn)?;
        let mst = load_or_heal_mst(&conn)?;

        let hook_state = Arc::new(Mutex::new(HookState::default()));
        install_hooks(&conn, &hook_state);

        let schemas = Arc::new(load_registered_collections(&conn)?);
        {
            let mut guard = hook_state
                .lock()
                .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
            guard.schemas = Arc::clone(&schemas);
        }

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
            frontier,
            mst,
            mst_needs_reload: false,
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
        let apply_res = (|| -> Result<(), LoamError> {
            for ddl in &ddl_statements {
                self.conn.execute_batch(ddl)?;
            }
            self.conn.execute(
                "INSERT OR REPLACE INTO _loam_collections (collection, schema_blob) VALUES (?1, ?2)",
                params![target_schema.name, schema_blob],
            )?;
            self.conn.execute_batch("COMMIT;")?;
            Ok(())
        })();
        if let Err(err) = apply_res {
            let _ = self.conn.execute_batch("ROLLBACK;");
            return Err(err);
        }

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
        let mutations = match coalesced_res {
            Ok(m) => m,
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        };

        if mutations.is_empty() {
            self.conn.execute_batch("COMMIT;")?;
            return Ok(out);
        }

        match self.seal_local_mutations(mutations) {
            Ok(next_frontier) => {
                if let Err(e) = self.conn.execute_batch("COMMIT;") {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    self.recover_mst_after_rollback();
                    return Err(LoamError::Sqlite(e));
                }
                self.frontier = next_frontier;
                Ok(out)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                self.recover_mst_after_rollback();
                Err(err)
            }
        }
    }

    fn recover_mst_after_rollback(&mut self) {
        match reload_mst(&self.conn) {
            Ok(reloaded) => {
                self.mst = reloaded;
                self.mst_needs_reload = false;
            }
            Err(_) => {
                self.mst_needs_reload = true;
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

    fn seal_local_mutations(
        &mut self,
        mutations: BTreeMap<Id, DocOp>,
    ) -> Result<BTreeSet<Cid>, LoamError> {
        self.ensure_mst_loaded()?;
        let hlc = self.hlc.tick(self.config.clock.now_ms())?;
        let parents: Vec<Cid> = self.frontier.iter().copied().collect();
        let block = EventBlock::new(parents, mutations, hlc, self.config.node_id)?;
        let stamp = LwwStamp::new(block.hlc_ts, block.node_id);

        for (key, op) in &block.mutations {
            let collection = key.collection();
            let doc_id = key.as_str();
            let schema = self.schemas.get(collection).ok_or_else(|| {
                LoamError::UnknownSchemaItem(format!("unregistered Collection '{collection}'"))
            })?;
            let existing_blob: Option<Vec<u8>> = self
                .conn
                .query_row(
                    "SELECT state_blob FROM _loam_doc_state WHERE collection = ?1 AND doc_id = ?2",
                    params![collection, doc_id],
                    |r| r.get(0),
                )
                .optional()?;
            let mut state = match existing_blob {
                Some(b) => DocState::from_bytes(&b)?,
                None => DocState::default(),
            };
            match op {
                DocOp::Upsert(fields) => {
                    state.apply_upsert(fields, stamp, false);
                }
                DocOp::DeleteDoc => {
                    state.apply_delete(stamp, false);
                }
            }
            let summary = state.evaluate(schema);
            let state_bytes = state.to_bytes()?;
            self.conn.execute(
                "INSERT INTO _loam_doc_state
                 (collection, doc_id, is_live, updated_hlc, updated_by, is_stable, state_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(collection, doc_id) DO UPDATE SET
                    is_live = excluded.is_live,
                    updated_hlc = excluded.updated_hlc,
                    updated_by = excluded.updated_by,
                    is_stable = excluded.is_stable,
                    state_blob = excluded.state_blob",
                params![
                    collection,
                    doc_id,
                    i64::from(summary.is_live),
                    summary.updated_hlc.to_bytes().as_slice(),
                    summary.updated_by.0.as_slice(),
                    i64::from(summary.is_stable),
                    state_bytes,
                ],
            )?;
        }

        let parents_blob = block.encode_parents_blob()?;
        let ops_blob = block.encode_ops_blob()?;
        self.conn.execute(
            "INSERT INTO _loam_history_log
             (cid, parents_blob, ops_blob, hlc_ts, node_id, is_stable, is_materialized)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
            params![
                block.cid.0.as_slice(),
                parents_blob,
                ops_blob,
                block.hlc_ts.to_bytes().as_slice(),
                block.node_id.0.as_slice(),
            ],
        )?;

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
            "SELECT cid, parents_blob, ops_blob, hlc_ts, node_id
             FROM _loam_history_log
             ORDER BY hlc_ts ASC, cid ASC",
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
            let (cid_vec, parents_blob, ops_blob, hlc_blob, node_vec) = item?;
            let cid = Cid::from_slice(&cid_vec)?;
            let node_id = NodeId::from_slice(&node_vec)?;
            let hlc_ts = Hlc::from_slice(&hlc_blob)?;
            blocks.push(EventBlock::from_stored_parts(
                cid,
                &parents_blob,
                &ops_blob,
                hlc_ts,
                node_id,
            )?);
        }
        Ok(blocks)
    }

    /// Borrows the primary SQLite connection under a panic-safe `PRAGMA query_only = ON` guard.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `f` or PRAGMA toggling fails.
    pub fn with_read_conn<F, R>(&self, f: F) -> Result<R, LoamError>
    where
        F: FnOnce(&Connection) -> Result<R, LoamError>,
    {
        self.conn.pragma_update(None, "query_only", true)?;
        let guard = QueryOnlyGuard { conn: &self.conn };
        let res = f(guard.conn);
        guard.finish()?;
        res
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
    fn read_parts(&self) -> (&Connection, &HashMap<String, CollectionSchema>) {
        (&self.conn, &self.schemas)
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

struct QueryOnlyGuard<'a> {
    conn: &'a Connection,
}

impl QueryOnlyGuard<'_> {
    fn finish(self) -> Result<(), LoamError> {
        let conn = self.conn;
        std::mem::forget(self);
        conn.pragma_update(None, "query_only", false)?;
        Ok(())
    }
}

impl Drop for QueryOnlyGuard<'_> {
    fn drop(&mut self) {
        let _ = self.conn.pragma_update(None, "query_only", false);
    }
}

fn load_registered_collections(
    conn: &Connection,
) -> Result<HashMap<String, CollectionSchema>, LoamError> {
    let mut schemas = HashMap::new();
    let mut stmt = conn.prepare("SELECT schema_blob FROM _loam_collections")?;
    let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
    for blob_res in rows {
        let schema = CollectionSchema::from_bytes(&blob_res?)?;
        schemas.insert(schema.name.clone(), schema);
    }
    Ok(schemas)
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
