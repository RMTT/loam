use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use loam_core::codec::{decode_parents, encode_parents};
use loam_core::{Cid, Clock, DocKey, DocOp, EventBlock, Hlc, LwwStamp, NodeId, SystemClock};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::doc_state::DocState;
use crate::document::{DocReadCtx, Document, impl_doc_read_methods};
use crate::error::LoamError;
use crate::hooks::{HookState, install_hooks};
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
/// use loam_core::{FieldType, NodeId};
/// use loam_db::{CollectionSchema, FieldDef, LoamDb};
///
/// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// db.register_collection(
///     &CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false)),
/// )
/// .unwrap();
/// db.transaction(|tx| {
///     tx.execute("INSERT INTO notes (_id, body) VALUES ('n1', 'hello')", [])?;
///     Ok(())
/// })
/// .unwrap();
/// ```
pub struct LoamDb {
    conn: Connection,
    db_path: Option<PathBuf>,
    config: LoamConfig,
    hlc: Hlc,
    hook_state: Arc<Mutex<HookState>>,
    schemas: Arc<HashMap<String, CollectionSchema>>,
    frontier: BTreeSet<Cid>,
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
        })
    }

    fn read_ctx(&self) -> DocReadCtx<'_> {
        DocReadCtx {
            conn: &self.conn,
            schemas: &self.schemas,
        }
    }

    /// Registers a `#[collection(...)]` **Document** type and creates its **Present Table**, secondary
    /// indexes, and `<collection>_meta` view.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::InvalidSchema`] if the schema violates **Present Table** rules.
    pub fn register<D: Document>(&mut self) -> Result<(), LoamError> {
        self.register_collection(&D::schema())
    }

    /// Declaratively registers a **Collection**'s pure-domain **Present Table**, indexes, and
    /// `<collection>_meta` view.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::InvalidSchema`] if the schema defines secondary `UNIQUE` or
    /// `FOREIGN KEY` constraints or conflicts with an already-registered schema.
    pub fn register_collection(&mut self, schema: &CollectionSchema) -> Result<(), LoamError> {
        schema.validate()?;
        if let Some(existing) = self.schemas.get(&schema.name) {
            if existing != schema {
                return Err(LoamError::InvalidSchema(format!(
                    "Collection '{}' already registered with a different schema",
                    schema.name
                )));
            }
            return Ok(());
        }

        for ddl in schema.ddl_statements() {
            self.conn.execute_batch(&ddl)?;
        }
        let schema_blob = schema.to_bytes()?;
        self.conn.execute(
            "INSERT OR REPLACE INTO _loam_collections (collection, schema_blob) VALUES (?1, ?2)",
            params![schema.name, schema_blob],
        )?;

        let mut next_schemas = (*self.schemas).clone();
        next_schemas.insert(schema.name.clone(), schema.clone());
        let shared = Arc::new(next_schemas);
        self.schemas = Arc::clone(&shared);
        let mut guard = self
            .hook_state
            .lock()
            .map_err(|_| LoamError::Internal("hook_state poisoned".to_string()))?;
        guard.schemas = shared;
        Ok(())
    }

    /// Inserts `doc` in a single-operation transaction with an auto-generated RFC 9562 UUIDv7 `_id`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQLite execution fails.
    pub fn insert<D: Document>(
        &mut self,
        doc: &D,
    ) -> Result<(String, Option<EventBlock>), LoamError> {
        self.transaction(|tx| tx.insert(doc))
    }

    /// Inserts `doc` with an explicit non-empty `id` in a single-operation transaction, failing if
    /// `id` already exists.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `id` is empty, the **Collection** is unregistered, `id` already
    /// exists, or SQLite execution fails.
    pub fn insert_with_id<D: Document>(
        &mut self,
        id: &str,
        doc: &D,
    ) -> Result<Option<EventBlock>, LoamError> {
        let (_, block) = self.transaction(|tx| tx.insert_with_id(id, doc))?;
        Ok(block)
    }

    /// Upserts `doc` at `id` in a single-operation transaction, recording only fields whose values
    /// actually changed via SQLite's C preupdate hook.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `id` is empty, the **Collection** is unregistered, or SQLite
    /// execution fails.
    pub fn put<D: Document>(&mut self, id: &str, doc: &D) -> Result<Option<EventBlock>, LoamError> {
        let (_, block) = self.transaction(|tx| tx.put(id, doc))?;
        Ok(block)
    }

    /// Deletes a **Document** by `id` in a single-operation transaction.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if the **Collection** is unregistered or SQLite execution fails.
    pub fn delete<D: Document>(
        &mut self,
        id: &str,
    ) -> Result<(usize, Option<EventBlock>), LoamError> {
        self.transaction(|tx| tx.delete::<D>(id))
    }

    impl_doc_read_methods!();

    /// Executes an atomic, panic-safe local read-write transaction over **Collection**s.
    ///
    /// All **Document** and field mutations executed via typed methods, dynamic document helpers,
    /// or raw SQL are intercepted via SQLite's C `sqlite3_preupdate_hook`, coalesced into a single
    /// immutable [`EventBlock`] anchored to the **Materialized Frontier**, and committed in one
    /// SQLite WAL frame.
    ///
    /// Returns `Ok((result, None))` if the transaction made zero net changes.
    ///
    /// # Errors
    ///
    /// Rolls back all SQLite and buffered hook state on error and returns [`LoamError`].
    pub fn transaction<F, R>(&mut self, f: F) -> Result<(R, Option<EventBlock>), LoamError>
    where
        F: FnOnce(&LoamTx<'_>) -> Result<R, LoamError>,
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
            let tx_handle = LoamTx::new(
                tx_guard.conn,
                &self.schemas,
                &*self.config.clock,
                &self.hook_state,
            );
            let user_res = f(&tx_handle);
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
            return Ok((out, None));
        }

        match self.seal_local_mutations(mutations) {
            Ok((block, next_frontier)) => {
                if let Err(e) = self.conn.execute_batch("COMMIT;") {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    return Err(LoamError::Sqlite(e));
                }
                self.frontier = next_frontier;
                Ok((out, Some(block)))
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    fn seal_local_mutations(
        &mut self,
        mutations: BTreeMap<DocKey, DocOp>,
    ) -> Result<(EventBlock, BTreeSet<Cid>), LoamError> {
        let hlc = self.hlc.tick(self.config.clock.now_ms())?;
        let parents: Vec<Cid> = self.frontier.iter().copied().collect();
        let block = EventBlock::new(parents, mutations, hlc, self.config.node_id)?;
        let stamp = LwwStamp::new(block.hlc_ts, block.node_id);

        for (key, op) in &block.mutations {
            let schema = self.schemas.get(&key.collection).ok_or_else(|| {
                LoamError::UnknownSchemaItem(format!(
                    "unregistered Collection '{}'",
                    key.collection
                ))
            })?;
            let existing_blob: Option<Vec<u8>> = self
                .conn
                .query_row(
                    "SELECT state_blob FROM _loam_doc_state WHERE collection = ?1 AND doc_id = ?2",
                    params![key.collection, key.id],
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
                    key.collection,
                    key.id,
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

        let mut next_frontier = BTreeSet::new();
        next_frontier.insert(block.cid);
        save_frontier(&self.conn, &next_frontier)?;

        Ok((block, next_frontier))
    }

    /// Returns the sorted CIDs currently forming the replica's **Materialized Frontier**.
    #[must_use]
    pub fn materialized_frontier(&self) -> Vec<Cid> {
        self.frontier.iter().copied().collect()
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
