use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read as _;
use std::sync::Arc;

use loam_core::codec::{decode_parents, encode_parents};
use loam_core::{
    AUTHORITY_HORIZON_KEY, Cid, CoreError, DocOp, EventBlock, Hlc, HorizonState, LwwStamp, NodeId,
    SnapshotBlock, SyncFilter, SyncMode, Value, decode_event_block, decode_snapshot_block,
    encode_event_block,
};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::doc_state::{
    DocMetaSummary, DocStamps, DocState, FieldStamp, InlineMetaRow, PeerId, PeerLookup,
};
use crate::error::LoamError;
use crate::hooks::{LiveUpdateCapture, value_ref_to_value};
use crate::mst_store::init_mst_tables;
use crate::schema::{
    CollectionSchema, DOC_ID_COLUMN, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COLUMN, LOAM_HLC_COLUMN,
    LOAM_PEER_COLUMN,
};
use crate::tx::value_to_sql;

pub(crate) const STORAGE_FORMAT_VERSION: u32 = 1;
pub(crate) const STMT_CACHE_CAPACITY: usize = 128;
pub(crate) const OPS_ZSTD_LEVEL: i32 = 3;
const OPS_BLOB_TAG_RAW: u8 = 0x00;
const OPS_BLOB_TAG_ZSTD: u8 = 0x01;
const MIN_ZSTD_RAW_LEN: usize = 48;
const MAX_DECOMPRESSED_OPS_BLOB_BYTES: usize = 128 * 1024 * 1024;

/// Internal typed primary key for `_loam_collections.collection_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CollectionId(pub(crate) i64);

/// Precomputed per-collection SQL metadata and field-index map cached alongside [`CollectionId`].
#[derive(Debug, Clone)]
pub(crate) struct CatalogEntry {
    pub(crate) id: CollectionId,
    pub(crate) update_inline_meta_sql: String,
    select_live_doc_sql: String,
    upsert_live_doc_sql: String,
    delete_live_doc_sql: String,
    pub(crate) field_indices: HashMap<String, usize>,
}

impl CatalogEntry {
    fn new(schema: &CollectionSchema, id: CollectionId) -> Self {
        let table_name = &schema.name;
        let update_inline_meta_sql = format!(
            "UPDATE \"main\".\"{table_name}\"
             SET \"{LOAM_HLC_COLUMN}\" = ?1, \"{LOAM_PEER_COLUMN}\" = ?2, \"{LOAM_FLAGS_COLUMN}\" = ?3, \"{LOAM_DELTAS_COLUMN}\" = ?4
             WHERE \"{DOC_ID_COLUMN}\" = ?5",
        );

        let mut select_cols = vec![
            format!("\"{LOAM_HLC_COLUMN}\""),
            format!("\"{LOAM_PEER_COLUMN}\""),
            format!("\"{LOAM_FLAGS_COLUMN}\""),
            format!("\"{LOAM_DELTAS_COLUMN}\""),
        ];
        for f in &schema.fields {
            select_cols.push(format!("\"{}\"", f.name));
        }
        let select_live_doc_sql = format!(
            "SELECT {} FROM \"main\".\"{table_name}\" WHERE \"{DOC_ID_COLUMN}\" = ?1",
            select_cols.join(", ")
        );

        let mut insert_cols = vec![
            format!("\"{DOC_ID_COLUMN}\""),
            format!("\"{LOAM_HLC_COLUMN}\""),
            format!("\"{LOAM_PEER_COLUMN}\""),
            format!("\"{LOAM_FLAGS_COLUMN}\""),
            format!("\"{LOAM_DELTAS_COLUMN}\""),
        ];
        let mut update_sets = vec![
            format!("\"{LOAM_HLC_COLUMN}\" = excluded.\"{LOAM_HLC_COLUMN}\""),
            format!("\"{LOAM_PEER_COLUMN}\" = excluded.\"{LOAM_PEER_COLUMN}\""),
            format!("\"{LOAM_FLAGS_COLUMN}\" = excluded.\"{LOAM_FLAGS_COLUMN}\""),
            format!("\"{LOAM_DELTAS_COLUMN}\" = excluded.\"{LOAM_DELTAS_COLUMN}\""),
        ];
        for f in &schema.fields {
            insert_cols.push(format!("\"{}\"", f.name));
            update_sets.push(format!("\"{name}\" = excluded.\"{name}\"", name = f.name));
        }
        let placeholders: Vec<String> = (1..=insert_cols.len()).map(|i| format!("?{i}")).collect();
        let upsert_live_doc_sql = format!(
            "INSERT INTO \"main\".\"{table_name}\" ({cols}) VALUES ({vals})
             ON CONFLICT(\"{DOC_ID_COLUMN}\") DO UPDATE SET {sets}",
            cols = insert_cols.join(", "),
            vals = placeholders.join(", "),
            sets = update_sets.join(", "),
        );

        let delete_live_doc_sql =
            format!("DELETE FROM \"main\".\"{table_name}\" WHERE \"{DOC_ID_COLUMN}\" = ?1");

        let field_indices = schema
            .fields
            .iter()
            .enumerate()
            .map(|(idx, f)| (f.name.clone(), idx))
            .collect();
        Self {
            id,
            update_inline_meta_sql,
            select_live_doc_sql,
            upsert_live_doc_sql,
            delete_live_doc_sql,
            field_indices,
        }
    }

    pub(crate) fn load_live_doc_state(
        &self,
        conn: &Connection,
        doc_meta: &mut DocMetaStore,
        schema: &CollectionSchema,
        doc_id: &str,
    ) -> Result<Option<DocState>, LoamError> {
        let mut stmt = conn.prepare_cached(&self.select_live_doc_sql)?;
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
                            val_err =
                                Some(format!("column '{}.{}': {e}", schema.name, field_def.name));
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

    pub(crate) fn upsert_live_doc(
        &self,
        conn: &Connection,
        schema: &CollectionSchema,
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

        let mut stmt = conn.prepare_cached(&self.upsert_live_doc_sql)?;
        stmt.execute(rusqlite::params_from_iter(params_vec))?;
        Ok(())
    }

    pub(crate) fn delete_live_doc(&self, conn: &Connection, doc_id: &str) -> Result<(), LoamError> {
        let mut stmt = conn.prepare_cached(&self.delete_live_doc_sql)?;
        stmt.execute(params![doc_id])?;
        Ok(())
    }
}

/// Bundled in-memory catalog pairing shared [`CollectionSchema`] definitions with their integer
/// `_loam_collections.collection_id` primary keys and precomputed SQL templates.
#[derive(Debug, Clone, Default)]
pub(crate) struct CollectionCatalog {
    schemas: Arc<HashMap<String, CollectionSchema>>,
    entries: HashMap<String, CatalogEntry>,
}

impl CollectionCatalog {
    pub(crate) fn load(conn: &Connection) -> Result<Self, LoamError> {
        let mut schemas = HashMap::new();
        let mut entries = HashMap::new();
        let mut stmt = conn.prepare("SELECT collection_id, schema_blob FROM _loam_collections")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (col_id, blob) = row?;
            let schema = CollectionSchema::from_bytes(&blob)?;
            entries.insert(
                schema.name.clone(),
                CatalogEntry::new(&schema, CollectionId(col_id)),
            );
            schemas.insert(schema.name.clone(), schema);
        }
        Ok(Self {
            schemas: Arc::new(schemas),
            entries,
        })
    }

    pub(crate) const fn schemas(&self) -> &Arc<HashMap<String, CollectionSchema>> {
        &self.schemas
    }

    pub(crate) fn get_entry(
        &self,
        collection: &str,
    ) -> Result<(&CollectionSchema, &CatalogEntry), LoamError> {
        let schema = self.schemas.get(collection).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!("unregistered Collection '{collection}'"))
        })?;
        let entry = self.entries.get(collection).ok_or_else(|| {
            LoamError::UnknownSchemaItem(format!("missing collection_id for '{collection}'"))
        })?;
        Ok((schema, entry))
    }

    pub(crate) fn upsert(
        &mut self,
        schema: CollectionSchema,
        id: CollectionId,
    ) -> Arc<HashMap<String, CollectionSchema>> {
        self.entries
            .insert(schema.name.clone(), CatalogEntry::new(&schema, id));
        let mut next = (*self.schemas).clone();
        next.insert(schema.name.clone(), schema);
        let shared = Arc::new(next);
        self.schemas = Arc::clone(&shared);
        shared
    }
}

fn with_tx<T>(
    conn: &Connection,
    begin_sql: &str,
    f: impl FnOnce(&Connection) -> Result<T, LoamError>,
) -> Result<T, LoamError> {
    struct TxGuard<'a> {
        conn: &'a Connection,
        active: bool,
    }

    impl Drop for TxGuard<'_> {
        fn drop(&mut self) {
            if self.active {
                let _ = self.conn.execute_batch("ROLLBACK;");
            }
        }
    }

    conn.execute_batch(begin_sql)?;
    let mut guard = TxGuard { conn, active: true };
    let val = f(conn)?;
    conn.execute_batch("COMMIT;")?;
    guard.active = false;
    Ok(val)
}

/// Executes `f` atomically inside a SQLite `BEGIN IMMEDIATE ... COMMIT` transaction, rolling back
/// on any closure failure, `COMMIT` failure, or panic.
pub(crate) fn with_immediate_tx<T>(
    conn: &Connection,
    f: impl FnOnce(&Connection) -> Result<T, LoamError>,
) -> Result<T, LoamError> {
    with_tx(conn, "BEGIN IMMEDIATE;", f)
}

/// Executes `f` inside a SQLite `BEGIN DEFERRED ... COMMIT` snapshot transaction, rolling back
/// on any closure failure, `COMMIT` failure, or panic.
pub(crate) fn with_deferred_tx<T>(
    conn: &Connection,
    f: impl FnOnce(&Connection) -> Result<T, LoamError>,
) -> Result<T, LoamError> {
    with_tx(conn, "BEGIN DEFERRED;", f)
}

/// Generic rollback-safe wrapper around an in-memory cache that can fail to reload immediately
/// after a rolled-back SQLite transaction and lazily retries on the next operation.
#[derive(Debug)]
pub(crate) struct RollbackCache<T> {
    inner: T,
    needs_reload: bool,
}

impl<T> RollbackCache<T> {
    pub(crate) const fn new(inner: T) -> Self {
        Self {
            inner,
            needs_reload: false,
        }
    }

    pub(crate) fn replace(&mut self, value: T) {
        self.inner = value;
        self.needs_reload = false;
    }

    pub(crate) fn reload_best_effort(&mut self, reload: impl FnOnce() -> Result<T, LoamError>) {
        match reload() {
            Ok(reloaded) => self.replace(reloaded),
            Err(_) => self.needs_reload = true,
        }
    }

    pub(crate) fn ensure_loaded(
        &mut self,
        reload: impl FnOnce() -> Result<T, LoamError>,
    ) -> Result<&mut T, LoamError> {
        if self.needs_reload {
            self.replace(reload()?);
        }
        Ok(&mut self.inner)
    }
}

/// Rollback-safe store for per-**Document** CRDT metadata (`_loam_peers`, inline stamp codecs,
/// and `_loam_dormant_state`) with in-memory caches kept in sync with SQLite.
#[derive(Debug, Default)]
pub(crate) struct DocMetaStore {
    peers: PeerCache,
    pub(crate) has_dormant: bool,
}

impl DocMetaStore {
    pub(crate) fn load(conn: &Connection) -> Result<Self, LoamError> {
        Ok(Self {
            peers: PeerCache::load(conn)?,
            has_dormant: load_has_dormant(conn)?,
        })
    }

    pub(crate) fn intern_peer(
        &mut self,
        conn: &Connection,
        node_id: NodeId,
    ) -> Result<PeerId, LoamError> {
        self.peers.intern(conn, node_id)
    }

    pub(crate) fn decode_inline_stamps(
        &mut self,
        conn: &Connection,
        inline: &InlineMetaRow,
        schema: &CollectionSchema,
    ) -> Result<DocStamps, LoamError> {
        DocStamps::from_inline_meta(inline, schema, &mut |pid| self.peers.resolve(conn, pid))
    }

    pub(crate) fn encode_inline_stamps(
        &mut self,
        conn: &Connection,
        stamps: &DocStamps,
        schema: &CollectionSchema,
    ) -> Result<InlineMetaRow, LoamError> {
        stamps.to_inline_meta(schema, &mut |nid| self.peers.intern(conn, nid))
    }

    pub(crate) fn advance_live_inline_meta(
        &mut self,
        conn: &Connection,
        capture: &LiveUpdateCapture,
        schema: &CollectionSchema,
        entry: &CatalogEntry,
        op: &DocOp,
        stamp: LwwStamp,
    ) -> Result<InlineMetaRow, LoamError> {
        let mut lookup = SqlitePeerLookup {
            conn,
            peers: &mut self.peers,
        };
        capture.meta.advance_live_mutations(
            schema,
            &entry.field_indices,
            op,
            &capture.pre_tx_maps,
            FieldStamp {
                stamp,
                is_stable: false,
            },
            &mut lookup,
        )
    }

    pub(crate) fn load_dormant_blob(
        &self,
        conn: &Connection,
        collection_id: CollectionId,
        doc_id: &str,
    ) -> Result<Option<Vec<u8>>, LoamError> {
        if !self.has_dormant {
            return Ok(None);
        }
        load_dormant_blob(conn, collection_id, doc_id)
    }

    pub(crate) fn delete_dormant_row(
        &mut self,
        conn: &Connection,
        collection_id: CollectionId,
        doc_id: &str,
    ) -> Result<(), LoamError> {
        if delete_dormant_row(conn, collection_id, doc_id)? {
            self.has_dormant = load_has_dormant(conn)?;
        }
        Ok(())
    }

    pub(crate) fn upsert_dormant_row(
        &mut self,
        conn: &Connection,
        collection_id: CollectionId,
        doc_id: &str,
        summary: DocMetaSummary,
        state_bytes: &[u8],
    ) -> Result<(), LoamError> {
        let updated_peer_id = self.intern_peer(conn, summary.updated_by)?;
        upsert_dormant_row(
            conn,
            collection_id,
            doc_id,
            summary,
            updated_peer_id,
            state_bytes,
        )?;
        self.has_dormant = true;
        Ok(())
    }
}

struct SqlitePeerLookup<'a> {
    conn: &'a Connection,
    peers: &'a mut PeerCache,
}

impl PeerLookup<LoamError> for SqlitePeerLookup<'_> {
    fn resolve_peer(&mut self, peer_id: PeerId) -> Result<NodeId, LoamError> {
        self.peers.resolve(self.conn, peer_id)
    }

    fn intern_peer(&mut self, node_id: NodeId) -> Result<PeerId, LoamError> {
        self.peers.intern(self.conn, node_id)
    }
}

/// Rollback-safe in-memory cache of `_loam_peers(peer_id, node_id)`.
#[derive(Debug, Default)]
pub(crate) struct PeerCache {
    node_to_id: HashMap<NodeId, PeerId>,
    id_to_node: HashMap<PeerId, NodeId>,
}

impl PeerCache {
    pub(crate) fn load(conn: &Connection) -> Result<Self, LoamError> {
        let mut cache = Self::default();
        let mut stmt = conn.prepare("SELECT peer_id, node_id FROM _loam_peers")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (raw_peer_id, node_bytes) = row?;
            let peer_id = PeerId(raw_peer_id);
            let node_id = NodeId::from_slice(&node_bytes)?;
            cache.node_to_id.insert(node_id, peer_id);
            cache.id_to_node.insert(peer_id, node_id);
        }
        Ok(cache)
    }

    pub(crate) fn intern(
        &mut self,
        conn: &Connection,
        node_id: NodeId,
    ) -> Result<PeerId, LoamError> {
        if let Some(&id) = self.node_to_id.get(&node_id) {
            return Ok(id);
        }
        let mut insert_stmt =
            conn.prepare_cached("INSERT OR IGNORE INTO _loam_peers (node_id) VALUES (?1)")?;
        insert_stmt.execute(params![node_id.0.as_slice()])?;
        let mut select_stmt =
            conn.prepare_cached("SELECT peer_id FROM _loam_peers WHERE node_id = ?1")?;
        let peer_id = PeerId(select_stmt.query_row(params![node_id.0.as_slice()], |r| r.get(0))?);
        self.node_to_id.insert(node_id, peer_id);
        self.id_to_node.insert(peer_id, node_id);
        Ok(peer_id)
    }

    pub(crate) fn resolve(
        &mut self,
        conn: &Connection,
        peer_id: PeerId,
    ) -> Result<NodeId, LoamError> {
        if let Some(&node_id) = self.id_to_node.get(&peer_id) {
            return Ok(node_id);
        }
        let mut select_stmt =
            conn.prepare_cached("SELECT node_id FROM _loam_peers WHERE peer_id = ?1")?;
        let node_bytes: Option<Vec<u8>> = select_stmt
            .query_row(params![peer_id.0], |r| r.get(0))
            .optional()?;
        let Some(node_bytes) = node_bytes else {
            return Err(LoamError::Core(CoreError::InvalidEncoding(format!(
                "unknown interned peer_id {}",
                peer_id.0
            ))));
        };
        let node_id = NodeId::from_slice(&node_bytes)?;
        self.node_to_id.insert(node_id, peer_id);
        self.id_to_node.insert(peer_id, node_id);
        Ok(node_id)
    }
}

/// Validates that an existing database matches [`STORAGE_FORMAT_VERSION`] without mutating it.
pub(crate) fn check_storage_format_version(conn: &Connection) -> Result<(), LoamError> {
    let has_meta: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_loam_meta')",
        [],
        |r| r.get(0),
    )?;
    if !has_meta {
        return Ok(());
    }

    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM _loam_meta WHERE key = 'storage_format_version'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(bytes) = raw {
        let Ok(arr): Result<[u8; 4], _> = bytes.as_slice().try_into() else {
            return Err(LoamError::IncompatibleStorageFormat(format!(
                "malformed storage_format_version ({} bytes)",
                bytes.len()
            )));
        };
        let found = u32::from_be_bytes(arr);
        if found != STORAGE_FORMAT_VERSION {
            return Err(LoamError::IncompatibleStorageFormat(format!(
                "unsupported storage_format_version {found} (expected {STORAGE_FORMAT_VERSION})"
            )));
        }
    } else {
        let has_rows: bool =
            conn.query_row("SELECT EXISTS(SELECT 1 FROM _loam_meta)", [], |r| r.get(0))?;
        if has_rows {
            return Err(LoamError::IncompatibleStorageFormat(
                "existing _loam_meta table is missing storage_format_version".to_string(),
            ));
        }
    }
    Ok(())
}

/// Validates that an existing database matches the supplied `node_id` without mutating it.
pub(crate) fn check_pinned_node_id(conn: &Connection, node_id: NodeId) -> Result<(), LoamError> {
    let has_meta: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_loam_meta')",
        [],
        |r| r.get(0),
    )?;
    if !has_meta {
        return Ok(());
    }

    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM _loam_meta WHERE key = ?1",
            params![META_LOCAL_NODE_ID],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(bytes) = raw {
        let expected = NodeId::from_slice(&bytes)?;
        if expected != node_id {
            return Err(LoamError::NodeIdMismatch {
                expected,
                provided: node_id,
            });
        }
    }
    Ok(())
}

/// Validates that an existing database's persisted `sync_mode` matches `requested` without
/// mutating it, returning the persisted [`SyncMode`] (including authoritative `sync_filter`) when
/// present.
pub(crate) fn check_persisted_sync_mode(
    conn: &Connection,
    requested: &SyncMode,
) -> Result<Option<SyncMode>, LoamError> {
    let has_meta: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_loam_meta')",
        [],
        |r| r.get(0),
    )?;
    if !has_meta {
        return Ok(None);
    }
    let Some(mode_bytes) = load_meta_bytes(conn, META_SYNC_MODE)? else {
        return Ok(None);
    };
    let persisted = match mode_bytes.as_slice() {
        b"full" => SyncMode::Full,
        b"partial" => {
            let filter_bytes = load_meta_bytes(conn, META_SYNC_FILTER)?.ok_or_else(|| {
                LoamError::Core(CoreError::InvalidEncoding(
                    "missing _loam_meta['sync_filter'] for partial sync_mode".to_string(),
                ))
            })?;
            let filter: SyncFilter = serde_json::from_slice(&filter_bytes).map_err(|e| {
                LoamError::Core(CoreError::InvalidEncoding(format!(
                    "malformed _loam_meta['sync_filter']: {e}"
                )))
            })?;
            SyncMode::partial(filter)?
        }
        other => {
            return Err(LoamError::Core(CoreError::InvalidEncoding(format!(
                "invalid _loam_meta['sync_mode']: {:?}",
                String::from_utf8_lossy(other)
            ))));
        }
    };
    if persisted.is_partial() != requested.is_partial() {
        return Err(LoamError::Authority(format!(
            "sync_mode mismatch: database is persisted as {}, cannot open as {}",
            if persisted.is_partial() {
                "partial"
            } else {
                "full"
            },
            if requested.is_partial() {
                "partial"
            } else {
                "full"
            }
        )));
    }
    Ok(Some(persisted))
}

/// Atomically initializes Loam's internal tables, `storage_format_version`, `local_node_id`,
/// `sync_mode`/`sync_filter`, and MST tables (leaving `_loam_meta['mst_meta']` absent in
/// `SyncMode::Partial`).
pub(crate) fn init_internal_tables(
    conn: &Connection,
    local_node_id: NodeId,
    sync_mode: &SyncMode,
) -> Result<(), LoamError> {
    with_immediate_tx(conn, |conn| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _loam_peers (
                peer_id INTEGER PRIMARY KEY,
                node_id BLOB NOT NULL UNIQUE
            ) STRICT;

            CREATE TABLE IF NOT EXISTS _loam_history_log (
                cid BLOB PRIMARY KEY NOT NULL,
                parents_blob BLOB NOT NULL,
                projected_parents_blob BLOB,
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
            ) STRICT;

            CREATE TABLE IF NOT EXISTS _loam_authority (
                key TEXT PRIMARY KEY NOT NULL,
                version INTEGER NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0,
                value TEXT
            ) STRICT, WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS _loam_snapshots (
                horizon_hlc BLOB PRIMARY KEY NOT NULL,
                snapshot_sha256 BLOB NOT NULL,
                frontier_blob BLOB NOT NULL,
                anchors_blob BLOB NOT NULL,
                snapshot_blob BLOB
            ) STRICT;

            CREATE TABLE IF NOT EXISTS _loam_rejected_log (
                cid BLOB PRIMARY KEY NOT NULL,
                hlc_ts BLOB NOT NULL,
                block_blob BLOB NOT NULL,
                reason TEXT NOT NULL
            ) STRICT;",
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO _loam_meta (key, value) VALUES ('storage_format_version', ?1)",
            params![STORAGE_FORMAT_VERSION.to_be_bytes().as_slice()],
        )?;
        match load_meta_bytes(conn, META_LOCAL_NODE_ID)? {
            Some(bytes) => {
                let expected = NodeId::from_slice(&bytes)?;
                if expected != local_node_id {
                    return Err(LoamError::NodeIdMismatch {
                        expected,
                        provided: local_node_id,
                    });
                }
            }
            None => {
                upsert_meta_bytes(conn, META_LOCAL_NODE_ID, local_node_id.as_bytes())?;
            }
        }
        if load_meta_bytes(conn, META_SYNC_MODE)?.is_none() {
            save_sync_mode(conn, sync_mode)?;
        }
        if sync_mode.is_partial() && load_meta_bytes(conn, META_PARTIAL_BOOTSTRAPPED)?.is_none() {
            save_partial_bootstrapped(conn, false)?;
        }
        init_mst_tables(conn, sync_mode.is_full())?;
        Ok(())
    })
}

pub(crate) fn update_inline_meta_row(
    conn: &Connection,
    update_sql: &str,
    doc_id: &str,
    meta: &InlineMetaRow,
) -> Result<(), LoamError> {
    let mut stmt = conn.prepare_cached(update_sql)?;
    stmt.execute(params![
        meta.base_hlc.to_bytes().as_slice(),
        meta.base_peer_id.0,
        meta.flags,
        meta.deltas.as_deref(),
        doc_id,
    ])?;
    Ok(())
}

/// Promotes any unknown future-schema fields stored in `_loam_deltas` (`FLAG_HAS_EXTRA_FIELDS`)
/// whose columns were just added to `target_schema` into the **Present Table** and re-encodes
/// `_loam_*` metadata inside the caller's active schema-upgrade transaction.
pub(crate) fn promote_extra_fields_on_upgrade(
    conn: &Connection,
    doc_meta: &mut DocMetaStore,
    existing_schema: &CollectionSchema,
    target_schema: &CollectionSchema,
) -> Result<(), LoamError> {
    if !target_schema.replicated || target_schema.fields.len() <= existing_schema.fields.len() {
        return Ok(());
    }
    let scan_sql = format!(
        "SELECT \"{id_col}\", \"{hlc}\", \"{peer}\", \"{flags}\", \"{deltas}\"
         FROM \"{table}\"
         WHERE \"{deltas}\" IS NOT NULL",
        id_col = DOC_ID_COLUMN,
        hlc = LOAM_HLC_COLUMN,
        peer = LOAM_PEER_COLUMN,
        flags = LOAM_FLAGS_COLUMN,
        deltas = LOAM_DELTAS_COLUMN,
        table = target_schema.name,
    );
    let candidates = {
        let mut stmt = conn.prepare(&scan_sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut hits = Vec::new();
        for row in rows {
            let (doc_id, hlc_bytes, peer_id, flags, deltas) = row?;
            if DocStamps::deltas_has_extra_fields(&deltas) {
                hits.push((
                    doc_id,
                    InlineMetaRow {
                        base_hlc: Hlc::from_slice(&hlc_bytes)?,
                        base_peer_id: PeerId(peer_id),
                        flags,
                        deltas: Some(deltas),
                    },
                ));
            }
        }
        hits
    };

    for (doc_id, old_inline) in candidates {
        let mut stamps = doc_meta.decode_inline_stamps(conn, &old_inline, existing_schema)?;
        if !stamps
            .extra_fields
            .keys()
            .chain(stamps.extra_map_fields.keys())
            .any(|k| target_schema.find_field(k).is_some())
        {
            continue;
        }
        let promoted_values = stamps.promote_known_fields(target_schema);
        let new_inline = doc_meta.encode_inline_stamps(conn, &stamps, target_schema)?;
        let hlc_bytes = new_inline.base_hlc.to_bytes();

        let mut set_clauses = vec![
            format!("\"{LOAM_HLC_COLUMN}\" = ?1"),
            format!("\"{LOAM_PEER_COLUMN}\" = ?2"),
            format!("\"{LOAM_FLAGS_COLUMN}\" = ?3"),
            format!("\"{LOAM_DELTAS_COLUMN}\" = ?4"),
        ];
        let mut param_refs: Vec<ToSqlOutput<'_>> = Vec::with_capacity(5 + promoted_values.len());
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Blob(&hlc_bytes)));
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Integer(
            new_inline.base_peer_id.0,
        )));
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Integer(new_inline.flags)));
        param_refs.push(match new_inline.deltas.as_deref() {
            Some(bytes) => ToSqlOutput::Borrowed(ValueRef::Blob(bytes)),
            None => ToSqlOutput::Borrowed(ValueRef::Null),
        });
        for (idx, (col_name, val)) in promoted_values.iter().enumerate() {
            set_clauses.push(format!("\"{col_name}\" = ?{}", idx + 5));
            param_refs.push(value_to_sql(val)?);
        }
        let id_placeholder = 5 + promoted_values.len();
        param_refs.push(ToSqlOutput::Borrowed(ValueRef::Text(doc_id.as_bytes())));
        let update_sql = format!(
            "UPDATE \"main\".\"{table}\" SET {sets} WHERE \"{DOC_ID_COLUMN}\" = ?{id_placeholder}",
            table = target_schema.name,
            sets = set_clauses.join(", "),
        );
        conn.execute(&update_sql, rusqlite::params_from_iter(param_refs))?;
    }
    Ok(())
}

pub(crate) fn encode_stored_ops_blob(
    compressor: &mut zstd::bulk::Compressor<'_>,
    raw: &[u8],
) -> Result<Vec<u8>, LoamError> {
    if raw.len() >= MIN_ZSTD_RAW_LEN {
        let compressed = compressor.compress(raw).map_err(|e| {
            LoamError::Core(CoreError::InvalidEncoding(format!(
                "zstd ops_blob compression failed: {e}"
            )))
        })?;
        if compressed.len() < raw.len() {
            let mut out = Vec::with_capacity(1 + compressed.len());
            out.push(OPS_BLOB_TAG_ZSTD);
            out.extend_from_slice(&compressed);
            return Ok(out);
        }
    }
    let mut out = Vec::with_capacity(1 + raw.len());
    out.push(OPS_BLOB_TAG_RAW);
    out.extend_from_slice(raw);
    Ok(out)
}

pub(crate) fn decode_stored_ops_blob(stored: &[u8]) -> Result<Cow<'_, [u8]>, LoamError> {
    decode_stored_ops_blob_bounded(stored, MAX_DECOMPRESSED_OPS_BLOB_BYTES)
}

pub(crate) fn decode_stored_ops_blob_bounded(
    stored: &[u8],
    max_bytes: usize,
) -> Result<Cow<'_, [u8]>, LoamError> {
    let (&tag, payload) = stored.split_first().ok_or_else(|| {
        LoamError::Core(CoreError::InvalidEncoding(
            "empty ops_blob in _loam_history_log".to_string(),
        ))
    })?;
    match tag {
        OPS_BLOB_TAG_RAW => {
            if payload.len() > max_bytes {
                return Err(LoamError::Core(CoreError::InvalidEncoding(format!(
                    "raw ops_blob length {} exceeds {max_bytes}-byte safety limit",
                    payload.len()
                ))));
            }
            Ok(Cow::Borrowed(payload))
        }
        OPS_BLOB_TAG_ZSTD => {
            let decoder = zstd::Decoder::new(payload).map_err(|e| {
                LoamError::Core(CoreError::InvalidEncoding(format!(
                    "zstd ops_blob decoder init failed: {e}"
                )))
            })?;
            let cap_plus_one = (max_bytes as u64).saturating_add(1);
            let mut decompressed = Vec::new();
            decoder
                .take(cap_plus_one)
                .read_to_end(&mut decompressed)
                .map_err(|e| {
                    LoamError::Core(CoreError::InvalidEncoding(format!(
                        "zstd ops_blob decompression failed: {e}"
                    )))
                })?;
            if decompressed.len() > max_bytes {
                return Err(LoamError::Core(CoreError::InvalidEncoding(format!(
                    "decompressed ops_blob exceeds {max_bytes}-byte safety limit"
                ))));
            }
            Ok(Cow::Owned(decompressed))
        }
        other => Err(LoamError::Core(CoreError::InvalidEncoding(format!(
            "unknown ops_blob compression tag 0x{other:02x}"
        )))),
    }
}

pub(crate) fn load_has_dormant(conn: &Connection) -> Result<bool, LoamError> {
    let mut stmt = conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM _loam_dormant_state)")?;
    let exists: i64 = stmt.query_row([], |r| r.get(0))?;
    Ok(exists != 0)
}

pub(crate) fn load_dormant_blob(
    conn: &Connection,
    collection_id: CollectionId,
    doc_id: &str,
) -> Result<Option<Vec<u8>>, LoamError> {
    let mut stmt = conn.prepare_cached(
        "SELECT state_blob FROM _loam_dormant_state
         WHERE collection_id = ?1 AND doc_id = ?2",
    )?;
    Ok(stmt
        .query_row(params![collection_id.0, doc_id], |r| r.get(0))
        .optional()?)
}

pub(crate) fn delete_dormant_row(
    conn: &Connection,
    collection_id: CollectionId,
    doc_id: &str,
) -> Result<bool, LoamError> {
    let mut stmt = conn.prepare_cached(
        "DELETE FROM _loam_dormant_state
         WHERE collection_id = ?1 AND doc_id = ?2",
    )?;
    let deleted = stmt.execute(params![collection_id.0, doc_id])?;
    Ok(deleted > 0)
}

pub(crate) fn upsert_dormant_row(
    conn: &Connection,
    collection_id: CollectionId,
    doc_id: &str,
    summary: DocMetaSummary,
    updated_peer_id: PeerId,
    state_bytes: &[u8],
) -> Result<(), LoamError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO _loam_dormant_state
         (collection_id, doc_id, updated_hlc, updated_peer_id, is_stable, state_blob)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(collection_id, doc_id) DO UPDATE SET
            updated_hlc = excluded.updated_hlc,
            updated_peer_id = excluded.updated_peer_id,
            is_stable = excluded.is_stable,
            state_blob = excluded.state_blob",
    )?;
    stmt.execute(params![
        collection_id.0,
        doc_id,
        summary.updated_hlc.to_bytes().as_slice(),
        updated_peer_id.0,
        i64::from(summary.is_stable),
        state_bytes,
    ])?;
    Ok(())
}

fn decode_meta_summary_row(
    is_live: bool,
    hlc_vec: &[u8],
    by_vec: &[u8],
    is_stable: i64,
) -> Result<DocMetaSummary, LoamError> {
    Ok(DocMetaSummary {
        is_live,
        updated_hlc: Hlc::from_slice(hlc_vec)?,
        updated_by: NodeId::from_slice(by_vec)?,
        is_stable: is_stable != 0,
    })
}

pub(crate) fn load_doc_meta_summary(
    conn: &Connection,
    table_name: &str,
    collection: &str,
    doc_id: &str,
) -> Result<Option<DocMetaSummary>, LoamError> {
    let sql = format!(
        "SELECT 1 AS is_live,
                t.\"{LOAM_HLC_COLUMN}\",
                CASE WHEN t.\"{LOAM_PEER_COLUMN}\" = 0 THEN zeroblob(32) ELSE p.node_id END,
                (t.\"{LOAM_FLAGS_COLUMN}\" & 1)
         FROM \"main\".\"{table_name}\" t
         LEFT JOIN _loam_peers p ON p.peer_id = t.\"{LOAM_PEER_COLUMN}\"
         WHERE t.\"{DOC_ID_COLUMN}\" = ?1
         UNION ALL
         SELECT 0 AS is_live,
                d.updated_hlc,
                p.node_id,
                d.is_stable
         FROM _loam_dormant_state d
         JOIN _loam_collections c ON c.collection_id = d.collection_id
         JOIN _loam_peers p ON p.peer_id = d.updated_peer_id
         WHERE c.collection = ?2 AND d.doc_id = ?1
         LIMIT 1",
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    let row: Option<(i64, Vec<u8>, Vec<u8>, i64)> = stmt
        .query_row(params![doc_id, collection], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    row.map(|(is_live, hlc_vec, by_vec, is_stable)| {
        decode_meta_summary_row(is_live != 0, &hlc_vec, &by_vec, is_stable)
    })
    .transpose()
}

pub(crate) fn insert_history_block(
    conn: &Connection,
    compressor: &mut zstd::bulk::Compressor<'_>,
    block: &EventBlock,
    peer_id: PeerId,
    is_materialized: bool,
) -> Result<(), LoamError> {
    insert_history_block_with_projected_parents(
        conn,
        compressor,
        block,
        peer_id,
        is_materialized,
        None,
    )
}

pub(crate) fn canonicalize_cids(cids: &[Cid]) -> Vec<Cid> {
    let mut out = cids.to_vec();
    out.sort_unstable();
    out.dedup();
    out
}

pub(crate) fn insert_history_block_with_projected_parents(
    conn: &Connection,
    compressor: &mut zstd::bulk::Compressor<'_>,
    block: &EventBlock,
    peer_id: PeerId,
    is_materialized: bool,
    projected_parents: Option<&[Cid]>,
) -> Result<(), LoamError> {
    let parents_blob = block.encode_parents_blob()?;
    let projected_parents_blob = match projected_parents {
        Some(raw) => {
            let canon = canonicalize_cids(raw);
            if canon == block.parents {
                None
            } else {
                Some(encode_parents(&canon)?)
            }
        }
        None => None,
    };
    let raw_ops_blob = block.encode_ops_blob()?;
    let stored_ops_blob = encode_stored_ops_blob(compressor, &raw_ops_blob)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO _loam_history_log
         (cid, parents_blob, projected_parents_blob, ops_blob, hlc_ts, peer_id, is_stable, is_materialized)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
    )?;
    stmt.execute(params![
        block.cid.0.as_slice(),
        parents_blob,
        projected_parents_blob.as_deref(),
        stored_ops_blob,
        block.hlc_ts.to_bytes().as_slice(),
        peer_id.0,
        i64::from(is_materialized),
    ])?;
    Ok(())
}

struct StoredHistoryRow {
    cid_vec: Vec<u8>,
    parents_blob: Vec<u8>,
    stored_ops_blob: Vec<u8>,
    hlc_blob: Vec<u8>,
    node_vec: Vec<u8>,
    is_stable: i64,
}

impl StoredHistoryRow {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            cid_vec: r.get(0)?,
            parents_blob: r.get(1)?,
            stored_ops_blob: r.get(2)?,
            hlc_blob: r.get(3)?,
            node_vec: r.get(4)?,
            is_stable: r.get(5)?,
        })
    }
}

fn decode_history_row(row: StoredHistoryRow) -> Result<(EventBlock, bool), LoamError> {
    let cid = Cid::from_slice(&row.cid_vec)?;
    let node_id = NodeId::from_slice(&row.node_vec)?;
    let hlc_ts = Hlc::from_slice(&row.hlc_blob)?;
    let raw_ops_blob = decode_stored_ops_blob(&row.stored_ops_blob)?;
    let block =
        EventBlock::from_stored_parts(cid, &row.parents_blob, &raw_ops_blob, hlc_ts, node_id)?;
    Ok((block, row.is_stable != 0))
}

pub(crate) fn history_contains_cid(conn: &Connection, cid: Cid) -> Result<bool, LoamError> {
    let mut stmt = conn.prepare_cached("SELECT 1 FROM _loam_history_log WHERE cid = ?1")?;
    let found: Option<i64> = stmt
        .query_row(params![cid.0.as_slice()], |r| r.get(0))
        .optional()?;
    Ok(found.is_some())
}

pub(crate) fn load_history_block_and_projected_parents_by_cid(
    conn: &Connection,
    cid: Cid,
) -> Result<(EventBlock, bool, Option<Vec<Cid>>), LoamError> {
    let mut stmt = conn.prepare_cached(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable, h.projected_parents_blob
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         WHERE h.cid = ?1",
    )?;
    let row = stmt
        .query_row(params![cid.0.as_slice()], |r| {
            Ok((
                StoredHistoryRow::from_row(r)?,
                r.get::<_, Option<Vec<u8>>>(6)?,
            ))
        })
        .optional()?;
    let Some((history_row, proj_blob)) = row else {
        return Err(LoamError::Internal(format!(
            "missing EventBlock {cid} in _loam_history_log"
        )));
    };
    let (block, is_stable) = decode_history_row(history_row)?;
    let projected_parents = proj_blob.as_deref().map(decode_parents).transpose()?;
    Ok((block, is_stable, projected_parents))
}

pub(crate) fn load_history_parent_edges(
    conn: &Connection,
) -> Result<HashMap<Cid, Vec<Cid>>, LoamError> {
    let mut stmt =
        conn.prepare("SELECT cid, parents_blob, projected_parents_blob FROM _loam_history_log")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Option<Vec<u8>>>(2)?,
        ))
    })?;
    let mut edges = HashMap::new();
    for row in rows {
        let (cid_bytes, parents_blob, proj_blob) = row?;
        let cid = Cid::from_slice(&cid_bytes)?;
        let mut parents = decode_parents(&parents_blob)?;
        if let Some(proj_bytes) = proj_blob {
            parents.extend(decode_parents(&proj_bytes)?);
            parents.sort_unstable();
            parents.dedup();
        }
        edges.insert(cid, parents);
    }
    Ok(edges)
}

pub(crate) fn mark_history_block_materialized(
    conn: &Connection,
    cid: Cid,
) -> Result<(), LoamError> {
    let mut stmt =
        conn.prepare_cached("UPDATE _loam_history_log SET is_materialized = 1 WHERE cid = ?1")?;
    stmt.execute(params![cid.0.as_slice()])?;
    Ok(())
}

pub(crate) fn load_history_blocks(conn: &Connection) -> Result<Vec<EventBlock>, LoamError> {
    // TODO: pagination rather than "load all"
    let mut stmt = conn.prepare(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         ORDER BY h.hlc_ts ASC, h.cid ASC",
    )?;
    let rows = stmt.query_map([], StoredHistoryRow::from_row)?;

    let mut blocks = Vec::new();
    for item in rows {
        let (block, _) = decode_history_row(item?)?;
        blocks.push(block);
    }
    Ok(blocks)
}

pub(crate) fn load_history_blocks_after_hlc(
    conn: &Connection,
    horizon_hlc: Hlc,
) -> Result<Vec<EventBlock>, LoamError> {
    let mut stmt = conn.prepare(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         WHERE h.hlc_ts > ?1 AND h.is_materialized = 1
         ORDER BY h.hlc_ts ASC, h.cid ASC",
    )?;
    let rows = stmt.query_map(
        params![horizon_hlc.to_bytes().as_slice()],
        StoredHistoryRow::from_row,
    )?;

    let mut blocks = Vec::new();
    for item in rows {
        let (block, _) = decode_history_row(item?)?;
        blocks.push(block);
    }
    Ok(blocks)
}

pub(crate) fn load_history_blocks_after_hlc_limit(
    conn: &Connection,
    after_hlc: Hlc,
    limit: usize,
) -> Result<Vec<EventBlock>, LoamError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         WHERE h.hlc_ts > ?1 AND h.is_materialized = 1
         ORDER BY h.hlc_ts ASC, h.cid ASC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(
        params![after_hlc.to_bytes().as_slice(), limit_i64],
        StoredHistoryRow::from_row,
    )?;

    let mut blocks = Vec::new();
    for item in rows {
        let (block, _) = decode_history_row(item?)?;
        blocks.push(block);
    }
    Ok(blocks)
}

pub(crate) fn load_history_blocks_since(
    conn: &Connection,
    remote_frontier: &[Cid],
) -> Result<Vec<EventBlock>, LoamError> {
    const CHUNK: usize = 500;
    if remote_frontier.is_empty() {
        return load_history_blocks(conn);
    }

    let mut known_ancestors: HashSet<Cid> = HashSet::new();
    let mut frontier_queue: Vec<Cid> = Vec::with_capacity(remote_frontier.len());
    let mut queued: HashSet<Cid> = HashSet::with_capacity(remote_frontier.len());
    for &cid in remote_frontier {
        if queued.insert(cid) {
            frontier_queue.push(cid);
        }
    }

    while !frontier_queue.is_empty() {
        let batch: Vec<Cid> = frontier_queue
            .drain(..frontier_queue.len().min(CHUNK))
            .collect();
        let placeholders = std::iter::repeat_n("?", batch.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT cid, parents_blob FROM _loam_history_log WHERE cid IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let param_refs: Vec<ToSqlOutput<'_>> = batch
            .iter()
            .map(|c| ToSqlOutput::Borrowed(ValueRef::Blob(c.0.as_slice())))
            .collect();
        let rows = stmt.query_map(rusqlite::params_from_iter(param_refs), |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (cid_bytes, parents_blob) = row?;
            let cid = Cid::from_slice(&cid_bytes)?;
            known_ancestors.insert(cid);
            for parent in decode_parents(&parents_blob)? {
                if !known_ancestors.contains(&parent) && queued.insert(parent) {
                    frontier_queue.push(parent);
                }
            }
        }
    }

    let mut cid_stmt =
        conn.prepare_cached("SELECT cid FROM _loam_history_log ORDER BY hlc_ts ASC, cid ASC")?;
    let cid_rows = cid_stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut total_rows = 0usize;
    let mut missing_cids = Vec::new();
    for row in cid_rows {
        total_rows += 1;
        let cid = Cid::from_slice(&row?)?;
        if !known_ancestors.contains(&cid) {
            missing_cids.push(cid);
        }
    }

    if missing_cids.is_empty() {
        return Ok(Vec::new());
    }

    if missing_cids.len().saturating_mul(2) <= total_rows && missing_cids.len() <= 2_000 {
        return load_history_blocks_by_cids_deduped(conn, &missing_cids);
    }

    let mut stmt = conn.prepare(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         ORDER BY h.hlc_ts ASC, h.cid ASC",
    )?;
    let rows = stmt.query_map([], StoredHistoryRow::from_row)?;
    let mut blocks = Vec::with_capacity(missing_cids.len());
    for item in rows {
        let raw = item?;
        let cid = Cid::from_slice(&raw.cid_vec)?;
        if !known_ancestors.contains(&cid) {
            let (block, _) = decode_history_row(raw)?;
            blocks.push(block);
        }
    }
    Ok(blocks)
}

pub(crate) fn load_history_blocks_by_cids(
    conn: &Connection,
    cids: &[Cid],
) -> Result<Vec<EventBlock>, LoamError> {
    if cids.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen: HashSet<Cid> = HashSet::with_capacity(cids.len());
    let mut unique = Vec::with_capacity(cids.len());
    for &cid in cids {
        if seen.insert(cid) {
            unique.push(cid);
        }
    }
    load_history_blocks_by_cids_deduped(conn, &unique)
}

fn load_history_blocks_by_cids_deduped(
    conn: &Connection,
    cids: &[Cid],
) -> Result<Vec<EventBlock>, LoamError> {
    const CHUNK: usize = 500;
    let mut blocks = Vec::with_capacity(cids.len());
    for chunk in cids.chunks(CHUNK) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable
             FROM _loam_history_log h
             JOIN _loam_peers p ON p.peer_id = h.peer_id
             WHERE h.cid IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let param_refs: Vec<ToSqlOutput<'_>> = chunk
            .iter()
            .map(|c| ToSqlOutput::Borrowed(ValueRef::Blob(c.0.as_slice())))
            .collect();
        let rows = stmt.query_map(
            rusqlite::params_from_iter(param_refs),
            StoredHistoryRow::from_row,
        )?;
        for item in rows {
            let (block, _) = decode_history_row(item?)?;
            blocks.push(block);
        }
    }
    blocks.sort_unstable_by_key(|a| (a.hlc_ts, a.cid));
    Ok(blocks)
}

pub(crate) fn load_max_history_hlc(conn: &Connection) -> Result<Hlc, LoamError> {
    let max_hlc_blob: Option<Vec<u8>> =
        conn.query_row("SELECT MAX(hlc_ts) FROM _loam_history_log", [], |r| {
            r.get(0)
        })?;
    match max_hlc_blob {
        Some(bytes) => Ok(Hlc::from_slice(&bytes)?),
        None => Ok(Hlc::ZERO),
    }
}

pub(crate) fn load_max_persisted_hlc(conn: &Connection) -> Result<Hlc, LoamError> {
    let mut max_hlc = load_max_history_hlc(conn)?
        .max(load_last_compacted_hlc(conn)?)
        .max(load_last_cut_hlc(conn)?);

    let max_snap_blob: Option<Vec<u8>> =
        conn.query_row("SELECT MAX(horizon_hlc) FROM _loam_snapshots", [], |r| {
            r.get(0)
        })?;
    if let Some(bytes) = max_snap_blob {
        max_hlc = max_hlc.max(Hlc::from_slice(&bytes)?);
    }

    let raw_horizon: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM _loam_authority WHERE key = ?1 AND deleted = 0",
            params![AUTHORITY_HORIZON_KEY],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(Some(raw)) = raw_horizon {
        let parsed: HorizonState = serde_json::from_str(&raw)
            .map_err(|e| LoamError::Authority(format!("invalid '_loam/horizon' JSON: {e}")))?;
        max_hlc = max_hlc.max(parsed.horizon_hlc);
    }

    Ok(max_hlc)
}

pub(crate) fn load_stable_materialized_blocks_in_range(
    conn: &Connection,
    after_hlc_exclusive: Hlc,
    up_to_hlc_inclusive: Hlc,
) -> Result<Vec<EventBlock>, LoamError> {
    let mut stmt = conn.prepare(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         WHERE h.hlc_ts > ?1
           AND h.hlc_ts <= ?2
           AND h.is_stable = 1
           AND h.is_materialized = 1
         ORDER BY h.hlc_ts ASC, h.cid ASC",
    )?;
    let rows = stmt.query_map(
        params![
            after_hlc_exclusive.to_bytes().as_slice(),
            up_to_hlc_inclusive.to_bytes().as_slice(),
        ],
        StoredHistoryRow::from_row,
    )?;

    let mut blocks = Vec::new();
    for item in rows {
        let (block, _) = decode_history_row(item?)?;
        blocks.push(block);
    }
    Ok(blocks)
}

pub(crate) fn upsert_collection_schema(
    conn: &Connection,
    collection: &str,
    schema_blob: &[u8],
) -> Result<CollectionId, LoamError> {
    conn.execute(
        "INSERT INTO _loam_collections (collection, schema_blob) VALUES (?1, ?2)
         ON CONFLICT(collection) DO UPDATE SET schema_blob = excluded.schema_blob",
        params![collection, schema_blob],
    )?;
    let col_id: i64 = conn.query_row(
        "SELECT collection_id FROM _loam_collections WHERE collection = ?1",
        params![collection],
        |r| r.get(0),
    )?;
    Ok(CollectionId(col_id))
}

pub(crate) fn load_registered_schemas(
    conn: &Connection,
) -> Result<HashMap<String, CollectionSchema>, LoamError> {
    let mut schemas = HashMap::new();
    let mut stmt = conn.prepare("SELECT schema_blob FROM _loam_collections")?;
    let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
    for row in rows {
        let schema = CollectionSchema::from_bytes(&row?)?;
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
    upsert_meta_bytes(conn, "materialized_frontier", &blob)
}

pub(crate) fn load_meta_bytes(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>, LoamError> {
    let mut stmt = conn.prepare_cached("SELECT value FROM _loam_meta WHERE key = ?1")?;
    Ok(stmt.query_row(params![key], |r| r.get(0)).optional()?)
}

pub(crate) fn upsert_meta_bytes(
    conn: &Connection,
    key: &str,
    value: &[u8],
) -> Result<(), LoamError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO _loam_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )?;
    stmt.execute(params![key, value])?;
    Ok(())
}

pub(crate) fn delete_meta_keys(conn: &Connection, keys: &[&str]) -> Result<(), LoamError> {
    let mut stmt = conn.prepare_cached("DELETE FROM _loam_meta WHERE key = ?1")?;
    for key in keys {
        stmt.execute(params![key])?;
    }
    Ok(())
}

pub(crate) const META_LOCAL_NODE_ID: &str = "local_node_id";
pub(crate) const META_COMPACTED_FRONTIER: &str = "compacted_frontier";
pub(crate) const META_COMPACTED_ANCHORS: &str = "compacted_anchors";
pub(crate) const META_LAST_COMPACTED_HLC: &str = "last_compacted_hlc";
pub(crate) const META_LAST_CUT_HLC: &str = "last_cut_hlc";
pub(crate) const META_SYNC_MODE: &str = "sync_mode";
pub(crate) const META_SYNC_FILTER: &str = "sync_filter";
pub(crate) const META_PARTIAL_BOOTSTRAPPED: &str = "partial_bootstrapped";

pub(crate) fn save_sync_mode(conn: &Connection, mode: &SyncMode) -> Result<(), LoamError> {
    mode.validate()?;
    let mode_tag = if mode.is_partial() {
        b"partial".as_slice()
    } else {
        b"full".as_slice()
    };
    let filter_json = serde_json::to_vec(mode.filter()).map_err(|e| {
        LoamError::Core(CoreError::InvalidEncoding(format!(
            "failed to serialize sync_filter: {e}"
        )))
    })?;
    upsert_meta_bytes(conn, META_SYNC_MODE, mode_tag)?;
    upsert_meta_bytes(conn, META_SYNC_FILTER, &filter_json)?;
    Ok(())
}

pub(crate) fn load_partial_bootstrapped(conn: &Connection) -> Result<bool, LoamError> {
    match load_meta_bytes(conn, META_PARTIAL_BOOTSTRAPPED)? {
        None => Ok(false),
        Some(bytes) if bytes.as_slice() == [0] => Ok(false),
        Some(bytes) if bytes.as_slice() == [1] => Ok(true),
        Some(other) => Err(LoamError::Core(CoreError::InvalidEncoding(format!(
            "malformed _loam_meta['partial_bootstrapped'] ({} bytes)",
            other.len()
        )))),
    }
}

pub(crate) fn save_partial_bootstrapped(
    conn: &Connection,
    bootstrapped: bool,
) -> Result<(), LoamError> {
    let flag = [u8::from(bootstrapped)];
    upsert_meta_bytes(conn, META_PARTIAL_BOOTSTRAPPED, &flag)
}

pub(crate) fn load_last_compacted_hlc(conn: &Connection) -> Result<Hlc, LoamError> {
    let Some(bytes) = load_meta_bytes(conn, META_LAST_COMPACTED_HLC)? else {
        return Ok(Hlc::ZERO);
    };
    Ok(Hlc::from_slice(&bytes)?)
}

pub(crate) fn save_last_compacted_hlc(conn: &Connection, hlc: Hlc) -> Result<(), LoamError> {
    upsert_meta_bytes(conn, META_LAST_COMPACTED_HLC, &hlc.to_bytes())
}

pub(crate) fn load_last_cut_hlc(conn: &Connection) -> Result<Hlc, LoamError> {
    let Some(bytes) = load_meta_bytes(conn, META_LAST_CUT_HLC)? else {
        return Ok(Hlc::ZERO);
    };
    Ok(Hlc::from_slice(&bytes)?)
}

pub(crate) fn save_last_cut_hlc(conn: &Connection, hlc: Hlc) -> Result<(), LoamError> {
    upsert_meta_bytes(conn, META_LAST_CUT_HLC, &hlc.to_bytes())
}

pub(crate) fn merge_compacted_anchors(
    conn: &Connection,
    new_anchors: &[Cid],
) -> Result<Vec<Cid>, LoamError> {
    let existing = load_compacted_cids(conn, META_COMPACTED_ANCHORS)?;
    if new_anchors.is_empty() {
        return Ok(existing);
    }
    let mut merged = existing.clone();
    merged.extend_from_slice(new_anchors);
    let canon = canonicalize_cids(&merged);
    if canon != existing {
        save_compacted_cids(conn, META_COMPACTED_ANCHORS, &canon)?;
    }
    Ok(canon)
}

pub(crate) fn load_compacted_cids(conn: &Connection, key: &str) -> Result<Vec<Cid>, LoamError> {
    let Some(bytes) = load_meta_bytes(conn, key)? else {
        return Ok(Vec::new());
    };
    Ok(decode_parents(&bytes)?)
}

pub(crate) fn save_compacted_cids(
    conn: &Connection,
    key: &str,
    cids: &[Cid],
) -> Result<(), LoamError> {
    let blob = encode_parents(cids)?;
    upsert_meta_bytes(conn, key, &blob)
}

pub(crate) fn upsert_snapshot_row(
    conn: &Connection,
    horizon_hlc: Hlc,
    sha256: [u8; 32],
    frontier: &[Cid],
    anchors: &[Cid],
    snapshot_blob: Option<&[u8]>,
) -> Result<(), LoamError> {
    let frontier_blob = encode_parents(frontier)?;
    let anchors_blob = encode_parents(anchors)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO _loam_snapshots
         (horizon_hlc, snapshot_sha256, frontier_blob, anchors_blob, snapshot_blob)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(horizon_hlc) DO UPDATE SET
             snapshot_sha256 = excluded.snapshot_sha256,
             frontier_blob = excluded.frontier_blob,
             anchors_blob = excluded.anchors_blob,
             snapshot_blob = COALESCE(excluded.snapshot_blob, _loam_snapshots.snapshot_blob)",
    )?;
    stmt.execute(params![
        horizon_hlc.to_bytes().as_slice(),
        sha256.as_slice(),
        frontier_blob,
        anchors_blob,
        snapshot_blob,
    ])?;
    Ok(())
}

pub(crate) fn load_latest_snapshot_up_to(
    conn: &Connection,
    horizon_hlc: Hlc,
) -> Result<Option<(Hlc, SnapshotBlock)>, LoamError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT horizon_hlc, snapshot_blob
             FROM _loam_snapshots
             WHERE horizon_hlc <= ?1 AND snapshot_blob IS NOT NULL
             ORDER BY horizon_hlc DESC
             LIMIT 1",
            params![horizon_hlc.to_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((hlc_bytes, snap_bytes)) = row else {
        return Ok(None);
    };
    let snap_hlc = Hlc::from_slice(&hlc_bytes)?;
    let block = decode_snapshot_block(&snap_bytes)?;
    Ok(Some((snap_hlc, block)))
}

pub(crate) fn load_latest_snapshot_anchors_if_at_least(
    conn: &Connection,
    min_horizon: Hlc,
) -> Result<Vec<Cid>, LoamError> {
    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT horizon_hlc, frontier_blob, anchors_blob
             FROM _loam_snapshots
             ORDER BY horizon_hlc DESC
             LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((hlc_bytes, frontier_blob, anchors_blob)) = row else {
        return Ok(Vec::new());
    };
    let snap_hlc = Hlc::from_slice(&hlc_bytes)?;
    if snap_hlc < min_horizon {
        return Ok(Vec::new());
    }
    let mut out = decode_parents(&frontier_blob)?;
    out.extend(decode_parents(&anchors_blob)?);
    Ok(out)
}

pub(crate) fn load_rejected_blocks_by_cids(
    conn: &Connection,
    cids: &[Cid],
) -> Result<Vec<EventBlock>, LoamError> {
    const CHUNK: usize = 500;
    let mut blocks = Vec::new();
    for chunk in cids.chunks(CHUNK) {
        if chunk.is_empty() {
            continue;
        }
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT block_blob
             FROM _loam_rejected_log
             WHERE cid IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(chunk.iter().map(|cid| cid.0.as_slice())),
            |r| r.get::<_, Vec<u8>>(0),
        )?;
        for row in rows {
            blocks.push(decode_event_block(&row?)?);
        }
    }
    blocks.sort_by_key(|b| (b.hlc_ts, b.cid));
    Ok(blocks)
}

pub(crate) fn load_unanchored_rejected_blocks(
    conn: &Connection,
) -> Result<Vec<EventBlock>, LoamError> {
    let mut stmt = conn.prepare(
        "SELECT block_blob
         FROM _loam_rejected_log
         WHERE reason = 'unanchored_stale_parent'
         ORDER BY hlc_ts ASC, cid ASC",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut blocks = Vec::new();
    for row in rows {
        blocks.push(decode_event_block(&row?)?);
    }
    Ok(blocks)
}

pub(crate) fn insert_rejected_block_in_tx(
    conn: &Connection,
    block: &EventBlock,
    reason: &str,
) -> Result<(), LoamError> {
    let block_blob = encode_event_block(block)?;
    let mut stmt = conn.prepare_cached(
        "INSERT OR IGNORE INTO _loam_rejected_log (cid, hlc_ts, block_blob, reason)
         VALUES (?1, ?2, ?3, ?4)",
    )?;
    stmt.execute(params![
        block.cid.0.as_slice(),
        block.hlc_ts.to_bytes().as_slice(),
        block_blob,
        reason,
    ])?;
    Ok(())
}

pub(crate) fn delete_rejected_block_in_tx(conn: &Connection, cid: Cid) -> Result<(), LoamError> {
    let mut stmt = conn.prepare_cached("DELETE FROM _loam_rejected_log WHERE cid = ?1")?;
    stmt.execute(params![cid.0.as_slice()])?;
    Ok(())
}

pub(crate) fn load_rejected_blocks(conn: &Connection) -> Result<Vec<EventBlock>, LoamError> {
    let mut stmt = conn.prepare(
        "SELECT block_blob
         FROM _loam_rejected_log
         ORDER BY hlc_ts ASC, cid ASC",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut blocks = Vec::new();
    for row in rows {
        blocks.push(decode_event_block(&row?)?);
    }
    Ok(blocks)
}

pub(crate) fn load_rejected_cids(conn: &Connection) -> Result<Vec<Cid>, LoamError> {
    let mut stmt = conn.prepare("SELECT cid FROM _loam_rejected_log")?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    let mut cids = Vec::new();
    for row in rows {
        cids.push(Cid::from_slice(&row?)?);
    }
    Ok(cids)
}

pub(crate) fn load_local_tentative_blocks(
    conn: &Connection,
    local_node_id: NodeId,
) -> Result<Vec<EventBlock>, LoamError> {
    let mut stmt = conn.prepare(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id, h.is_stable
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         WHERE h.is_stable = 0 AND p.node_id = ?1
         ORDER BY h.hlc_ts ASC, h.cid ASC",
    )?;
    let rows = stmt.query_map(
        params![local_node_id.0.as_slice()],
        StoredHistoryRow::from_row,
    )?;
    let mut blocks = Vec::new();
    for item in rows {
        let (block, _) = decode_history_row(item?)?;
        blocks.push(block);
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use loam_core::CoreError;

    use super::{OPS_ZSTD_LEVEL, decode_stored_ops_blob_bounded, encode_stored_ops_blob};
    use crate::error::LoamError;

    #[test]
    fn bounded_zstd_decode_rejects_decompression_bomb_cleanly() {
        let mut compressor = zstd::bulk::Compressor::new(OPS_ZSTD_LEVEL).expect("compressor");
        let raw = vec![b'A'; 8_192];
        let encoded = encode_stored_ops_blob(&mut compressor, &raw).expect("encode");
        assert_eq!(encoded[0], 0x01, "8 KiB repetitive blob must use zstd");

        // Exact cap succeeds.
        let ok = decode_stored_ops_blob_bounded(&encoded, 8_192).expect("within cap");
        assert_eq!(ok.as_ref(), raw.as_slice());

        // Cap below expanded size aborts immediately without exhausting memory.
        let err = decode_stored_ops_blob_bounded(&encoded, 1_024)
            .expect_err("must reject expansion beyond cap");
        assert!(matches!(
            err,
            LoamError::Core(CoreError::InvalidEncoding(_))
        ));
    }
}
