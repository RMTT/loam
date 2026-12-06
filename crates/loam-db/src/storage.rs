use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};

use loam_core::codec::{decode_parents, encode_parents};
use loam_core::{Cid, CoreError, NodeId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::doc_state::InlineMetaRow;
use crate::error::LoamError;
use crate::mst_store::init_mst_tables;
use crate::schema::{
    CollectionSchema, DOC_ID_COLUMN, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COLUMN, LOAM_HLC_COLUMN,
    LOAM_PEER_COLUMN,
};

pub(crate) const STORAGE_FORMAT_VERSION: u32 = 2;
const OPS_BLOB_TAG_RAW: u8 = 0x00;
const OPS_BLOB_TAG_ZSTD: u8 = 0x01;
const OPS_ZSTD_LEVEL: i32 = 3;

pub(crate) type LoadedCollections = (HashMap<String, CollectionSchema>, HashMap<String, i64>);

/// Rollback-safe in-memory cache of `_loam_peers(peer_id, node_id)`.
#[derive(Debug, Default)]
pub(crate) struct PeerCache {
    node_to_id: HashMap<NodeId, i64>,
    id_to_node: HashMap<i64, NodeId>,
}

impl PeerCache {
    pub(crate) fn load(conn: &Connection) -> Result<Self, LoamError> {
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

    pub(crate) fn intern(&mut self, conn: &Connection, node_id: NodeId) -> Result<i64, CoreError> {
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

    pub(crate) fn resolve(&mut self, conn: &Connection, peer_id: i64) -> Result<NodeId, CoreError> {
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

/// Validates that an existing database matches [`STORAGE_FORMAT_VERSION`] without mutating it.
pub(crate) fn check_storage_format_version(conn: &Connection) -> Result<(), LoamError> {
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

/// Atomically initializes Loam's internal tables, `storage_format_version`, and MST tables.
pub(crate) fn init_internal_tables(conn: &Connection) -> Result<(), LoamError> {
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
        init_mst_tables(conn)?;
        conn.execute_batch("COMMIT;")?;
        Ok(())
    })();
    if let Err(err) = init_res {
        let _ = conn.execute_batch("ROLLBACK;");
        return Err(err);
    }
    Ok(())
}

pub(crate) fn update_inline_meta_row(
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

pub(crate) fn encode_stored_ops_blob(raw: &[u8]) -> Result<Vec<u8>, LoamError> {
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

pub(crate) fn decode_stored_ops_blob(stored: &[u8]) -> Result<Cow<'_, [u8]>, LoamError> {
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

pub(crate) fn load_has_dormant(conn: &Connection) -> Result<bool, LoamError> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM _loam_dormant_state)",
        [],
        |r| r.get(0),
    )?;
    Ok(exists != 0)
}

pub(crate) fn load_registered_collections_with_ids(
    conn: &Connection,
) -> Result<LoadedCollections, LoamError> {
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
