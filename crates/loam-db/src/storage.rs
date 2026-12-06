use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};

use loam_core::codec::{decode_parents, encode_parents};
use loam_core::{Cid, CoreError, EventBlock, Hlc, NodeId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::doc_state::{DocMetaSummary, DocStamps, InlineMetaRow};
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

/// Internal typed primary key for `_loam_collections.collection_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CollectionId(pub(crate) i64);

/// Internal typed primary key for `_loam_peers.peer_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PeerId(pub(crate) i64);

pub(crate) type LoadedCollections = (
    HashMap<String, CollectionSchema>,
    HashMap<String, CollectionId>,
);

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

/// Encapsulated in-memory storage caches (`PeerCache` + `has_dormant`) kept in sync with SQLite.
#[derive(Debug, Default)]
pub(crate) struct StorageCaches {
    peers: PeerCache,
    has_dormant: bool,
}

impl StorageCaches {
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
        Ok(self.peers.intern(conn, node_id)?)
    }

    pub(crate) fn decode_inline_stamps(
        &mut self,
        conn: &Connection,
        inline: &InlineMetaRow,
        schema: &CollectionSchema,
    ) -> Result<DocStamps, LoamError> {
        Ok(DocStamps::from_inline_meta(inline, schema, &mut |pid| {
            self.peers.resolve(conn, PeerId(pid))
        })?)
    }

    pub(crate) fn encode_inline_stamps(
        &mut self,
        conn: &Connection,
        stamps: &DocStamps,
        schema: &CollectionSchema,
    ) -> Result<InlineMetaRow, LoamError> {
        Ok(stamps.to_inline_meta(schema, &mut |nid| self.peers.intern(conn, nid).map(|p| p.0))?)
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
        delete_dormant_row(conn, collection_id, doc_id)?;
        self.has_dormant = load_has_dormant(conn)?;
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
    ) -> Result<PeerId, CoreError> {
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
        let peer_id = PeerId(
            select_stmt
                .query_row(params![node_id.0.as_slice()], |r| r.get(0))
                .map_err(|e| CoreError::InvalidEncoding(format!("sqlite peer select exec: {e}")))?,
        );
        self.node_to_id.insert(node_id, peer_id);
        self.id_to_node.insert(peer_id, node_id);
        Ok(peer_id)
    }

    pub(crate) fn resolve(
        &mut self,
        conn: &Connection,
        peer_id: PeerId,
    ) -> Result<NodeId, CoreError> {
        if let Some(&node_id) = self.id_to_node.get(&peer_id) {
            return Ok(node_id);
        }
        let mut select_stmt = conn
            .prepare_cached("SELECT node_id FROM _loam_peers WHERE peer_id = ?1")
            .map_err(|e| CoreError::InvalidEncoding(format!("sqlite peer resolve: {e}")))?;
        let node_bytes: Vec<u8> = select_stmt
            .query_row(params![peer_id.0], |r| r.get(0))
            .map_err(|e| {
                CoreError::InvalidEncoding(format!("unknown interned peer_id {}: {e}", peer_id.0))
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
) -> Result<(), LoamError> {
    let mut stmt = conn.prepare_cached(
        "DELETE FROM _loam_dormant_state
         WHERE collection_id = ?1 AND doc_id = ?2",
    )?;
    stmt.execute(params![collection_id.0, doc_id])?;
    Ok(())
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

pub(crate) fn load_live_meta(
    conn: &Connection,
    table_name: &str,
    doc_id: &str,
) -> Result<Option<DocMetaSummary>, LoamError> {
    let live_sql = format!(
        "SELECT t.\"{hlc}\", p.node_id, (t.\"{flags}\" & 1)
         FROM \"{table_name}\" t
         JOIN _loam_peers p ON p.peer_id = t.\"{peer}\"
         WHERE t.\"{id_col}\" = ?1",
        hlc = LOAM_HLC_COLUMN,
        flags = LOAM_FLAGS_COLUMN,
        peer = LOAM_PEER_COLUMN,
        id_col = DOC_ID_COLUMN,
    );
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = conn
        .query_row(&live_sql, params![doc_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    row.map(|(hlc_vec, by_vec, is_stable)| {
        decode_meta_summary_row(true, &hlc_vec, &by_vec, is_stable)
    })
    .transpose()
}

pub(crate) fn load_dormant_meta(
    conn: &Connection,
    collection: &str,
    doc_id: &str,
) -> Result<Option<DocMetaSummary>, LoamError> {
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = conn
        .query_row(
            "SELECT d.updated_hlc, p.node_id, d.is_stable
             FROM _loam_dormant_state d
             JOIN _loam_collections c ON c.collection_id = d.collection_id
             JOIN _loam_peers p ON p.peer_id = d.updated_peer_id
             WHERE c.collection = ?1 AND d.doc_id = ?2",
            params![collection, doc_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(hlc_vec, by_vec, is_stable)| {
        decode_meta_summary_row(false, &hlc_vec, &by_vec, is_stable)
    })
    .transpose()
}

pub(crate) fn insert_history_block(
    conn: &Connection,
    block: &EventBlock,
    peer_id: PeerId,
) -> Result<(), LoamError> {
    let parents_blob = block.encode_parents_blob()?;
    let raw_ops_blob = block.encode_ops_blob()?;
    let stored_ops_blob = encode_stored_ops_blob(&raw_ops_blob)?;
    let mut stmt = conn.prepare_cached(
        "INSERT INTO _loam_history_log
         (cid, parents_blob, ops_blob, hlc_ts, peer_id, is_stable, is_materialized)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
    )?;
    stmt.execute(params![
        block.cid.0.as_slice(),
        parents_blob,
        stored_ops_blob,
        block.hlc_ts.to_bytes().as_slice(),
        peer_id.0,
    ])?;
    Ok(())
}

pub(crate) fn load_history_blocks(conn: &Connection) -> Result<Vec<EventBlock>, LoamError> {
    let mut stmt = conn.prepare(
        "SELECT h.cid, h.parents_blob, h.ops_blob, h.hlc_ts, p.node_id
         FROM _loam_history_log h
         JOIN _loam_peers p ON p.peer_id = h.peer_id
         ORDER BY h.hlc_ts ASC, h.cid ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Vec<u8>>(3)?,
            row.get::<_, Vec<u8>>(4)?,
        ))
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
        ids.insert(schema.name.clone(), CollectionId(col_id));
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
