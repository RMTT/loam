//! Safe SQLite persistence for the **MST** backed by normal `_mst_nodes` and `_mst_meta`
//! tables (zero `unsafe` FFI, zero virtual-table triggers).

use loam_core::mst::{
    EMPTY_ROOT_HASH, Mst, MstFlushDelta, MstKey, MstMeta, MstNode, MstNodeId, MstRangeEntry,
    MstStore,
};
use loam_core::{Cid, CoreError, Hlc};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::LoamError;

/// Read-only backing page loader for [`Mst`] backed by the SQLite `_mst_nodes` table.
pub(crate) struct SqliteMstStore<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteMstStore<'a> {
    pub(crate) const fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
}

impl MstStore for SqliteMstStore<'_> {
    fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
        let id_i64 = to_i64(id, "node_id")?;
        let mut stmt = self
            .conn
            .prepare_cached("SELECT level, hash, data FROM _mst_nodes WHERE node_id = ?1")
            .map_err(|e| CoreError::InvalidEncoding(format!("prepare _mst_nodes failed: {e}")))?;
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = stmt
            .query_row(params![id_i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
            .map_err(|e| CoreError::InvalidEncoding(format!("load _mst_nodes failed: {e}")))?;

        let Some((level_i64, hash_bytes, data)) = row else {
            return Ok(None);
        };
        let level = u32::try_from(level_i64).map_err(|_| {
            CoreError::InvalidEncoding(format!("invalid _mst_nodes.level {level_i64}"))
        })?;
        let expected_hash: [u8; 32] = hash_bytes.try_into().map_err(|v: Vec<u8>| {
            CoreError::InvalidEncoding(format!(
                "expected 32-byte _mst_nodes.hash for node_id {id}, got {}",
                v.len()
            ))
        })?;
        Ok(Some(MstNode::unpack(level, expected_hash, &data)?))
    }
}

/// Initializes the normal `_mst_nodes` and `_mst_meta` SQLite tables (idempotent).
pub(crate) fn init_mst_tables(conn: &Connection) -> Result<(), LoamError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _mst_nodes (
            node_id INTEGER PRIMARY KEY,
            level INTEGER NOT NULL,
            hash BLOB NOT NULL,
            data BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS _mst_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            root_id INTEGER NOT NULL,
            root_hash BLOB NOT NULL,
            entry_count INTEGER NOT NULL,
            max_hlc BLOB,
            next_node_id INTEGER NOT NULL
        );",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO _mst_meta
         (id, root_id, root_hash, entry_count, max_hlc, next_node_id)
         VALUES (1, 0, ?1, 0, NULL, 1)",
        params![EMPTY_ROOT_HASH.as_slice()],
    )?;
    Ok(())
}

/// Verifies `_mst_meta` and `_mst_nodes` against `_loam_history_log` in a single pass on open.
///
/// If healthy, returns the rehydrated [`Mst`] with its right spine already pinned (zero
/// rebuild). On any metadata mismatch or node corruption, atomically rebuilds `_mst_nodes` and
/// `_mst_meta` in $O(n)$ sorted right-spine order.
pub(crate) fn load_or_heal_mst(conn: &Connection) -> Result<Mst, LoamError> {
    if let Some(mst) = try_load_healthy_mst(conn)? {
        return Ok(mst);
    }
    rebuild_mst_tx(conn)
}

/// Rehydrates [`Mst`] from `_mst_meta` and pins its right spine from `_mst_nodes`.
pub(crate) fn reload_mst(conn: &Connection) -> Result<Mst, LoamError> {
    let meta = load_meta_row(conn)?.unwrap_or_default();
    let mut store = SqliteMstStore::new(conn);
    Ok(Mst::from_persisted(&mut store, meta)?)
}

/// Atomically rebuilds `_mst_nodes` and `_mst_meta` in $O(n)$ time and $O(\log_{16} n)$ memory
/// by streaming sorted keys from `_loam_history_log` and persisting each finalized node directly
/// into `_mst_nodes` inside a `BEGIN IMMEDIATE ... COMMIT` transaction.
pub(crate) fn rebuild_mst_tx(conn: &Connection) -> Result<Mst, LoamError> {
    crate::storage::with_immediate_tx(conn, |conn| {
        conn.execute("DELETE FROM _mst_nodes", [])?;
        let mut insert_node = conn.prepare_cached(
            "INSERT INTO _mst_nodes (node_id, level, hash, data) VALUES (?1, ?2, ?3, ?4)",
        )?;
        let mut scan =
            conn.prepare("SELECT hlc_ts, cid FROM _loam_history_log ORDER BY hlc_ts ASC, cid ASC")?;
        let key_stream = scan
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .map(|row_res| -> Result<MstKey, LoamError> {
                let (hlc_bytes, cid_bytes) = row_res?;
                Ok(MstKey::new(
                    Hlc::from_slice(&hlc_bytes)?,
                    Cid::from_slice(&cid_bytes)?,
                ))
            });

        let mut mst = Mst::new();
        let meta = mst.rebuild_sorted_streaming(key_stream, |node_id, node| {
            insert_node.execute(params![
                to_i64(node_id, "node_id")?,
                i64::from(node.level),
                node.hash.as_slice(),
                node.pack()?,
            ])?;
            Ok(())
        })?;
        persist_meta(conn, meta)?;
        Ok(mst)
    })
}

/// Inserts a single 42-byte [`MstKey`] into `mst` and flushes dirty `_mst_nodes` pages and
/// `_mst_meta` once inside the caller's active SQLite transaction.
pub(crate) fn insert_mst_key_in_tx(
    conn: &Connection,
    mst: &mut Mst,
    key: MstKey,
) -> Result<(), LoamError> {
    insert_mst_keys_in_tx(conn, mst, [key])
}

/// Inserts a batch of 42-byte [`MstKey`]s into `mst` and flushes dirty `_mst_nodes` pages and
/// `_mst_meta` once inside the caller's active SQLite transaction.
pub(crate) fn insert_mst_keys_in_tx(
    conn: &Connection,
    mst: &mut Mst,
    keys: impl IntoIterator<Item = MstKey>,
) -> Result<(), LoamError> {
    let mut store = SqliteMstStore::new(conn);
    let mut inserted_any = false;
    for key in keys {
        mst.insert(&mut store, key)?;
        inserted_any = true;
    }
    if inserted_any {
        let delta = mst.flush_dirty();
        persist_flush_delta(conn, &delta)?;
    }
    Ok(())
}

/// Reads the committed 32-byte **MST** root hash from `_mst_meta`.
pub(crate) fn read_sync_root_hash(conn: &Connection) -> Result<[u8; 32], LoamError> {
    let mut stmt = conn.prepare_cached("SELECT root_hash FROM _mst_meta WHERE id = 1")?;
    let raw: Option<Vec<u8>> = stmt.query_row([], |r| r.get(0)).optional()?;
    match raw {
        None => Ok(EMPTY_ROOT_HASH),
        Some(bytes) => Ok(bytes.try_into().map_err(|v: Vec<u8>| {
            CoreError::InvalidEncoding(format!(
                "expected 32-byte _mst_meta.root_hash, got {}",
                v.len()
            ))
        })?),
    }
}

/// Executes a snapshot-consistent **MST** range query on a read-only WAL connection.
pub(crate) fn read_mst_range_snapshot(
    conn: &Connection,
    lower: Option<MstKey>,
    upper: Option<MstKey>,
) -> Result<Vec<MstRangeEntry>, LoamError> {
    struct ReadTxGuard<'a>(&'a Connection);
    impl Drop for ReadTxGuard<'_> {
        fn drop(&mut self) {
            let _ = self.0.execute_batch("ROLLBACK;");
        }
    }

    conn.execute_batch("BEGIN DEFERRED;")?;
    let guard = ReadTxGuard(conn);
    let mut mst = reload_mst(conn)?;
    let mut store = SqliteMstStore::new(conn);
    let rows = mst.range_with_node_meta(&mut store, lower, upper)?;
    std::mem::forget(guard);
    conn.execute_batch("COMMIT;")?;
    Ok(rows)
}

/// Persists an [`MstFlushDelta`] into `_mst_nodes` and `_mst_meta` inside the active transaction.
pub(crate) fn persist_flush_delta(
    conn: &Connection,
    delta: &MstFlushDelta,
) -> Result<(), LoamError> {
    if delta.full_replace {
        conn.execute("DELETE FROM _mst_nodes", [])?;
    } else if !delta.deleted_nodes.is_empty() {
        let mut del = conn.prepare_cached("DELETE FROM _mst_nodes WHERE node_id = ?1")?;
        for &node_id in &delta.deleted_nodes {
            del.execute(params![to_i64(node_id, "node_id")?])?;
        }
    }

    if !delta.dirty_nodes.is_empty() {
        let mut upsert = conn.prepare_cached(
            "INSERT INTO _mst_nodes (node_id, level, hash, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_id) DO UPDATE SET
                 level = excluded.level,
                 hash = excluded.hash,
                 data = excluded.data",
        )?;
        for (&node_id, node) in &delta.dirty_nodes {
            upsert.execute(params![
                to_i64(node_id, "node_id")?,
                i64::from(node.level),
                node.hash.as_slice(),
                node.pack()?,
            ])?;
        }
    }

    persist_meta(conn, delta.meta)
}

fn persist_meta(conn: &Connection, meta: MstMeta) -> Result<(), LoamError> {
    let max_hlc_bytes = meta.max_hlc.map(Hlc::to_bytes);
    let mut stmt = conn.prepare_cached(
        "INSERT INTO _mst_meta (id, root_id, root_hash, entry_count, max_hlc, next_node_id)
         VALUES (1, ?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET
             root_id = excluded.root_id,
             root_hash = excluded.root_hash,
             entry_count = excluded.entry_count,
             max_hlc = excluded.max_hlc,
             next_node_id = excluded.next_node_id",
    )?;
    stmt.execute(params![
        to_i64(meta.root_id, "root_id")?,
        meta.root_hash.as_slice(),
        to_i64(meta.entry_count, "entry_count")?,
        max_hlc_bytes.as_ref().map(|b| b.as_slice()),
        to_i64(meta.next_node_id, "next_node_id")?,
    ])?;
    Ok(())
}

fn try_load_healthy_mst(conn: &Connection) -> Result<Option<Mst>, LoamError> {
    let (log_count_i64, log_max_hlc_blob): (i64, Option<Vec<u8>>) = conn.query_row(
        "SELECT COUNT(*), MAX(hlc_ts) FROM _loam_history_log",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let Ok(log_count) = u64::try_from(log_count_i64) else {
        return Ok(None);
    };
    let log_max_hlc = match log_max_hlc_blob {
        Some(b) => match Hlc::from_slice(&b) {
            Ok(h) => Some(h),
            Err(_) => return Ok(None),
        },
        None => None,
    };

    let Ok(Some(meta)) = load_meta_row(conn) else {
        return Ok(None);
    };
    if meta.entry_count != log_count || meta.max_hlc != log_max_hlc {
        return Ok(None);
    }

    let (max_node_id_i64, node_rows): (i64, i64) = conn.query_row(
        "SELECT COALESCE(MAX(node_id), 0), COUNT(*) FROM _mst_nodes",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let Ok(max_node_id) = u64::try_from(max_node_id_i64) else {
        return Ok(None);
    };
    if meta.next_node_id == 0 || max_node_id >= meta.next_node_id {
        return Ok(None);
    }
    if log_count == 0 && node_rows != 0 {
        return Ok(None);
    }

    let mut store = SqliteMstStore::new(conn);
    Ok(Mst::from_persisted(&mut store, meta).ok())
}

fn load_meta_row(conn: &Connection) -> Result<Option<MstMeta>, LoamError> {
    let Some(parsed) = conn
        .query_row(
            "SELECT root_id, root_hash, entry_count, max_hlc, next_node_id
             FROM _mst_meta WHERE id = 1",
            [],
            |r| {
                let root_id: i64 = r.get(0)?;
                let root_hash: Vec<u8> = r.get(1)?;
                let entry_count: i64 = r.get(2)?;
                let max_hlc: Option<Vec<u8>> = r.get(3)?;
                let next_node_id: i64 = r.get(4)?;
                Ok((root_id, root_hash, entry_count, max_hlc, next_node_id))
            },
        )
        .optional()?
    else {
        return Ok(None);
    };

    let (root_id_i64, root_hash_bytes, entry_count_i64, max_hlc_blob, next_node_id_i64) = parsed;
    Ok(Some(MstMeta {
        root_id: to_u64(root_id_i64, "_mst_meta.root_id")?,
        root_hash: root_hash_bytes.try_into().map_err(|v: Vec<u8>| {
            CoreError::InvalidEncoding(format!(
                "expected 32-byte _mst_meta.root_hash, got {}",
                v.len()
            ))
        })?,
        entry_count: to_u64(entry_count_i64, "_mst_meta.entry_count")?,
        max_hlc: max_hlc_blob.as_deref().map(Hlc::from_slice).transpose()?,
        next_node_id: to_u64(next_node_id_i64, "_mst_meta.next_node_id")?,
    }))
}

fn to_i64(val: u64, field: &str) -> Result<i64, CoreError> {
    i64::try_from(val)
        .map_err(|_| CoreError::InvalidEncoding(format!("{field} {val} overflows i64")))
}

fn to_u64(val: i64, field: &str) -> Result<u64, CoreError> {
    u64::try_from(val).map_err(|_| CoreError::InvalidEncoding(format!("negative {field}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_conn() -> Connection {
        let conn = Connection::open_in_memory().expect("open memory");
        init_mst_tables(&conn).expect("init mst tables");
        conn
    }

    fn key(ms: u64, byte: u8) -> MstKey {
        MstKey::new(Hlc::new(ms, 0), Cid([byte; 32]))
    }

    fn apply_batch(
        conn: &Connection,
        mst: &mut Mst,
        inserts: &[MstKey],
        deletes: &[MstKey],
    ) -> Result<(), LoamError> {
        let mut store = SqliteMstStore::new(conn);
        for &k in inserts {
            mst.insert(&mut store, k)?;
        }
        for &k in deletes {
            mst.delete(&mut store, k)?;
        }
        let delta = mst.flush_dirty();
        persist_flush_delta(conn, &delta)
    }

    #[test]
    fn batched_insert_and_delete_coalesce_and_remain_permutation_invariant() {
        let conn_a = setup_conn();
        let conn_b = setup_conn();
        let mut mst_a = reload_mst(&conn_a).expect("load A");
        let mut mst_b = reload_mst(&conn_b).expect("load B");

        let keys: Vec<MstKey> = (1..=48u8)
            .map(|i| key(1_700_000_000_000 + u64::from(i) * 13, i))
            .collect();

        for chunk in keys.chunks(8) {
            conn_a.execute_batch("BEGIN IMMEDIATE;").expect("begin A");
            apply_batch(&conn_a, &mut mst_a, chunk, &[]).expect("apply A");
            conn_a.execute_batch("COMMIT;").expect("commit A");
        }

        let mut permuted: Vec<MstKey> = keys.iter().copied().rev().collect();
        permuted.rotate_left(11);
        let ephemeral = key(1_700_000_000_001, 0xEE);
        conn_b.execute_batch("BEGIN IMMEDIATE;").expect("begin B");
        apply_batch(&conn_b, &mut mst_b, &[ephemeral], &[]).expect("insert ephemeral");
        apply_batch(&conn_b, &mut mst_b, &permuted, &[ephemeral]).expect("apply B");
        conn_b.execute_batch("COMMIT;").expect("commit B");

        assert_eq!(
            read_sync_root_hash(&conn_a).expect("hash A"),
            read_sync_root_hash(&conn_b).expect("hash B")
        );

        conn_a
            .execute_batch("BEGIN IMMEDIATE;")
            .expect("begin del A");
        apply_batch(&conn_a, &mut mst_a, &[], &keys[..24]).expect("del A");
        conn_a.execute_batch("COMMIT;").expect("commit del A");

        conn_b
            .execute_batch("BEGIN IMMEDIATE;")
            .expect("begin del B");
        let rev_del: Vec<MstKey> = keys[..24].iter().copied().rev().collect();
        apply_batch(&conn_b, &mut mst_b, &[], &rev_del).expect("del B");
        conn_b.execute_batch("COMMIT;").expect("commit del B");

        assert_eq!(
            read_sync_root_hash(&conn_a).expect("post-del hash A"),
            read_sync_root_hash(&conn_b).expect("post-del hash B")
        );

        conn_a
            .execute_batch("BEGIN IMMEDIATE;")
            .expect("begin clear");
        apply_batch(&conn_a, &mut mst_a, &[], &keys[24..]).expect("clear A");
        conn_a.execute_batch("COMMIT;").expect("commit clear");
        assert_eq!(
            read_sync_root_hash(&conn_a).expect("empty"),
            EMPTY_ROOT_HASH
        );
        let rows: i64 = conn_a
            .query_row("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
            .expect("count");
        assert_eq!(rows, 0);
    }
}
