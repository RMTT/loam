//! Safe SQLite persistence for the **MST** backed by `_mst_nodes` and `_loam_meta['mst_meta']`
//! (zero `unsafe` FFI, zero virtual-table triggers).

use loam_core::mst::{
    EMPTY_ROOT_HASH, Mst, MstFlushDelta, MstKey, MstMeta, MstNode, MstNodeId, MstRangeEntry,
    MstStore,
};
use loam_core::{Cid, CoreError, Hlc};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::LoamError;

const MST_META_KEY: &str = "mst_meta";

/// Read-only backing page loader for [`Mst`] backed by the SQLite `_mst_nodes` table.
pub(crate) struct SqliteMstStore<'a> {
    conn: &'a Connection,
    sqlite_error: Option<rusqlite::Error>,
}

impl<'a> SqliteMstStore<'a> {
    pub(crate) const fn new(conn: &'a Connection) -> Self {
        Self {
            conn,
            sqlite_error: None,
        }
    }
}

impl MstStore for SqliteMstStore<'_> {
    fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
        let id_i64 = to_i64(id, "id")?;
        let mut stmt = match self
            .conn
            .prepare_cached("SELECT level, hash, data FROM _mst_nodes WHERE id = ?1")
        {
            Ok(stmt) => stmt,
            Err(e) => {
                let msg = format!("prepare _mst_nodes failed: {e}");
                self.sqlite_error = Some(e);
                return Err(CoreError::InvalidEncoding(msg));
            }
        };
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = match stmt
            .query_row(params![id_i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
        {
            Ok(row) => row,
            Err(e) => {
                let msg = format!("load _mst_nodes failed: {e}");
                self.sqlite_error = Some(e);
                return Err(CoreError::InvalidEncoding(msg));
            }
        };

        let Some((level_i64, hash_bytes, data)) = row else {
            return Ok(None);
        };
        let level = u32::try_from(level_i64).map_err(|_| {
            CoreError::InvalidEncoding(format!("invalid _mst_nodes.level {level_i64}"))
        })?;
        let expected_hash: [u8; 32] = hash_bytes.try_into().map_err(|v: Vec<u8>| {
            CoreError::InvalidEncoding(format!(
                "expected 32-byte _mst_nodes.hash for id {id}, got {}",
                v.len()
            ))
        })?;
        Ok(Some(MstNode::unpack(level, expected_hash, &data)?))
    }
}

/// Initializes `_mst_nodes` and ensures the packed `'mst_meta'` entry exists in `_loam_meta`
/// (idempotent).
pub(crate) fn init_mst_tables(conn: &Connection) -> Result<(), LoamError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _loam_meta (
            key TEXT PRIMARY KEY NOT NULL,
            value BLOB NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS _mst_nodes (
            id INTEGER PRIMARY KEY,
            level INTEGER NOT NULL,
            hash BLOB NOT NULL,
            data BLOB NOT NULL
        ) STRICT;",
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO _loam_meta (key, value) VALUES (?1, ?2)",
        params![MST_META_KEY, MstMeta::default().to_bytes()],
    )?;
    Ok(())
}

/// Verifies `_loam_meta['mst_meta']` and `_mst_nodes` against `_loam_history_log` in a single pass
/// on open.
///
/// If healthy, returns the rehydrated [`Mst`] with its right spine already pinned (zero
/// rebuild). On any metadata mismatch or node corruption, atomically rebuilds `_mst_nodes` and
/// `_loam_meta['mst_meta']` in $O(n)$ sorted right-spine order.
pub(crate) fn load_or_heal_mst(conn: &Connection) -> Result<Mst, LoamError> {
    if let Some(mst) = try_load_healthy_mst(conn)? {
        return Ok(mst);
    }
    rebuild_mst_tx(conn)
}

/// Rehydrates [`Mst`] from `_loam_meta['mst_meta']` and pins its right spine from `_mst_nodes`.
pub(crate) fn reload_mst(conn: &Connection) -> Result<Mst, LoamError> {
    let meta = load_meta_row(conn)?.unwrap_or_default();
    let mut store = SqliteMstStore::new(conn);
    Ok(Mst::from_persisted(&mut store, meta)?)
}

/// Atomically rebuilds `_mst_nodes` and `_loam_meta['mst_meta']` in $O(n)$ time and
/// $O(\log_{16} n)$ memory by streaming sorted keys from `_loam_history_log` and persisting each
/// finalized node directly into `_mst_nodes` inside a `BEGIN IMMEDIATE ... COMMIT` transaction.
pub(crate) fn rebuild_mst_tx(conn: &Connection) -> Result<Mst, LoamError> {
    crate::storage::with_immediate_tx(conn, |conn| {
        conn.execute("DELETE FROM _mst_nodes", [])?;
        let mut insert_node = conn.prepare_cached(
            "INSERT INTO _mst_nodes (id, level, hash, data) VALUES (?1, ?2, ?3, ?4)",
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
        let meta = mst.rebuild_sorted_streaming(key_stream, |id, node| {
            insert_node.execute(params![
                to_i64(id, "id")?,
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
/// `_loam_meta['mst_meta']` once inside the caller's active SQLite transaction.
pub(crate) fn insert_mst_key_in_tx(
    conn: &Connection,
    mst: &mut Mst,
    key: MstKey,
) -> Result<(), LoamError> {
    insert_mst_keys_in_tx(conn, mst, [key])
}

/// Inserts a batch of 42-byte [`MstKey`]s into `mst` and flushes dirty `_mst_nodes` pages and
/// `_loam_meta['mst_meta']` once inside the caller's active SQLite transaction.
pub(crate) fn insert_mst_keys_in_tx(
    conn: &Connection,
    mst: &mut Mst,
    keys: impl IntoIterator<Item = MstKey>,
) -> Result<(), LoamError> {
    let mut store = SqliteMstStore::new(conn);
    let mut inserted_any = false;
    for key in keys {
        inserted_any |= mst.insert(&mut store, key)?;
    }
    if inserted_any {
        let delta = mst.flush_dirty();
        persist_flush_delta(conn, &delta)?;
    }
    Ok(())
}

/// Removes a batch of 42-byte [`MstKey`]s from `mst` and deletes any orphaned `_mst_nodes` rows
/// and updates `_loam_meta['mst_meta']` inside the caller's active SQLite transaction.
pub(crate) fn remove_mst_keys_in_tx(
    conn: &Connection,
    mst: &mut Mst,
    keys: impl IntoIterator<Item = MstKey>,
) -> Result<(), LoamError> {
    let mut store = SqliteMstStore::new(conn);
    let mut deleted_any = false;
    for key in keys {
        deleted_any |= mst.delete(&mut store, key)?;
    }
    if deleted_any {
        let delta = mst.flush_dirty();
        persist_flush_delta(conn, &delta)?;
    }
    Ok(())
}

/// Clears all `_mst_nodes` rows and resets `_loam_meta['mst_meta']` to an empty **MST** inside
/// the caller's active SQLite transaction.
pub(crate) fn reset_mst_empty_in_tx(conn: &Connection) -> Result<Mst, LoamError> {
    conn.execute("DELETE FROM _mst_nodes", [])?;
    persist_meta(conn, MstMeta::default())?;
    Ok(Mst::new())
}

/// Reads the committed 32-byte **MST** root hash from `_loam_meta['mst_meta']`.
pub(crate) fn read_sync_root_hash(conn: &Connection) -> Result<[u8; 32], LoamError> {
    Ok(load_meta_row(conn)?.map_or(EMPTY_ROOT_HASH, |meta| meta.root_hash))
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
    conn.execute_batch("COMMIT;")?;
    std::mem::forget(guard);
    Ok(rows)
}

/// Persists an [`MstFlushDelta`] into `_mst_nodes` and `_loam_meta['mst_meta']` inside the active
/// transaction.
pub(crate) fn persist_flush_delta(
    conn: &Connection,
    delta: &MstFlushDelta,
) -> Result<(), LoamError> {
    if delta.full_replace {
        conn.execute("DELETE FROM _mst_nodes", [])?;
    } else if !delta.deleted_nodes.is_empty() {
        let mut del = conn.prepare_cached("DELETE FROM _mst_nodes WHERE id = ?1")?;
        for &id in &delta.deleted_nodes {
            del.execute(params![to_i64(id, "id")?])?;
        }
    }

    if !delta.dirty_nodes.is_empty() {
        let mut upsert = conn.prepare_cached(
            "INSERT INTO _mst_nodes (id, level, hash, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 level = excluded.level,
                 hash = excluded.hash,
                 data = excluded.data",
        )?;
        for (&id, node) in &delta.dirty_nodes {
            upsert.execute(params![
                to_i64(id, "id")?,
                i64::from(node.level),
                node.hash.as_slice(),
                node.pack()?,
            ])?;
        }
    }

    persist_meta(conn, delta.meta)
}

fn persist_meta(conn: &Connection, meta: MstMeta) -> Result<(), LoamError> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO _loam_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )?;
    stmt.execute(params![MST_META_KEY, meta.to_bytes()])?;
    Ok(())
}

fn try_load_healthy_mst(conn: &Connection) -> Result<Option<Mst>, LoamError> {
    struct ReadTxGuard<'a>(&'a Connection);
    impl Drop for ReadTxGuard<'_> {
        fn drop(&mut self) {
            let _ = self.0.execute_batch("ROLLBACK;");
        }
    }

    conn.execute_batch("BEGIN DEFERRED;")?;
    let guard = ReadTxGuard(conn);
    let res = (|| -> Result<Option<Mst>, LoamError> {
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

        let meta = match load_meta_row(conn) {
            Ok(Some(meta)) => meta,
            Ok(None) | Err(LoamError::Core(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        if meta.entry_count != log_count || meta.max_hlc != log_max_hlc {
            return Ok(None);
        }

        let (max_id_i64, node_rows): (i64, i64) = conn.query_row(
            "SELECT COALESCE(MAX(id), 0), COUNT(*) FROM _mst_nodes",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let Ok(max_id) = u64::try_from(max_id_i64) else {
            return Ok(None);
        };
        if meta.next_id == 0 || max_id >= meta.next_id {
            return Ok(None);
        }
        if log_count == 0 && node_rows != 0 {
            return Ok(None);
        }

        let mut store = SqliteMstStore::new(conn);
        match Mst::from_persisted(&mut store, meta) {
            Ok(mst) => Ok(Some(mst)),
            Err(_) => {
                if let Some(sqlite_err) = store.sqlite_error.take() {
                    Err(LoamError::Sqlite(sqlite_err))
                } else {
                    Ok(None)
                }
            }
        }
    })();
    conn.execute_batch("COMMIT;")?;
    std::mem::forget(guard);
    res
}

fn load_meta_row(conn: &Connection) -> Result<Option<MstMeta>, LoamError> {
    let mut stmt = conn.prepare_cached("SELECT value FROM _loam_meta WHERE key = ?1")?;
    let raw: Option<Vec<u8>> = stmt
        .query_row(params![MST_META_KEY], |r| r.get(0))
        .optional()?;
    raw.map(|bytes| MstMeta::from_bytes(&bytes).map_err(LoamError::from))
        .transpose()
}

fn to_i64(val: u64, field: &str) -> Result<i64, CoreError> {
    i64::try_from(val)
        .map_err(|_| CoreError::InvalidEncoding(format!("{field} {val} overflows i64")))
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

    #[test]
    fn remove_mst_keys_in_tx_prunes_unreachable_nodes_and_matches_rebuild_mst() {
        let conn = setup_conn();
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
            ) STRICT;",
        )
        .expect("history table");

        let mut mst = reload_mst(&conn).expect("load mst");
        let keys: Vec<MstKey> = (1..=64u8)
            .map(|i| key(1_700_000_000_000 + u64::from(i) * 100, i))
            .collect();

        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
        insert_mst_keys_in_tx(&conn, &mut mst, keys.iter().copied()).expect("insert keys");
        for k in &keys {
            conn.execute(
                "INSERT INTO _loam_history_log (cid, parents_blob, ops_blob, hlc_ts, peer_id, is_stable, is_materialized)
                 VALUES (?1, X'00000000', X'00', ?2, 1, 1, 1)",
                params![k.cid().0.as_slice(), k.hlc_ts().to_bytes().as_slice()],
            )
            .expect("insert history row");
        }
        conn.execute_batch("COMMIT;").expect("commit");

        let nodes_before: i64 = conn
            .query_row("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
            .expect("count before");
        assert!(nodes_before > 1);

        // Delete the first 48 keys (<= horizon) via remove_mst_keys_in_tx and from _loam_history_log.
        let horizon = keys[47].hlc_ts();
        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin prune");
        remove_mst_keys_in_tx(&conn, &mut mst, keys[..48].iter().copied()).expect("remove keys");
        conn.execute(
            "DELETE FROM _loam_history_log WHERE hlc_ts <= ?1",
            params![horizon.to_bytes().as_slice()],
        )
        .expect("delete history");
        conn.execute_batch("COMMIT;").expect("commit prune");

        let nodes_after_prune: i64 = conn
            .query_row("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
            .expect("count after");
        let hash_after_prune = read_sync_root_hash(&conn).expect("hash after prune");
        assert!(
            nodes_after_prune < nodes_before,
            "unreachable _mst_nodes must be reclaimed ({nodes_after_prune} vs {nodes_before})"
        );

        let rebuilt = rebuild_mst_tx(&conn).expect("rebuild mst");
        let nodes_rebuilt: i64 = conn
            .query_row("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
            .expect("count rebuilt");
        assert_eq!(hash_after_prune, rebuilt.root_hash());
        assert_eq!(nodes_after_prune, nodes_rebuilt);
    }
}
