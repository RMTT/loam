use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::mst::{EMPTY_ROOT_HASH, Mst, MstKey, MstNode, MstNodeId, MstStore};
use loam_core::{
    Cid, CoreError, DocOp, EventBlock, FieldType, Fields, Hlc, Id, ManualClock, NodeId, Value,
};
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};

struct MemStore(BTreeMap<MstNodeId, MstNode>);

impl MstStore for MemStore {
    fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
        Ok(self.0.get(&id).cloned())
    }
}

fn note_schema() -> CollectionSchema {
    CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false))
}

fn local_pref_schema() -> CollectionSchema {
    CollectionSchema::new("ui_prefs")
        .with_replicated(false)
        .field(FieldDef::new("theme", FieldType::Text, false))
}

fn expected_root_hash(keys: &[MstKey]) -> [u8; 32] {
    let mut mst = Mst::new();
    let mut store = MemStore(BTreeMap::new());
    for &key in keys {
        mst.insert(&mut store, key).expect("insert");
    }
    mst.root_hash()
}

fn temp_db_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "loam_slice04_{}_{}",
        name,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir.join("replica.sqlite")
}

#[test]
fn local_writes_update_mst_tables_atomically_and_rollbacks_leave_state_unchanged() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let config = LoamConfig::new(NodeId([1u8; 32])).with_clock(Arc::clone(&clock));
    let mut db = LoamDb::open_in_memory_with_config(config).expect("open db");
    db.register_collection(&note_schema()).expect("register");
    db.register_collection(&local_pref_schema())
        .expect("register local");

    assert_eq!(db.sync_root_hash().expect("root hash"), EMPTY_ROOT_HASH);
    assert!(db.mst_range(None, None).expect("empty range").is_empty());

    // 1. Committed writes persist packed _mst_nodes (< 4096B) and _mst_meta atomically.
    let id1 = db
        .create_raw("notes", &Fields::new().set("body", "first"))
        .expect("create first");
    clock.advance_ms(10);
    let _id2 = db
        .create_raw("notes", &Fields::new().set("body", "second"))
        .expect("create second");

    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 2);
    let expected_keys: Vec<MstKey> = blocks
        .iter()
        .map(|b| MstKey::new(b.hlc_ts, b.cid))
        .collect();
    let hash_after_two = db.sync_root_hash().expect("root hash");
    assert_eq!(hash_after_two, expected_root_hash(&expected_keys));
    assert_ne!(hash_after_two, EMPTY_ROOT_HASH);

    let node_sizes: Vec<usize> = db
        .with_read_conn(|conn| {
            let mut stmt = conn.prepare("SELECT length(data) FROM _mst_nodes")?;
            let rows = stmt
                .query_map([], |r| r.get::<_, i64>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows.into_iter().map(|n| n as usize).collect())
        })
        .expect("read _mst_nodes");
    assert!(!node_sizes.is_empty());
    assert!(node_sizes.iter().all(|&sz| sz < 4096));

    // 2. Local-only (replicated = false) writes emit no EventBlock and do not touch MST.
    clock.advance_ms(10);
    db.create_raw("ui_prefs", &Fields::new().set("theme", "dark"))
        .expect("local write");
    assert_eq!(db.sync_root_hash().expect("unchanged hash"), hash_after_two);
    assert_eq!(db.mst_range(None, None).expect("range").len(), 2);

    // 3. Rolled-back transaction must NOT alter sync_root_hash or _mst_nodes.
    clock.advance_ms(10);
    let err: Result<(), LoamError> = db.tx(|tx| {
        tx.patch(&id1, Fields::new().set("body", "aborted"))?;
        Err(LoamError::Internal("force rollback".to_string()))
    });
    assert!(err.is_err());
    assert_eq!(db.sync_root_hash().expect("root hash"), hash_after_two);
    assert_eq!(db.mst_range(None, None).expect("range").len(), 2);

    // 4. Nested savepoint rollback inside a committed tx emits only surviving mutations.
    clock.advance_ms(10);
    db.tx(|tx| {
        tx.patch(&id1, Fields::new().set("body", "kept"))?;
        let sp_err: Result<(), LoamError> = tx.savepoint(|sp0| {
            sp0.savepoint(|sp1| {
                sp1.create_raw("notes", &Fields::new().set("body", "dropped"))?;
                Ok(())
            })?;
            Err(LoamError::Internal("rollback sp0".to_string()))
        });
        assert!(sp_err.is_err());
        Ok(())
    })
    .expect("commit with rolled-back nested savepoint");

    let blocks_after_sp = db.export_blocks().expect("export after sp");
    assert_eq!(blocks_after_sp.len(), 3);
    let keys_after_sp: Vec<MstKey> = blocks_after_sp
        .iter()
        .map(|b| MstKey::new(b.hlc_ts, b.cid))
        .collect();
    assert_eq!(
        db.sync_root_hash().expect("hash after sp"),
        expected_root_hash(&keys_after_sp)
    );
    assert_eq!(db.mst_range(None, None).expect("range").len(), 3);
}

#[test]
fn replicas_with_same_event_blocks_in_different_orders_have_identical_sync_root_hash() {
    let mut blocks = Vec::new();
    for i in 0..48u64 {
        let block = EventBlock::new(
            vec![],
            BTreeMap::from([(
                Id::raw("notes", format!("doc-{i}")),
                DocOp::Upsert(
                    Fields::new()
                        .set("body", Value::Text(format!("payload-{i}")))
                        .into(),
                ),
            )]),
            Hlc::new(1_700_000_000_000 + i * 7, (i % 5) as u16),
            NodeId([(i as u8).wrapping_add(1); 32]),
        )
        .expect("block");
        blocks.push(block);
    }

    let mut db_a = LoamDb::open_in_memory(NodeId([1u8; 32])).expect("open A");
    let mut db_b = LoamDb::open_in_memory(NodeId([2u8; 32])).expect("open B");

    // Replica A stores blocks in forward order and rebuilds MST.
    db_a.tx(|tx| {
        for b in &blocks {
            tx.execute(
                "INSERT INTO _loam_history_log
                 (cid, parents_blob, ops_blob, hlc_ts, node_id, is_stable, is_materialized)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
                rusqlite::params![
                    b.cid.0.as_slice(),
                    b.encode_parents_blob()?,
                    b.encode_ops_blob()?,
                    b.hlc_ts.to_bytes().as_slice(),
                    b.node_id.0.as_slice(),
                ],
            )?;
        }
        Ok(())
    })
    .expect("insert A");
    let hash_a = db_a.rebuild_mst().expect("rebuild A");

    // Replica B stores blocks in reversed + rotated order and rebuilds MST.
    let mut permuted: Vec<&EventBlock> = blocks.iter().rev().collect();
    permuted.rotate_left(13);
    db_b.tx(|tx| {
        for b in &permuted {
            tx.execute(
                "INSERT INTO _loam_history_log
                 (cid, parents_blob, ops_blob, hlc_ts, node_id, is_stable, is_materialized)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
                rusqlite::params![
                    b.cid.0.as_slice(),
                    b.encode_parents_blob()?,
                    b.encode_ops_blob()?,
                    b.hlc_ts.to_bytes().as_slice(),
                    b.node_id.0.as_slice(),
                ],
            )?;
        }
        Ok(())
    })
    .expect("insert B");
    let hash_b = db_b.rebuild_mst().expect("rebuild B");

    let expected_keys: Vec<MstKey> = blocks
        .iter()
        .map(|b| MstKey::new(b.hlc_ts, b.cid))
        .collect();
    assert_eq!(hash_a, hash_b);
    assert_eq!(hash_a, expected_root_hash(&expected_keys));
    assert_eq!(db_a.sync_root_hash().expect("root A"), hash_a);
    assert_eq!(db_b.sync_root_hash().expect("root B"), hash_b);
}

#[test]
fn range_and_point_queries_work_on_writer_and_concurrent_wal_reader() {
    let path = temp_db_path("range_queries");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let config = LoamConfig::new(NodeId([7u8; 32])).with_clock(Arc::clone(&clock));
    let mut db = LoamDb::open_with_config(&path, config).expect("open db");
    db.register_collection(&note_schema()).expect("register");

    for i in 0..10u64 {
        clock.advance_ms(100);
        db.create_raw("notes", &Fields::new().set("body", format!("note-{i}")))
            .expect("create");
    }

    let blocks = db.export_blocks().expect("export");
    assert_eq!(blocks.len(), 10);

    let lo_key = MstKey::new(blocks[2].hlc_ts, Cid([0u8; 32]));
    let hi_key = MstKey::new(blocks[6].hlc_ts, Cid([0xFFu8; 32]));

    // Bounded range query on primary writer (backed by hot LRU + pinned right spine).
    let range_rows = db
        .mst_range(Some(lo_key), Some(hi_key))
        .expect("writer range query");
    assert_eq!(range_rows.len(), 5);
    for (idx, entry) in range_rows.iter().enumerate() {
        assert_eq!(entry.key.hlc_ts(), blocks[idx + 2].hlc_ts);
        assert_eq!(entry.key.cid(), blocks[idx + 2].cid);
        assert!(entry.subtree_count >= 1);
    }

    // Inverted range returns empty cleanly.
    assert!(
        db.mst_range(Some(hi_key), Some(lo_key))
            .expect("inverted range")
            .is_empty()
    );

    // Point lookup and full scan on independent read-only WAL LoamReader.
    let reader = db.open_reader().expect("open reader");
    assert_eq!(
        reader.sync_root_hash().expect("reader root hash"),
        db.sync_root_hash().expect("writer root hash")
    );
    let target = MstKey::new(blocks[4].hlc_ts, blocks[4].cid);
    let point = reader
        .mst_range(Some(target), Some(target))
        .expect("reader point query");
    assert_eq!(point.len(), 1);
    assert_eq!(point[0].key, target);

    // After another write on LoamDb, LoamReader observes the updated WAL snapshot seamlessly.
    clock.advance_ms(100);
    db.create_raw("notes", &Fields::new().set("body", "note-10"))
        .expect("create 10");
    assert_eq!(
        reader.sync_root_hash().expect("updated reader root hash"),
        db.sync_root_hash().expect("updated writer root hash")
    );
    assert_eq!(
        reader
            .mst_range(None, None)
            .expect("reader full scan")
            .len(),
        11
    );

    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn rebuild_mst_reconstructs_canonical_tree_in_linear_order() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let config = LoamConfig::new(NodeId([9u8; 32])).with_clock(Arc::clone(&clock));
    let mut db = LoamDb::open_in_memory_with_config(config).expect("open db");
    db.register_collection(&note_schema()).expect("register");

    for i in 0..64u64 {
        clock.advance_ms(5);
        db.create_raw("notes", &Fields::new().set("body", format!("doc-{i}")))
            .expect("create");
    }

    let canonical_hash = db.sync_root_hash().expect("canonical hash");
    assert_ne!(canonical_hash, EMPTY_ROOT_HASH);

    // Wipe _mst_nodes and corrupt _mst_meta out-of-band.
    db.tx(|tx| {
        tx.execute("DELETE FROM _mst_nodes", [])?;
        tx.execute(
            "UPDATE _mst_meta SET root_id = 0, root_hash = ?1, entry_count = 0, max_hlc = NULL WHERE id = 1",
            rusqlite::params![[0xAAu8; 32].as_slice()],
        )?;
        Ok(())
    })
    .expect("corrupt shadow tables");
    assert_eq!(db.sync_root_hash().expect("corrupted hash"), [0xAAu8; 32]);

    // Trigger O(n) sorted right-spine bulk reconstruction.
    let rebuilt_hash = db.rebuild_mst().expect("rebuild");
    assert_eq!(rebuilt_hash, canonical_hash);
    assert_eq!(db.sync_root_hash().expect("rebuilt hash"), canonical_hash);
    assert_eq!(db.mst_range(None, None).expect("range").len(), 64);

    // Clearing _loam_history_log and rebuilding restores EMPTY_ROOT_HASH and zero _mst_nodes rows.
    db.tx(|tx| {
        tx.execute("DELETE FROM _loam_history_log", [])?;
        Ok(())
    })
    .expect("clear history");
    assert_eq!(db.rebuild_mst().expect("rebuild empty"), EMPTY_ROOT_HASH);
    assert_eq!(db.sync_root_hash().expect("empty hash"), EMPTY_ROOT_HASH);
    assert!(db.mst_range(None, None).expect("empty range").is_empty());
    let node_rows: i64 = db
        .with_read_conn(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))?)
        })
        .expect("count _mst_nodes");
    assert_eq!(node_rows, 0);
}

#[test]
fn startup_self_healing_detects_meta_node_and_external_sqlite_drift_on_open() {
    let path = temp_db_path("self_heal");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let canonical_hash = {
        let config = LoamConfig::new(NodeId([4u8; 32])).with_clock(Arc::clone(&clock));
        let mut db = LoamDb::open_with_config(&path, config).expect("open db");
        db.register_collection(&note_schema()).expect("register");
        for i in 0..32u64 {
            clock.advance_ms(25);
            db.create_raw("notes", &Fields::new().set("body", format!("heal-{i}")))
                .expect("create");
        }
        db.sync_root_hash().expect("canonical hash")
    };

    // Case 1: Tamper _mst_meta (entry_count & max_hlc mismatch) while closed.
    {
        let raw = rusqlite::Connection::open(&path).expect("raw open 1");
        raw.execute(
            "UPDATE _mst_meta SET entry_count = 1, max_hlc = NULL WHERE id = 1",
            [],
        )
        .expect("tamper meta");
    }
    {
        let mut db = LoamDb::open(&path, NodeId([4u8; 32])).expect("reopen 1");
        assert_eq!(db.sync_root_hash().expect("healed 1"), canonical_hash);
        let (meta_count, meta_max_hlc): (i64, Option<Vec<u8>>) = db
            .with_read_conn(|conn| {
                Ok(conn.query_row(
                    "SELECT entry_count, max_hlc FROM _mst_meta WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            })
            .expect("meta 1");
        assert_eq!(meta_count, 32);
        assert!(meta_max_hlc.is_some());
        assert_eq!(db.mst_range(None, None).expect("range 1").len(), 32);
    }

    // Case 2: Corrupt _mst_nodes payload (hash mismatch) while closed.
    {
        let raw = rusqlite::Connection::open(&path).expect("raw open 2");
        raw.execute("UPDATE _mst_nodes SET data = X'DEADBEEF'", [])
            .expect("corrupt node payload");
    }
    {
        let mut db = LoamDb::open(&path, NodeId([4u8; 32])).expect("reopen 2");
        assert_eq!(db.sync_root_hash().expect("healed 2"), canonical_hash);
        assert_eq!(db.mst_range(None, None).expect("range 2").len(), 32);
    }

    // Case 3: Wipe _mst_nodes completely while keeping _mst_meta untouched.
    {
        let raw = rusqlite::Connection::open(&path).expect("raw open 3");
        raw.execute("DELETE FROM _mst_nodes", [])
            .expect("wipe _mst_nodes");
    }
    let next_id_before_clean_reopen = {
        let mut db = LoamDb::open(&path, NodeId([4u8; 32])).expect("reopen 3");
        assert_eq!(db.sync_root_hash().expect("healed 3"), canonical_hash);
        assert_eq!(db.mst_range(None, None).expect("range 3").len(), 32);
        db.with_read_conn(|conn| {
            Ok(
                conn.query_row("SELECT next_node_id FROM _mst_meta WHERE id = 1", [], |r| {
                    r.get::<_, i64>(0)
                })?,
            )
        })
        .expect("next_node_id")
    };

    // Case 4: Clean reopen of a healthy DB preserves _mst_meta without unnecessary rebuild.
    {
        let db = LoamDb::open(&path, NodeId([4u8; 32])).expect("clean reopen");
        assert_eq!(db.sync_root_hash().expect("clean hash"), canonical_hash);
        let next_id_after: i64 = db
            .with_read_conn(|conn| {
                Ok(
                    conn.query_row("SELECT next_node_id FROM _mst_meta WHERE id = 1", [], |r| {
                        r.get(0)
                    })?,
                )
            })
            .expect("next_node_id after");
        assert_eq!(next_id_after, next_id_before_clean_reopen);

        // Case 5: Plain external SQLite connection (no custom virtual table module needed!)
        // inserts a row into _loam_history_log directly; LoamDb::open detects drift and self-heals.
        let extra = EventBlock::new(
            vec![],
            BTreeMap::from([(
                Id::raw("notes", "oob-doc"),
                DocOp::Upsert(
                    Fields::new()
                        .set("body", Value::Text("oob".to_string()))
                        .into(),
                ),
            )]),
            Hlc::new(1_700_000_999_000, 0),
            NodeId([4u8; 32]),
        )
        .expect("extra block");
        let mut expected_keys: Vec<MstKey> = db
            .export_blocks()
            .expect("export")
            .into_iter()
            .map(|b| MstKey::new(b.hlc_ts, b.cid))
            .collect();
        expected_keys.push(MstKey::new(extra.hlc_ts, extra.cid));
        let expected_after_oob = expected_root_hash(&expected_keys);
        drop(db);

        {
            let raw = rusqlite::Connection::open(&path).expect("raw open 5");
            raw.execute(
                "INSERT INTO _loam_history_log
                 (cid, parents_blob, ops_blob, hlc_ts, node_id, is_stable, is_materialized)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
                rusqlite::params![
                    extra.cid.0.as_slice(),
                    extra.encode_parents_blob().expect("parents"),
                    extra.encode_ops_blob().expect("ops"),
                    extra.hlc_ts.to_bytes().as_slice(),
                    extra.node_id.0.as_slice(),
                ],
            )
            .expect("plain sqlite insert succeeds with normal tables");
        }

        let mut healed = LoamDb::open(&path, NodeId([4u8; 32])).expect("reopen 5");
        assert_eq!(
            healed.sync_root_hash().expect("healed 5"),
            expected_after_oob
        );
        assert_eq!(healed.mst_range(None, None).expect("range 5").len(), 33);

        // Case 6: Tampered next_node_id <= MAX(node_id) triggers self-heal on open.
        drop(healed);
        {
            let raw = rusqlite::Connection::open(&path).expect("raw open 6");
            raw.execute("UPDATE _mst_meta SET next_node_id = 1 WHERE id = 1", [])
                .expect("tamper next_node_id");
        }
        let healed_6 = LoamDb::open(&path, NodeId([4u8; 32])).expect("reopen 6");
        assert_eq!(
            healed_6.sync_root_hash().expect("healed 6"),
            expected_after_oob
        );
        let (max_id, next_id): (i64, i64) = healed_6
            .with_read_conn(|conn| {
                let max_id: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(node_id), 0) FROM _mst_nodes",
                    [],
                    |r| r.get(0),
                )?;
                let next_id: i64 =
                    conn.query_row("SELECT next_node_id FROM _mst_meta WHERE id = 1", [], |r| {
                        r.get(0)
                    })?;
                Ok((max_id, next_id))
            })
            .expect("check ids");
        assert!(next_id > max_id);
    }

    let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
}
