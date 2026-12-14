use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::mst::{EMPTY_ROOT_HASH, Mst, MstKey, MstMeta, MstNode, MstNodeId, MstStore};
use loam_core::{
    Cid, CoreError, DocOp, EventBlock, FieldType, Fields, Hlc, Id, ManualClock, NodeId, Value,
};
use loam_db::rusqlite::{Connection, params};
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};
use tempfile::tempdir;

#[derive(Default)]
struct MemStore(BTreeMap<MstNodeId, MstNode>);

impl MstStore for MemStore {
    fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
        Ok(self.0.get(&id).cloned())
    }
}

fn note_schema() -> CollectionSchema {
    CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false))
}

fn expected_root_hash(keys: &[MstKey]) -> [u8; 32] {
    let mut mst = Mst::new();
    let mut store = MemStore::default();
    for &k in keys {
        mst.insert(&mut store, k).expect("insert");
    }
    mst.root_hash()
}

fn insert_raw_history_block(conn: &Connection, b: &EventBlock) {
    conn.execute(
        "INSERT OR IGNORE INTO _loam_peers (node_id) VALUES (?1)",
        params![b.node_id.0.as_slice()],
    )
    .expect("peer");
    let mut tagged_ops = vec![0x00u8];
    tagged_ops.extend_from_slice(&b.encode_ops_blob().expect("ops"));
    conn.execute(
        "INSERT INTO _loam_history_log
         (cid, parents_blob, ops_blob, hlc_ts, peer_id, is_stable, is_materialized)
         VALUES (?1, ?2, ?3, ?4, (SELECT peer_id FROM _loam_peers WHERE node_id = ?5), 0, 1)",
        params![
            b.cid.0.as_slice(),
            b.encode_parents_blob().expect("parents"),
            tagged_ops,
            b.hlc_ts.to_bytes().as_slice(),
            b.node_id.0.as_slice(),
        ],
    )
    .expect("history insert");
}

#[test]
fn local_writes_and_rollbacks_update_mst_atomically() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([1u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&note_schema()).expect("notes");
    db.register_collection(
        &CollectionSchema::new("ui_prefs")
            .with_replicated(false)
            .field(FieldDef::new("theme", FieldType::Text, false)),
    )
    .expect("prefs");
    assert_eq!(db.sync_root_hash().unwrap(), EMPTY_ROOT_HASH);

    db.create_raw("notes", &Fields::new().set("body", "first"))
        .expect("create 1");
    clock.advance_ms(10);
    db.create_raw("notes", &Fields::new().set("body", "second"))
        .expect("create 2");

    // Local-only writes do not affect MST.
    let hash_before_local = db.sync_root_hash().unwrap();
    db.put(
        &Id::raw("ui_prefs", "p1"),
        &Fields::new().set("theme", "dark"),
    )
    .expect("local");
    assert_eq!(db.sync_root_hash().unwrap(), hash_before_local);

    // Every persisted _mst_nodes payload fits inside a 4 KiB page.
    let max_bytes: i64 = db
        .sql_query_one("SELECT MAX(LENGTH(data)) FROM _mst_nodes", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert!(max_bytes < 4096);

    // Aborted tx leaves MST unchanged; rolled-back savepoint emits only surviving mutations.
    let err: Result<(), LoamError> = db.tx(|tx| {
        tx.create_raw("notes", &Fields::new().set("body", "aborted"))?;
        Err(LoamError::Aborted("cancel".into()))
    });
    assert!(err.is_err());
    assert_eq!(db.sync_root_hash().unwrap(), hash_before_local);

    clock.advance_ms(10);
    db.tx(|tx| {
        tx.create_raw("notes", &Fields::new().set("body", "kept"))?;
        let sp: Result<(), LoamError> = tx.savepoint(|s| {
            s.create_raw("notes", &Fields::new().set("body", "reverted"))?;
            Err(LoamError::Aborted("sp".into()))
        });
        assert!(sp.is_err());
        Ok(())
    })
    .expect("commit with savepoint");

    let keys: Vec<MstKey> = db
        .sync()
        .export_since(&[])
        .unwrap()
        .iter()
        .map(|b| MstKey::new(b.hlc_ts, b.cid))
        .collect();
    assert_eq!(keys.len(), 3);
    assert_eq!(db.sync_root_hash().unwrap(), expected_root_hash(&keys));
}

#[test]
fn order_independent_history_produces_identical_sync_root_hash() {
    let dir = tempdir().expect("tempdir");
    let path_a = dir.path().join("a.db");
    let path_b = dir.path().join("b.db");

    let blocks: Vec<EventBlock> = (0..48u64)
        .map(|i| {
            EventBlock::new(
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
            .expect("block")
        })
        .collect();

    let mut db_a = LoamDb::open(&path_a, NodeId([1u8; 32])).expect("open A");
    let mut db_b = LoamDb::open(&path_b, NodeId([2u8; 32])).expect("open B");
    drop(db_a);
    drop(db_b);

    {
        let conn_a = Connection::open(&path_a).expect("conn A");
        for b in &blocks {
            insert_raw_history_block(&conn_a, b);
        }
        let conn_b = Connection::open(&path_b).expect("conn B");
        let mut permuted: Vec<&EventBlock> = blocks.iter().rev().collect();
        permuted.rotate_left(13);
        for b in permuted {
            insert_raw_history_block(&conn_b, b);
        }
    }

    db_a = LoamDb::open(&path_a, NodeId([1u8; 32])).expect("reopen A");
    db_b = LoamDb::open(&path_b, NodeId([2u8; 32])).expect("reopen B");
    let expected_keys: Vec<MstKey> = blocks
        .iter()
        .map(|b| MstKey::new(b.hlc_ts, b.cid))
        .collect();
    let expected = expected_root_hash(&expected_keys);
    assert_eq!(db_a.sync_root_hash().unwrap(), expected);
    assert_eq!(db_b.sync_root_hash().unwrap(), expected);
}

#[test]
fn range_and_point_queries_work_on_writer_and_wal_reader() {
    let dir = tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut db = LoamDb::open_with_config(
        dir.path().join("range.db"),
        LoamConfig::new(NodeId([7u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&note_schema()).expect("register");

    for i in 0..10u64 {
        clock.advance_ms(100);
        db.create_raw("notes", &Fields::new().set("body", format!("note-{i}")))
            .expect("create");
    }

    let blocks = db.sync().export_since(&[]).unwrap();
    let lo = MstKey::new(blocks[2].hlc_ts, Cid([0u8; 32]));
    let hi = MstKey::new(blocks[6].hlc_ts, Cid([0xFFu8; 32]));
    let range = db.mst_range(Some(lo), Some(hi)).unwrap();
    assert_eq!(range.len(), 5);
    assert!(db.mst_range(Some(hi), Some(lo)).unwrap().is_empty());

    let reader = db.open_reader().expect("reader");
    assert_eq!(
        reader.sync_root_hash().unwrap(),
        db.sync_root_hash().unwrap()
    );
    let target = MstKey::new(blocks[4].hlc_ts, blocks[4].cid);
    let point = reader.mst_range(Some(target), Some(target)).unwrap();
    assert_eq!(point.len(), 1);
    assert_eq!(point[0].key, target);

    // Concurrent WAL reader sees subsequent commits immediately.
    clock.advance_ms(100);
    db.create_raw("notes", &Fields::new().set("body", "note-10"))
        .expect("create 10");
    assert_eq!(
        reader.sync_root_hash().unwrap(),
        db.sync_root_hash().unwrap()
    );
    assert_eq!(reader.mst_range(None, None).unwrap().len(), 11);
}

#[test]
fn rebuild_mst_and_startup_self_healing_recover_from_drift() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("self_heal.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let canonical = {
        let mut db = LoamDb::open_with_config(
            &path,
            LoamConfig::new(NodeId([4u8; 32])).with_clock(Arc::clone(&clock)),
        )
        .expect("open");
        db.register_collection(&note_schema()).expect("register");
        for i in 0..32u64 {
            clock.advance_ms(25);
            db.create_raw("notes", &Fields::new().set("body", format!("heal-{i}")))
                .expect("create");
        }
        db.sync_root_hash().unwrap()
    };

    // 1. Corrupt `_loam_meta['mst_meta']` and wipe `_mst_nodes` out of band -> `LoamDb::open` self-heals.
    {
        let raw = Connection::open(&path).expect("raw");
        raw.execute("DELETE FROM _mst_nodes", []).unwrap();
        let bad_meta = MstMeta {
            root_id: 0,
            root_hash: [0xAAu8; 32],
            entry_count: 0,
            max_hlc: None,
            next_id: 1,
        };
        raw.execute(
            "UPDATE _loam_meta SET value = ?1 WHERE key = 'mst_meta'",
            params![bad_meta.to_bytes()],
        )
        .unwrap();
    }
    let mut db = LoamDb::open(&path, NodeId([4u8; 32])).expect("healed open");
    assert_eq!(db.sync_root_hash().unwrap(), canonical);
    assert_eq!(db.mst_range(None, None).unwrap().len(), 32);

    // 2. Corrupt a node payload & next_id + inject external history row -> open heals all drift.
    drop(db);
    let extra = EventBlock::new(
        vec![],
        BTreeMap::from([(
            Id::raw("notes", "ext-1"),
            DocOp::Upsert(Fields::new().set("body", "ext").into()),
        )]),
        Hlc::new(1_700_000_999_000, 0),
        NodeId([9u8; 32]),
    )
    .expect("extra block");
    {
        let raw = Connection::open(&path).expect("raw 2");
        raw.execute(
            "UPDATE _mst_nodes SET data = X'DEADBEEF' WHERE id = (SELECT MIN(id) FROM _mst_nodes)",
            [],
        )
        .unwrap();
        let raw_meta: Vec<u8> = raw
            .query_row(
                "SELECT value FROM _loam_meta WHERE key = 'mst_meta'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut stale_meta = MstMeta::from_bytes(&raw_meta).unwrap();
        stale_meta.next_id = 1;
        raw.execute(
            "UPDATE _loam_meta SET value = ?1 WHERE key = 'mst_meta'",
            params![stale_meta.to_bytes()],
        )
        .unwrap();
        insert_raw_history_block(&raw, &extra);
    }
    let mut db = LoamDb::open(&path, NodeId([4u8; 32])).expect("healed open 2");
    let keys: Vec<MstKey> = db
        .sync()
        .export_since(&[])
        .unwrap()
        .iter()
        .map(|b| MstKey::new(b.hlc_ts, b.cid))
        .collect();
    assert_eq!(keys.len(), 33);
    assert_eq!(db.sync_root_hash().unwrap(), expected_root_hash(&keys));

    // 3. Clearing history via raw SQLite and calling rebuild_mst() restores EMPTY_ROOT_HASH and 0 _mst_nodes.
    drop(db);
    {
        let raw = Connection::open(&path).expect("raw 3");
        raw.execute("DELETE FROM _loam_history_log", []).unwrap();
    }
    let mut db = LoamDb::open(&path, NodeId([4u8; 32])).expect("reopen 3");
    assert_eq!(db.rebuild_mst().unwrap(), EMPTY_ROOT_HASH);
    assert!(db.mst_range(None, None).unwrap().is_empty());
}
