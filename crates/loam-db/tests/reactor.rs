use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use loam_core::{
    Cid, CoreError, DocOp, EventBlock, FieldType, Fields, Hlc, Id, ManualClock, MapDelta, MapKey,
    NodeId, Value,
};
use loam_db::{
    CollectionSchema, DEFAULT_REACTOR_BATCH_BLOCKS, DEFAULT_REACTOR_BATCH_WAIT, FieldDef,
    LoamConfig, LoamDb, LoamError, ReactorWorkerConfig,
};
use tempfile::tempdir;

fn task_schema() -> CollectionSchema {
    CollectionSchema::new("tasks")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("done", FieldType::Bool, false))
        .field(FieldDef::new("notes", FieldType::Text, true))
}

fn profile_schema() -> CollectionSchema {
    CollectionSchema::new("profiles")
        .field(FieldDef::new("name", FieldType::Text, false))
        .field(FieldDef::new("prefs", FieldType::Map, false))
}

fn open_mem(node: u8, ms: u64) -> (LoamDb, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(ms));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([node; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open mem");
    db.register_collection(&task_schema()).expect("tasks");
    db.register_collection(&profile_schema()).expect("profiles");
    (db, clock)
}

fn open_file(path: &std::path::Path, node: u8, ms: u64) -> (LoamDb, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(ms));
    let mut db = LoamDb::open_with_config(
        path,
        LoamConfig::new(NodeId([node; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open file");
    db.register_collection(&task_schema()).expect("tasks");
    db.register_collection(&profile_schema()).expect("profiles");
    (db, clock)
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

#[test]
fn ingest_verifies_cid_and_causal_clock_and_rehydrates_pending_pool() {
    let dir = tempdir().expect("tempdir");
    let path_a = dir.path().join("a.db");
    let path_b = dir.path().join("b.db");

    let (mut a, clock_a) = open_file(&path_a, 1, 1_000);
    let id = Id::raw("tasks", "t1");
    a.put(&id, &Fields::new().set("title", "init").set("done", false))
        .expect("b1");
    clock_a.set_ms(2_000);
    a.patch(&id, Fields::new().set("done", true)).expect("b2");
    let blocks = a.sync().export_since(&[]).expect("export");
    assert_eq!(blocks.len(), 2);

    let (mut b, _) = open_file(&path_b, 2, 500);

    // Tampered CID fails CoreError::CidMismatch.
    let mut bad_cid = blocks[0].clone();
    bad_cid.cid = Cid([0xEE; 32]);
    assert!(matches!(
        b.ingest_blocks([bad_cid]),
        Err(LoamError::Core(CoreError::CidMismatch))
    ));

    // Causal-clock violation (child HLC <= parent HLC) and non-root Hlc::ZERO both fail CausalViolation.
    let bad_child = EventBlock::new(
        vec![blocks[0].cid],
        BTreeMap::from([(id.clone(), DocOp::DeleteDoc)]),
        blocks[0].hlc_ts,
        NodeId([1u8; 32]),
    )
    .unwrap();
    assert!(matches!(
        b.ingest_blocks([blocks[0].clone(), bad_child]),
        Err(LoamError::CausalViolation(_))
    ));
    let zero_child = EventBlock::new(
        vec![Cid([0xAA; 32])],
        BTreeMap::from([(id.clone(), DocOp::DeleteDoc)]),
        Hlc::ZERO,
        NodeId([1u8; 32]),
    )
    .unwrap();
    assert!(matches!(
        b.ingest_blocks([zero_child]),
        Err(LoamError::CausalViolation(_))
    ));

    // Ingest child out of order -> parked in PendingPool, deduplicated, survives disk reopen.
    let rep = b
        .ingest_blocks([blocks[1].clone(), blocks[1].clone()])
        .unwrap();
    assert_eq!(rep.pending, 1);
    assert_eq!(rep.ready, 0);
    assert_eq!(rep.duplicates, 1);
    assert_eq!(b.reactor_status().pending, 1);
    assert!(b.get(&id).unwrap().is_none());
    drop(b);

    let (mut b_reopen, _) = open_file(&path_b, 2, 500);
    assert_eq!(b_reopen.reactor_status().pending, 1);

    // Arriving parent unblocks and materializes both blocks; MST root hashes match.
    b_reopen.ingest_blocks([blocks[0].clone()]).unwrap();
    assert_eq!(b_reopen.flush_reactor().unwrap(), 2);
    assert_eq!(
        b_reopen.get(&id).unwrap().unwrap().get("done"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        b_reopen.sync_root_hash().unwrap(),
        a.sync_root_hash().unwrap()
    );
}

#[test]
fn ready_branches_and_diamond_dag_materialize_without_head_of_line_blocking() {
    let (mut a, clock_a) = open_mem(1, 1_000);
    let (mut b, clock_b) = open_mem(2, 1_000);

    // Branch A: a1 -> a2 (we ingest a2 first so it parks).
    a.put(
        &Id::raw("tasks", "a"),
        &Fields::new().set("title", "a1").set("done", false),
    )
    .unwrap();
    clock_a.set_ms(2_000);
    a.patch(&Id::raw("tasks", "a"), Fields::new().set("title", "a2"))
        .unwrap();
    let a_blocks = a.sync().export_since(&[]).unwrap();

    // Branch B: b1 (ready immediately).
    clock_b.set_ms(1_500);
    b.put(
        &Id::raw("tasks", "b"),
        &Fields::new().set("title", "b1").set("done", false),
    )
    .unwrap();
    let b_blocks = b.sync().export_since(&[]).unwrap();

    let (mut c, _) = open_mem(3, 500);
    c.ingest_blocks([a_blocks[1].clone(), b_blocks[0].clone()])
        .unwrap();
    assert_eq!(c.reactor_status().pending, 1);
    assert_eq!(c.reactor_status().ready, 1);

    // Ready branch materializes without waiting for parked branch; local write anchors strictly to materialized_frontier.
    assert_eq!(c.materialize_step(10).unwrap(), 1);
    assert_eq!(c.sync().frontier(), vec![b_blocks[0].cid]);
    c.put(
        &Id::raw("tasks", "local"),
        &Fields::new().set("title", "c").set("done", false),
    )
    .unwrap();
    let local_block = c
        .sync()
        .export_since(&[])
        .unwrap()
        .into_iter()
        .find(|blk| blk.node_id == NodeId([3u8; 32]))
        .unwrap();
    assert_eq!(local_block.parents, vec![b_blocks[0].cid]);

    // Missing parent unblocks a2.
    c.ingest_blocks([a_blocks[0].clone()]).unwrap();
    assert_eq!(c.flush_reactor().unwrap(), 2);
    assert_eq!(
        c.get(&Id::raw("tasks", "a")).unwrap().unwrap().get("title"),
        Some(&Value::from("a2"))
    );

    // Diamond DAG (root -> {left, right} -> merge) ingested in reverse parks until root arrives, then flushes in one step.
    let (mut d, _) = open_mem(4, 100);
    let root = EventBlock::new(
        vec![],
        BTreeMap::from([(
            Id::raw("tasks", "d"),
            DocOp::Upsert(Fields::new().set("title", "root").set("done", false).into()),
        )]),
        Hlc::new(100, 0),
        NodeId([10; 32]),
    )
    .unwrap();
    let left = EventBlock::new(
        vec![root.cid],
        BTreeMap::from([(
            Id::raw("tasks", "d"),
            DocOp::Upsert(Fields::new().set("title", "left").into()),
        )]),
        Hlc::new(200, 0),
        NodeId([11; 32]),
    )
    .unwrap();
    let right = EventBlock::new(
        vec![root.cid],
        BTreeMap::from([(
            Id::raw("tasks", "d"),
            DocOp::Upsert(Fields::new().set("done", true).into()),
        )]),
        Hlc::new(200, 0),
        NodeId([12; 32]),
    )
    .unwrap();
    let mut merge_parents = vec![left.cid, right.cid];
    merge_parents.sort();
    let merge = EventBlock::new(
        merge_parents,
        BTreeMap::from([(
            Id::raw("tasks", "d"),
            DocOp::Upsert(Fields::new().set("notes", "merged").into()),
        )]),
        Hlc::new(300, 0),
        NodeId([13; 32]),
    )
    .unwrap();

    d.ingest_blocks([merge.clone(), right, left]).unwrap();
    assert_eq!(d.materialize_step(10).unwrap(), 0);
    d.ingest_blocks([root]).unwrap();
    assert_eq!(d.materialize_step(10).unwrap(), 4);
    assert_eq!(d.sync().frontier(), vec![merge.cid]);
    assert_eq!(
        d.get(&Id::raw("tasks", "d")).unwrap().unwrap().get("notes"),
        Some(&Value::from("merged"))
    );
}

#[test]
fn all_24_permutations_of_concurrent_lww_tie_break_and_loam_map_converge() {
    let task_id = Id::raw("tasks", "shared");
    let prof_id = Id::raw("profiles", "p1");

    let blocks = [
        EventBlock::new(
            vec![],
            BTreeMap::from([
                (
                    task_id.clone(),
                    DocOp::Upsert(
                        Fields::new()
                            .set("title", "from-node-1")
                            .set("done", false)
                            .into(),
                    ),
                ),
                (
                    prof_id.clone(),
                    DocOp::Patch {
                        fields: BTreeMap::from([("name".into(), Value::from("Ada"))]),
                        maps: BTreeMap::from([(
                            "prefs".into(),
                            MapDelta::new()
                                .with_ensure_map(true)
                                .patch("ui", MapDelta::new().set("theme", "light")),
                        )]),
                    },
                ),
            ]),
            Hlc::new(1_000, 0),
            NodeId([1u8; 32]),
        )
        .unwrap(),
        EventBlock::new(
            vec![],
            BTreeMap::from([(
                task_id.clone(),
                DocOp::Upsert(
                    Fields::new()
                        .set("title", "from-node-9")
                        .set("done", false)
                        .into(),
                ),
            )]),
            Hlc::new(1_000, 0),
            NodeId([9u8; 32]),
        )
        .unwrap(),
        EventBlock::new(
            vec![],
            BTreeMap::from([
                (
                    task_id.clone(),
                    DocOp::Upsert(Fields::new().set("done", true).into()),
                ),
                (
                    prof_id.clone(),
                    DocOp::Patch {
                        fields: BTreeMap::new(),
                        maps: BTreeMap::from([(
                            "prefs".into(),
                            MapDelta::new().patch("ui", MapDelta::new().set("font", 16_i64)),
                        )]),
                    },
                ),
            ]),
            Hlc::new(1_050, 0),
            NodeId([3u8; 32]),
        )
        .unwrap(),
        EventBlock::new(
            vec![],
            BTreeMap::from([(
                prof_id.clone(),
                DocOp::Patch {
                    fields: BTreeMap::new(),
                    maps: BTreeMap::from([("prefs".into(), MapDelta::new().set("beta", true))]),
                },
            )]),
            Hlc::new(1_050, 0),
            NodeId([4u8; 32]),
        )
        .unwrap(),
    ];

    fn gen_perms(k: usize, arr: &mut [usize; 4], out: &mut Vec<[usize; 4]>) {
        if k == 1 {
            out.push(*arr);
            return;
        }
        for i in 0..k {
            gen_perms(k - 1, arr, out);
            if k.is_multiple_of(2) {
                arr.swap(i, k - 1);
            } else {
                arr.swap(0, k - 1);
            }
        }
    }
    let mut perms = Vec::new();
    gen_perms(4, &mut [0, 1, 2, 3], &mut perms);
    assert_eq!(perms.len(), 24);

    let mut expected_root = None;
    for order in perms {
        let (mut db, _) = open_mem(50, 100);
        for idx in order {
            db.ingest_blocks([blocks[idx].clone()]).unwrap();
            db.materialize_step(1).unwrap();
        }
        let task = db.get(&task_id).unwrap().unwrap();
        assert_eq!(task.get("title"), Some(&Value::from("from-node-9")));
        assert_eq!(task.get("done"), Some(&Value::Bool(true)));
        let Value::Map(prefs) = db
            .get(&prof_id)
            .unwrap()
            .unwrap()
            .get("prefs")
            .unwrap()
            .clone()
        else {
            panic!("expected map");
        };
        assert_eq!(prefs.get(&MapKey::from("beta")), Some(&Value::from(true)));
        let root = db.sync_root_hash().unwrap();
        if let Some(exp) = expected_root {
            assert_eq!(root, exp);
        } else {
            expected_root = Some(root);
        }
    }
}

#[test]
fn not_null_dormant_revival_and_incomplete_root_patch_withholding() {
    let id = Id::raw("tasks", "t1");
    let create = EventBlock::new(
        vec![],
        BTreeMap::from([(
            id.clone(),
            DocOp::Upsert(
                Fields::new()
                    .set("title", "keep-me")
                    .set("done", false)
                    .into(),
            ),
        )]),
        Hlc::new(100, 0),
        NodeId([1u8; 32]),
    )
    .unwrap();
    let delete = EventBlock::new(
        vec![],
        BTreeMap::from([(id.clone(), DocOp::DeleteDoc)]),
        Hlc::new(200, 0),
        NodeId([2u8; 32]),
    )
    .unwrap();
    let partial_revive = EventBlock::new(
        vec![],
        BTreeMap::from([(
            id.clone(),
            DocOp::Upsert(Fields::new().set("done", true).into()),
        )]),
        Hlc::new(300, 0),
        NodeId([3u8; 32]),
    )
    .unwrap();

    // All 6 permutations revive identically while preserving NOT NULL `title`.
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let trio = [create, delete, partial_revive];
    for order in orders {
        let (mut db, _) = open_mem(9, 100);
        for idx in order {
            db.ingest_blocks([trio[idx].clone()]).unwrap();
            db.materialize_step(1).unwrap();
        }
        let doc = db.get(&id).unwrap().expect("revived");
        assert_eq!(doc.get("title"), Some(&Value::from("keep-me")));
        assert_eq!(doc.get("done"), Some(&Value::Bool(true)));
    }

    // Malformed partial root patch (missing NOT NULL `title`) does not abort batch: valid doc
    // projects immediately, incomplete doc stays dormant until missing field arrives.
    let (mut db, _) = open_mem(10, 100);
    let good_id = Id::raw("tasks", "good");
    let inc_id = Id::raw("tasks", "incomplete");
    let batch = EventBlock::new(
        vec![],
        BTreeMap::from([
            (
                good_id.clone(),
                DocOp::Upsert(
                    Fields::new()
                        .set("title", "valid")
                        .set("done", false)
                        .into(),
                ),
            ),
            (
                inc_id.clone(),
                DocOp::Upsert(Fields::new().set("done", true).into()),
            ),
        ]),
        Hlc::new(100, 0),
        NodeId([1u8; 32]),
    )
    .unwrap();
    db.ingest_blocks([batch]).unwrap();
    db.flush_reactor().unwrap();
    assert!(db.get(&good_id).unwrap().is_some());
    assert!(db.get(&inc_id).unwrap().is_none());
    assert!(!db.meta(&inc_id).unwrap().unwrap().is_live);

    let fill = EventBlock::new(
        vec![],
        BTreeMap::from([(
            inc_id.clone(),
            DocOp::Upsert(Fields::new().set("title", "now-complete").into()),
        )]),
        Hlc::new(200, 0),
        NodeId([2u8; 32]),
    )
    .unwrap();
    db.ingest_blocks([fill]).unwrap();
    db.flush_reactor().unwrap();
    assert_eq!(
        db.get(&inc_id).unwrap().unwrap().get("title"),
        Some(&Value::from("now-complete"))
    );
}

#[test]
fn background_wal_worker_batches_non_blocking_for_readers_and_foreground_tx() {
    // In-memory DB rejects background worker.
    let (mut mem, _) = open_mem(1, 100);
    assert!(matches!(
        mem.start_reactor_worker(),
        Err(LoamError::WorkerUnavailable(_))
    ));

    let dir = tempdir().expect("tempdir");
    let (mut db, _) = open_file(&dir.path().join("worker.db"), 2, 1_000);
    let reader = db.open_reader().expect("reader");
    db.start_reactor_worker().expect("start worker");

    // 60 ready blocks + 1 parked branch.
    let ready: Vec<EventBlock> = (0..60u64)
        .map(|i| {
            EventBlock::new(
                vec![],
                BTreeMap::from([(
                    Id::raw("tasks", format!("r-{i}")),
                    DocOp::Upsert(
                        Fields::new()
                            .set("title", format!("ready-{i}"))
                            .set("done", false)
                            .into(),
                    ),
                )]),
                Hlc::new(1_000 + i, 0),
                NodeId([10u8; 32]),
            )
            .unwrap()
        })
        .collect();
    let parent = EventBlock::new(
        vec![],
        BTreeMap::from([(
            Id::raw("tasks", "parked"),
            DocOp::Upsert(
                Fields::new()
                    .set("title", "parent")
                    .set("done", false)
                    .into(),
            ),
        )]),
        Hlc::new(2_000, 0),
        NodeId([11u8; 32]),
    )
    .unwrap();
    let child = EventBlock::new(
        vec![parent.cid],
        BTreeMap::from([(
            Id::raw("tasks", "parked"),
            DocOp::Upsert(Fields::new().set("done", true).into()),
        )]),
        Hlc::new(2_100, 0),
        NodeId([11u8; 32]),
    )
    .unwrap();

    let mut batch = ready;
    batch.push(child);
    db.ingest_blocks(batch).unwrap();

    assert!(wait_until(Duration::from_secs(3), || {
        let s = db.reactor_status();
        s.ready == 0 && s.pending == 1
    }));
    assert_eq!(reader.query_raw("tasks").count().unwrap(), 60);

    // Foreground delete + worker dormant revival + register/ingest frontier sync.
    let del_id = Id::raw("tasks", "r-0");
    assert!(db.delete(&del_id).unwrap());
    let revive = EventBlock::new(
        vec![],
        BTreeMap::from([(
            del_id.clone(),
            DocOp::Upsert(Fields::new().set("done", true).into()),
        )]),
        Hlc::new(9_000, 0),
        NodeId([12u8; 32]),
    )
    .unwrap();
    db.ingest_blocks([parent, revive]).unwrap();

    assert!(wait_until(Duration::from_secs(3), || {
        let s = db.reactor_status();
        s.ready == 0 && s.pending == 0
    }));
    assert_eq!(
        db.get(&del_id).unwrap().unwrap().get("done"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        db.get(&Id::raw("tasks", "parked"))
            .unwrap()
            .unwrap()
            .get("done"),
        Some(&Value::Bool(true))
    );

    // Calling register_collection + ingest_blocks after worker commit still syncs frontier for next write.
    db.register_collection(&task_schema()).unwrap();
    db.put(
        &Id::raw("tasks", "after-worker"),
        &Fields::new().set("title", "fg").set("done", false),
    )
    .unwrap();
    let fg_block = db
        .sync()
        .export_since(&[])
        .unwrap()
        .into_iter()
        .find(|b| b.mutations.contains_key(&Id::raw("tasks", "after-worker")))
        .unwrap();
    assert!(!fg_block.parents.is_empty());

    db.stop_reactor_worker().expect("stop worker");
}

#[test]
fn background_worker_threshold_timer_causal_chain_and_drop_shutdown() {
    let default_cfg = ReactorWorkerConfig::default();
    assert_eq!(default_cfg.max_batch_blocks, DEFAULT_REACTOR_BATCH_BLOCKS);
    assert_eq!(default_cfg.max_batch_wait, DEFAULT_REACTOR_BATCH_WAIT);

    let dir = tempdir().expect("tempdir");

    // 1. 50-block causal chain (only 1 root in ready_queue, 49 in pending_pool) flushes
    //    immediately via the 50-block threshold without waiting for a 10s timer.
    let (mut db, _) = open_file(&dir.path().join("chain.db"), 3, 1_000);
    db.start_reactor_worker_with_config(ReactorWorkerConfig {
        max_batch_blocks: 50,
        max_batch_wait: Duration::from_secs(10),
    })
    .expect("start chain worker");

    let mut chain = Vec::with_capacity(50);
    let mut prev: Vec<Cid> = Vec::new();
    for i in 0..50u64 {
        let blk = EventBlock::new(
            prev,
            BTreeMap::from([(
                Id::raw("tasks", "chain"),
                DocOp::Upsert(
                    Fields::new()
                        .set("title", format!("step-{i}"))
                        .set("done", false)
                        .into(),
                ),
            )]),
            Hlc::new(1_000 + i, 0),
            NodeId([20u8; 32]),
        )
        .unwrap();
        prev = vec![blk.cid];
        chain.push(blk);
    }

    let start = Instant::now();
    db.ingest_blocks(chain[..25].to_vec()).unwrap();
    db.ingest_blocks(chain[25..].to_vec()).unwrap();
    assert!(wait_until(Duration::from_secs(2), || {
        let s = db.reactor_status();
        s.ready == 0 && s.pending == 0
    }));
    assert!(start.elapsed() < Duration::from_secs(2));
    // Dropping LoamDb joins and shuts down the worker cleanly.
    drop(db);

    // 2. Sub-threshold batch flushes via the default 25ms timer.
    let (mut db2, _) = open_file(&dir.path().join("timer.db"), 4, 1_000);
    db2.start_reactor_worker().expect("start default worker");
    db2.ingest_blocks([chain[0].clone()]).unwrap();
    assert!(wait_until(Duration::from_secs(2), || {
        db2.reactor_status().ready == 0 && db2.get(&Id::raw("tasks", "chain")).unwrap().is_some()
    }));
}

#[test]
fn unblocked_quarantined_chain_auto_readmits_clock_drift_and_sync_atomic_precheck() {
    use loam_core::HorizonState;

    let clock = Arc::new(ManualClock::new(2_000));
    let mut db = LoamDb::open_with_config(
        tempfile::tempdir().unwrap().path().join("reactor_reg.db"),
        LoamConfig::new(NodeId([0x01; 32]))
            .with_clock(Arc::clone(&clock))
            .with_max_clock_drift_ms(Some(500)),
    )
    .expect("open");
    db.register_collection(&task_schema()).expect("register");
    db.register_collection(
        &CollectionSchema::new("local_only")
            .with_replicated(false)
            .field(FieldDef::new("body", FieldType::Text, false)),
    )
    .expect("register local");

    // 1. Bounded max_clock_drift_ms rejects future-drifted block atomically.
    let drifted = EventBlock::new(
        vec![],
        BTreeMap::from([(
            Id::raw("tasks", "t-drift"),
            DocOp::Upsert(
                Fields::new()
                    .set("title", "future")
                    .set("done", false)
                    .into(),
            ),
        )]),
        Hlc::new(3_000, 0),
        NodeId([0x02; 32]),
    )
    .unwrap();
    assert!(matches!(
        db.ingest_blocks([drifted]),
        Err(LoamError::Core(CoreError::InvalidHlc(_)))
    ));

    // 2. `sync().load_blocks` pre-check rejects unknown/local-only collections without staging.
    let local_block = EventBlock::new(
        vec![],
        BTreeMap::from([(
            Id::raw("local_only", "l1"),
            DocOp::Upsert(Fields::new().set("body", "nope").into()),
        )]),
        Hlc::new(1_500, 0),
        NodeId([0x02; 32]),
    )
    .unwrap();
    assert!(matches!(
        db.sync().load_blocks([local_block.clone()]),
        Err(LoamError::InvalidSchema(_))
    ));
    assert!(
        !db.sync()
            .export_cids(&[local_block.cid])
            .unwrap()
            .iter()
            .any(|b| b.cid == local_block.cid)
    );

    // 3. Compacted replica quarantines post-horizon child & grandchild (missing anchored parent),
    //    then automatically re-admits and materializes both when parent arrives!
    clock.set_ms(1_000);
    db.put(
        &Id::raw("tasks", "base"),
        &Fields::new().set("title", "Base").set("done", false),
    )
    .expect("base");
    let base_frontier = db.sync().frontier();
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_100, 0),
            sealed_hlc: Hlc::new(1_100, 0),
            sealed_seq: 0,
        })
        .expect("horizon");
    db.authority().compact_to_horizon().expect("compact");
    clock.set_ms(2_000);

    let peer = NodeId([0x09; 32]);
    let parent = EventBlock::new(
        base_frontier,
        BTreeMap::from([(
            Id::raw("tasks", "re-p"),
            DocOp::Upsert(Fields::new().set("title", "P").set("done", false).into()),
        )]),
        Hlc::new(1_200, 0),
        peer,
    )
    .unwrap();
    let child = EventBlock::new(
        vec![parent.cid],
        BTreeMap::from([(
            Id::raw("tasks", "re-c"),
            DocOp::Upsert(Fields::new().set("title", "C").set("done", true).into()),
        )]),
        Hlc::new(1_300, 0),
        peer,
    )
    .unwrap();
    let grandchild = EventBlock::new(
        vec![child.cid],
        BTreeMap::from([(
            Id::raw("tasks", "re-gc"),
            DocOp::Upsert(Fields::new().set("title", "GC").set("done", true).into()),
        )]),
        Hlc::new(1_400, 0),
        peer,
    )
    .unwrap();

    // Child and grandchild arrive out-of-order and get quarantined due to missing parent.
    let q_rep = db
        .sync()
        .load_blocks([child.clone(), grandchild.clone()])
        .expect("quarantine out-of-order");
    assert_eq!(q_rep.applied, 0);
    assert_eq!(db.authority().rejected_blocks().unwrap().len(), 2);

    // Parent arrives later -> all three materialize and `_loam_rejected_log` clears!
    let r_rep = db.sync().load_blocks([parent]).expect("parent unblocks");
    assert_eq!(r_rep.applied, 3);
    assert!(db.authority().rejected_blocks().unwrap().is_empty());
    assert_eq!(
        db.get(&Id::raw("tasks", "re-gc"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("GC".to_string()))
    );
}
