use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use loam::{
    Cid, CoreError, DocOp, EventBlock, Hlc, IngestReport, LoamConfig, LoamDb, LoamError, LoamMap,
    ManualClock, MapKey, NodeId, ReactorStatus, ReactorWorkerConfig, Value, collection,
};
use tempfile::tempdir;

#[collection("tasks")]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    title: String,
    owner: String,
    notes: Option<String>,
}

fn open_file_replica(
    path: &std::path::Path,
    node_byte: u8,
    initial_ms: u64,
) -> (LoamDb, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(initial_ms));
    let mut db = LoamDb::open_with_config(
        path,
        LoamConfig::new(NodeId([node_byte; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open file replica");
    db.register::<Task>().expect("register Task");
    (db, clock)
}

#[test]
fn ingest_verifies_cid_and_causal_clock_persists_pending_and_rehydrates_on_reopen() {
    let dir = tempdir().expect("tempdir");
    let path_a = dir.path().join("a.db");
    let path_b = dir.path().join("b.db");

    let (mut db_a, clock_a) = open_file_replica(&path_a, 0x0a, 1_000);
    let task_id = Task::id("t1");
    db_a.put(
        &task_id,
        &Task {
            title: "Spec".to_string(),
            owner: "Alice".to_string(),
            notes: None,
        },
    )
    .expect("put b1");
    clock_a.advance_ms(10);
    db_a.update(&task_id, |t| {
        t.title = "Spec v2".to_string();
    })
    .expect("update b2");

    let blocks_a = db_a.export_blocks().expect("export a");
    assert_eq!(blocks_a.len(), 2);
    let b1 = blocks_a[0].clone();
    let b2 = blocks_a[1].clone();
    assert_eq!(b2.parents, vec![b1.cid]);
    assert!(b1.hlc_ts < b2.hlc_ts);

    // Replica B ingests child `b2` before parent `b1`.
    {
        let (mut db_b, _) = open_file_replica(&path_b, 0x0b, 1_000);

        // Tampered CID must fail fast without persisting.
        let mut tampered = b2.clone();
        tampered.cid = Cid([0xff; 32]);
        assert!(matches!(
            db_b.ingest_blocks([tampered]),
            Err(LoamError::Core(CoreError::CidMismatch))
        ));
        assert_eq!(db_b.export_blocks().expect("export empty").len(), 0);

        // Out-of-order child persists immediately as unmaterialized (`is_materialized = 0`)
        // and enters PendingPool.
        let report = db_b.ingest_blocks([b2.clone()]).expect("ingest b2");
        assert_eq!(
            report,
            IngestReport {
                ready: 0,
                pending: 1,
                duplicates: 0,
            }
        );
        assert_eq!(
            db_b.reactor_status(),
            ReactorStatus {
                ready: 0,
                pending: 1,
            }
        );
        assert_eq!(db_b.export_blocks().expect("export b2").len(), 1);
        assert!(
            db_b.get(&task_id)
                .expect("get before materialize")
                .is_none()
        );

        // Re-ingesting the same block deduplicates cleanly.
        let dup_report = db_b.ingest_blocks([b2.clone()]).expect("dedup b2");
        assert_eq!(
            dup_report,
            IngestReport {
                ready: 0,
                pending: 0,
                duplicates: 1,
            }
        );

        // Causal clock violation: child with hlc <= parent.hlc must be rejected.
        let bad_child = EventBlock::new(
            vec![b2.cid],
            BTreeMap::from([(
                task_id.untyped(),
                DocOp::Upsert(BTreeMap::from([(
                    "title".to_string(),
                    Value::Text("Bad".to_string()),
                )])),
            )]),
            b2.hlc_ts, // equal to parent hlc_ts -> violates strict monotonicity
            NodeId([0x0c; 32]),
        )
        .expect("construct bad_child");
        assert!(matches!(
            db_b.ingest_blocks([bad_child]),
            Err(LoamError::CausalViolation(_))
        ));
    }

    // Close and reopen Replica B: PendingPool must rehydrate from `_loam_history_log`.
    {
        let (mut db_b, _) = open_file_replica(&path_b, 0x0b, 1_000);
        assert_eq!(
            db_b.reactor_status(),
            ReactorStatus {
                ready: 0,
                pending: 1,
            }
        );

        // Parent `b1` arriving later with hlc >= pending child `b2` would fail; valid `b1`
        // enters ReadyQueue while `b2` waits for `b1` to materialize.
        let bad_parent = EventBlock::new(
            vec![],
            BTreeMap::from([(
                task_id.untyped(),
                DocOp::Upsert(BTreeMap::from([(
                    "title".to_string(),
                    Value::Text("Fake".to_string()),
                )])),
            )]),
            Hlc::new(9_999, 0),
            NodeId([0x0d; 32]),
        )
        .expect("bad_parent");
        // Verify batch-internal causal violation too: child with hlc <= parent in same batch.
        let bad_batch_child = EventBlock::new(
            vec![bad_parent.cid],
            BTreeMap::from([(
                task_id.untyped(),
                DocOp::Upsert(BTreeMap::from([(
                    "title".to_string(),
                    Value::Text("Child".to_string()),
                )])),
            )]),
            Hlc::new(9_998, 0),
            NodeId([0x0d; 32]),
        )
        .expect("bad_batch_child");
        assert!(matches!(
            db_b.ingest_blocks([bad_batch_child, bad_parent]),
            Err(LoamError::CausalViolation(_))
        ));

        let report_b1 = db_b.ingest_blocks([b1]).expect("ingest b1");
        assert_eq!(
            report_b1,
            IngestReport {
                ready: 1,
                pending: 0,
                duplicates: 0,
            }
        );
        assert_eq!(
            db_b.reactor_status(),
            ReactorStatus {
                ready: 1,
                pending: 1,
            }
        );
        assert_eq!(
            db_b.sync_root_hash().expect("root b"),
            db_a.sync_root_hash().expect("root a")
        );
    }
}

fn open_mem_replica(node_byte: u8, initial_ms: u64) -> (LoamDb, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(initial_ms));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([node_byte; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open mem replica");
    db.register::<Task>().expect("register Task");
    (db, clock)
}

#[test]
fn ready_branches_materialize_without_head_of_line_blocking_and_local_writes_anchor_to_materialized_frontier()
 {
    // Branch A: a1 -> a2
    let (mut peer_a, clock_a) = open_mem_replica(0x11, 1_000);
    let task_a = Task::id("a");
    peer_a
        .put(
            &task_a,
            &Task {
                title: "A1".to_string(),
                owner: "Alice".to_string(),
                notes: None,
            },
        )
        .expect("a1");
    clock_a.advance_ms(10);
    peer_a
        .update(&task_a, |t| t.title = "A2".to_string())
        .expect("a2");
    let blocks_a = peer_a.export_blocks().expect("export a");
    let (a1, a2) = (blocks_a[0].clone(), blocks_a[1].clone());

    // Branch B: b1 -> b2
    let (mut peer_b, clock_b) = open_mem_replica(0x22, 1_005);
    let task_b = Task::id("b");
    peer_b
        .put(
            &task_b,
            &Task {
                title: "B1".to_string(),
                owner: "Bob".to_string(),
                notes: None,
            },
        )
        .expect("b1");
    clock_b.advance_ms(10);
    peer_b
        .update(&task_b, |t| t.title = "B2".to_string())
        .expect("b2");
    let blocks_b = peer_b.export_blocks().expect("export b");
    let (b1, b2) = (blocks_b[0].clone(), blocks_b[1].clone());

    // Replica C receives blocked `a2` (missing `a1`) AND ready-rooted branch `[b2, b1]`.
    let (mut db_c, clock_c) = open_mem_replica(0x33, 2_000);
    let rep = db_c
        .ingest_blocks([a2.clone(), b2.clone(), b1.clone()])
        .expect("ingest mixed");
    assert_eq!(
        rep,
        IngestReport {
            ready: 1,
            pending: 2,
            duplicates: 0,
        }
    );

    // Stepping 1 block materializes `b1` without waiting for `a1`, promoting `b2` to ReadyQueue.
    assert_eq!(db_c.materialize_step(1).expect("step 1"), 1);
    assert_eq!(
        db_c.get(&task_b).expect("get b").expect("b live").title,
        "B1"
    );
    assert!(db_c.get(&task_a).expect("get a").is_none());
    assert_eq!(db_c.materialized_frontier(), vec![b1.cid]);
    assert_eq!(
        db_c.reactor_status(),
        ReactorStatus {
            ready: 1,
            pending: 1,
        }
    );

    // Local foreground write while `a2` is pending and `b2` is unmaterialized must anchor
    // strictly to the Materialized Frontier (`[b1.cid]`) and materialize synchronously.
    clock_c.advance_ms(10);
    let task_local = Task::id("local");
    db_c.put(
        &task_local,
        &Task {
            title: "Local".to_string(),
            owner: "Carol".to_string(),
            notes: None,
        },
    )
    .expect("local put");
    assert_eq!(
        db_c.get(&task_local)
            .expect("get local")
            .expect("local live")
            .title,
        "Local"
    );
    let local_block = db_c
        .export_blocks()
        .expect("export c")
        .into_iter()
        .find(|b| b.node_id == NodeId([0x33; 32]))
        .expect("local block present");
    assert_eq!(
        local_block.parents,
        vec![b1.cid],
        "local write must anchor strictly to Materialized Frontier"
    );
    assert_eq!(db_c.materialized_frontier(), vec![local_block.cid]);

    // `flush_reactor` drains `b2` while `a2` remains parked waiting on `a1`.
    assert_eq!(db_c.flush_reactor().expect("flush b2"), 1);
    assert_eq!(
        db_c.get(&task_b).expect("get b2").expect("b2 live").title,
        "B2"
    );
    assert_eq!(
        db_c.reactor_status(),
        ReactorStatus {
            ready: 0,
            pending: 1,
        }
    );
    let mut expected_frontier = vec![local_block.cid, b2.cid];
    expected_frontier.sort_unstable();
    assert_eq!(db_c.materialized_frontier(), expected_frontier);

    // Once `a1` arrives, `flush_reactor` materializes both `a1` and cascaded `a2`.
    db_c.ingest_blocks([a1]).expect("ingest a1");
    assert_eq!(db_c.flush_reactor().expect("flush a1+a2"), 2);
    assert_eq!(
        db_c.get(&task_a).expect("get a2").expect("a2 live").title,
        "A2"
    );
    assert_eq!(
        db_c.reactor_status(),
        ReactorStatus {
            ready: 0,
            pending: 0,
        }
    );
    expected_frontier.push(a2.cid);
    expected_frontier.sort_unstable();
    assert_eq!(db_c.materialized_frontier(), expected_frontier);
}

#[test]
fn diamond_dag_waits_for_all_parents_and_materializes_in_one_batch() {
    let task_id = Task::id("diamond");
    let root = EventBlock::new(
        vec![],
        BTreeMap::from([(
            task_id.untyped(),
            DocOp::Upsert(BTreeMap::from([
                ("title".to_string(), Value::Text("Root".to_string())),
                ("owner".to_string(), Value::Text("R".to_string())),
            ])),
        )]),
        Hlc::new(1_000, 0),
        NodeId([1u8; 32]),
    )
    .expect("root");
    let left = EventBlock::new(
        vec![root.cid],
        BTreeMap::from([(
            task_id.untyped(),
            DocOp::Upsert(BTreeMap::from([(
                "title".to_string(),
                Value::Text("Left".to_string()),
            )])),
        )]),
        Hlc::new(1_010, 0),
        NodeId([2u8; 32]),
    )
    .expect("left");
    let right = EventBlock::new(
        vec![root.cid],
        BTreeMap::from([(
            task_id.untyped(),
            DocOp::Upsert(BTreeMap::from([(
                "owner".to_string(),
                Value::Text("Right".to_string()),
            )])),
        )]),
        Hlc::new(1_020, 0),
        NodeId([3u8; 32]),
    )
    .expect("right");
    let merge = EventBlock::new(
        vec![left.cid, right.cid],
        BTreeMap::from([(
            task_id.untyped(),
            DocOp::Upsert(BTreeMap::from([(
                "notes".to_string(),
                Value::Text("Merged".to_string()),
            )])),
        )]),
        Hlc::new(1_030, 0),
        NodeId([4u8; 32]),
    )
    .expect("merge");

    // Ingest in reverse topological order: merge, right, left (root still missing).
    let (mut db, _) = open_mem_replica(0x55, 1_000);
    db.ingest_blocks([merge.clone(), right, left])
        .expect("ingest without root");
    assert_eq!(db.materialize_step(10).expect("nothing ready"), 0);
    assert_eq!(
        db.reactor_status(),
        ReactorStatus {
            ready: 0,
            pending: 3,
        }
    );

    // Once root arrives, a single `materialize_step(10)` cascades through root -> left,right -> merge.
    db.ingest_blocks([root]).expect("ingest root");
    assert_eq!(db.materialize_step(10).expect("materialize diamond"), 4);
    assert_eq!(db.materialized_frontier(), vec![merge.cid]);
    let doc = db.get(&task_id).expect("get").expect("live");
    assert_eq!(doc.title, "Left");
    assert_eq!(doc.owner, "Right");
    assert_eq!(doc.notes.as_deref(), Some("Merged"));
}

#[collection("profiles")]
#[derive(Debug, Clone, PartialEq)]
struct Profile {
    name: String,
    prefs: LoamMap,
}

#[test]
fn concurrent_column_edits_equal_hlc_tie_break_and_recursive_loam_map_converge() {
    let open_profile_db = |node_byte: u8, ms: u64| {
        let clock = Arc::new(ManualClock::new(ms));
        let mut db = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([node_byte; 32])).with_clock(Arc::clone(&clock)),
        )
        .expect("open");
        db.register::<Task>().expect("register Task");
        db.register::<Profile>().expect("register Profile");
        (db, clock)
    };

    let (mut db_a, clock_a) = open_profile_db(0x01, 1_000);
    let (mut db_b, clock_b) = open_profile_db(0x02, 1_000);

    // Seed shared root Task + Profile on A and replicate to B.
    let task_id = Task::id("shared-task");
    let profile_id = Profile::id("shared-profile");
    db_a.tx(|tx| {
        tx.put(
            &task_id,
            &Task {
                title: "Initial".to_string(),
                owner: "Root".to_string(),
                notes: Some("n0".to_string()),
            },
        )?;
        let prefs = LoamMap::from([
            (MapKey::from("lang"), Value::from("en")),
            (
                MapKey::from("ui"),
                Value::from(LoamMap::from([
                    (MapKey::from("theme"), Value::from("light")),
                    (
                        MapKey::from("sidebar"),
                        Value::from(LoamMap::from([(
                            MapKey::from("width"),
                            Value::from(200_i64),
                        )])),
                    ),
                ])),
            ),
        ]);
        tx.put(
            &profile_id,
            &Profile {
                name: "Ada".to_string(),
                prefs,
            },
        )?;
        Ok(())
    })
    .expect("seed root");

    let root_blocks = db_a.export_blocks().expect("export root");
    db_b.ingest_blocks(root_blocks).expect("ingest root on b");
    assert_eq!(db_b.flush_reactor().expect("flush root on b"), 1);

    // Concurrent edits at the EXACT SAME wall-clock timestamp (Hlc(2_000, 0)):
    // - Distinct columns on Task (`title` on A, `owner` on B) must both survive.
    // - Same column `notes` at identical HLC must break tie deterministically by higher NodeId (B > A).
    // - Distinct nested LoamMap paths (`ui.theme` + remove `lang` on A; `ui.sidebar.width` + `tz` on B)
    //   must merge without clobbering.
    clock_a.set_ms(2_000);
    clock_b.set_ms(2_000);

    db_a.tx(|tx| {
        tx.update(&task_id, |t| {
            t.title = "Title-A".to_string();
            t.notes = Some("tie-A".to_string());
        })?;
        tx.update(&profile_id, |p| {
            p.prefs.remove(&MapKey::from("lang"));
            if let Some(Value::Map(ui)) = p.prefs.get_mut(&MapKey::from("ui")) {
                ui.insert(MapKey::from("theme"), Value::from("dark"));
            }
        })?;
        Ok(())
    })
    .expect("edit A");

    db_b.tx(|tx| {
        tx.update(&task_id, |t| {
            t.owner = "Owner-B".to_string();
            t.notes = Some("tie-B".to_string());
        })?;
        tx.update(&profile_id, |p| {
            p.prefs.insert(MapKey::from("tz"), Value::from("UTC"));
            if let Some(Value::Map(ui)) = p.prefs.get_mut(&MapKey::from("ui"))
                && let Some(Value::Map(sidebar)) = ui.get_mut(&MapKey::from("sidebar"))
            {
                sidebar.insert(MapKey::from("width"), Value::from(320_i64));
            }
        })?;
        Ok(())
    })
    .expect("edit B");

    let blocks_a = db_a.export_blocks().expect("export a");
    let blocks_b = db_b.export_blocks().expect("export b");

    // Exchange in opposite orders: A ingests B; B ingests A.
    db_a.ingest_blocks(blocks_b).expect("a ingest b");
    db_a.flush_reactor().expect("a flush");
    db_b.ingest_blocks(blocks_a).expect("b ingest a");
    db_b.flush_reactor().expect("b flush");

    let expected_task = Task {
        title: "Title-A".to_string(),
        owner: "Owner-B".to_string(),
        notes: Some("tie-B".to_string()),
    };
    let expected_profile = Profile {
        name: "Ada".to_string(),
        prefs: LoamMap::from([
            (MapKey::from("tz"), Value::from("UTC")),
            (
                MapKey::from("ui"),
                Value::from(LoamMap::from([
                    (MapKey::from("theme"), Value::from("dark")),
                    (
                        MapKey::from("sidebar"),
                        Value::from(LoamMap::from([(
                            MapKey::from("width"),
                            Value::from(320_i64),
                        )])),
                    ),
                ])),
            ),
        ]),
    };

    for (label, db) in [("A", &db_a), ("B", &db_b)] {
        assert_eq!(
            db.get(&task_id).expect("get task").expect("live").data,
            expected_task,
            "task mismatch on replica {label}"
        );
        assert_eq!(
            db.get(&profile_id)
                .expect("get profile")
                .expect("live")
                .data,
            expected_profile,
            "profile mismatch on replica {label}"
        );
        let meta = db.meta(&task_id).expect("meta").expect("present");
        assert!(meta.is_live);
        assert_eq!(meta.updated_hlc, Hlc::new(2_000, 0));
        assert_eq!(
            meta.updated_by,
            NodeId([0x02; 32]),
            "higher NodeId must win equal-HLC tie on {label}"
        );
    }
    assert_eq!(
        db_a.sync_root_hash().expect("root a"),
        db_b.sync_root_hash().expect("root b")
    );
}

#[test]
fn not_null_delete_vs_partial_column_edit_revives_identically_across_all_permutations() {
    let task_id = Task::id("revive-me");

    // Independent root blocks so every one of the 6 arrival permutations can be materialized
    // step-by-step (1 block per SQLite tx) AND in a single batch!
    let create = EventBlock::new(
        vec![],
        BTreeMap::from([(
            task_id.untyped(),
            DocOp::Upsert(BTreeMap::from([
                ("title".to_string(), Value::Text("Original".to_string())),
                ("owner".to_string(), Value::Text("Alice".to_string())),
            ])),
        )]),
        Hlc::new(80, 0),
        NodeId([1u8; 32]),
    )
    .expect("create");
    let delete = EventBlock::new(
        vec![],
        BTreeMap::from([(task_id.untyped(), DocOp::DeleteDoc)]),
        Hlc::new(95, 0),
        NodeId([2u8; 32]),
    )
    .expect("delete");
    let partial_edit = EventBlock::new(
        vec![],
        BTreeMap::from([(
            task_id.untyped(),
            DocOp::Upsert(BTreeMap::from([(
                "title".to_string(),
                Value::Text("Revived".to_string()),
            )])),
        )]),
        Hlc::new(100, 0),
        NodeId([3u8; 32]),
    )
    .expect("partial_edit");

    let blocks = [&create, &delete, &partial_edit];
    let perms = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];

    for (perm_idx, perm) in perms.iter().enumerate() {
        // Mode 1: materialize one block at a time (each block hits SQLite live/dormant storage).
        let (mut db_step, _) = open_mem_replica(0x40, 1_000);
        for &idx in perm {
            db_step
                .ingest_blocks([blocks[idx].clone()])
                .expect("ingest step");
            assert_eq!(db_step.materialize_step(1).expect("step 1"), 1);
        }

        // Mode 2: ingest all in permutation order and flush in one batch.
        let (mut db_batch, _) = open_mem_replica(0x41, 1_000);
        db_batch
            .ingest_blocks(perm.iter().map(|&i| blocks[i].clone()))
            .expect("ingest batch");
        assert_eq!(db_batch.flush_reactor().expect("flush batch"), 3);

        for (mode, db) in [("step", &db_step), ("batch", &db_batch)] {
            let doc = db
                .get(&task_id)
                .expect("get")
                .unwrap_or_else(|| panic!("row must revive for perm {perm_idx} ({mode})"));
            assert_eq!(doc.title, "Revived", "perm {perm_idx} ({mode})");
            assert_eq!(
                doc.owner, "Alice",
                "prior NOT NULL column must be preserved across perm {perm_idx} ({mode})"
            );
            let meta = db.meta(&task_id).expect("meta").expect("present");
            assert!(meta.is_live);
            assert_eq!(meta.updated_hlc, Hlc::new(100, 0));
            assert_eq!(meta.updated_by, NodeId([3u8; 32]));
        }
    }
}

#[test]
fn malformed_partial_root_patch_withholds_incomplete_not_null_row_without_aborting() {
    let partial_id = Task::id("incomplete");
    let valid_id = Task::id("valid");

    // Malformed peer sends a root block with ONLY `title` (missing NOT NULL `owner`) alongside a
    // valid complete document in the same EventBlock.
    let malformed_block = EventBlock::new(
        vec![],
        BTreeMap::from([
            (
                partial_id.untyped(),
                DocOp::Upsert(BTreeMap::from([(
                    "title".to_string(),
                    Value::Text("Partial".to_string()),
                )])),
            ),
            (
                valid_id.untyped(),
                DocOp::Upsert(BTreeMap::from([
                    ("title".to_string(), Value::Text("Complete".to_string())),
                    ("owner".to_string(), Value::Text("Bob".to_string())),
                ])),
            ),
        ]),
        Hlc::new(500, 0),
        NodeId([7u8; 32]),
    )
    .expect("malformed block");

    let (mut db, _) = open_mem_replica(0x50, 1_000);
    db.ingest_blocks([malformed_block.clone()])
        .expect("ingest malformed");
    assert_eq!(db.flush_reactor().expect("flush without abort"), 1);

    // Valid row is projected; incomplete NOT NULL row is withheld in dormant state.
    let valid_doc = db.get(&valid_id).expect("get valid").expect("valid live");
    assert_eq!(valid_doc.title, "Complete");
    assert_eq!(valid_doc.owner, "Bob");

    assert!(
        db.get(&partial_id).expect("get partial").is_none(),
        "incomplete NOT NULL row must not project to Present Table"
    );
    let partial_meta = db
        .meta(&partial_id)
        .expect("meta partial")
        .expect("dormant meta retained");
    assert!(!partial_meta.is_live);
    assert_eq!(partial_meta.updated_hlc, Hlc::new(500, 0));

    // Once the missing NOT NULL column arrives later, the row automatically projects live.
    let completion_block = EventBlock::new(
        vec![malformed_block.cid],
        BTreeMap::from([(
            partial_id.untyped(),
            DocOp::Upsert(BTreeMap::from([(
                "owner".to_string(),
                Value::Text("Carol".to_string()),
            )])),
        )]),
        Hlc::new(600, 0),
        NodeId([7u8; 32]),
    )
    .expect("completion block");

    db.ingest_blocks([completion_block])
        .expect("ingest completion");
    assert_eq!(db.flush_reactor().expect("flush completion"), 1);

    let completed = db
        .get(&partial_id)
        .expect("get completed")
        .expect("now live");
    assert_eq!(completed.title, "Partial");
    assert_eq!(completed.owner, "Carol");
    assert!(db.meta(&partial_id).expect("meta").expect("live").is_live);
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

#[test]
fn background_wal_worker_materializes_non_blocking_batches_for_concurrent_readers_and_foreground_tx()
 {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("worker.db");

    // In-memory LoamDb rejects background worker cleanly.
    let (mut mem_db, _) = open_mem_replica(0x70, 1_000);
    assert!(matches!(
        mem_db.start_reactor_worker(),
        Err(LoamError::WorkerUnavailable(_))
    ));

    // Build a blocked branch (`a1 -> a2`) and a 60-block ready chain on separate peers.
    let (mut peer_a, clock_a) = open_mem_replica(0x71, 1_000);
    let blocked_id = Task::id("blocked-a");
    peer_a
        .put(
            &blocked_id,
            &Task {
                title: "A1".to_string(),
                owner: "Alice".to_string(),
                notes: None,
            },
        )
        .expect("a1");
    clock_a.advance_ms(10);
    peer_a
        .update(&blocked_id, |t| t.title = "A2".to_string())
        .expect("a2");
    let blocks_a = peer_a.export_blocks().expect("export a");
    let (a1, a2) = (blocks_a[0].clone(), blocks_a[1].clone());

    let ready_blocks: Vec<EventBlock> = (0..60u64)
        .map(|i| {
            EventBlock::new(
                vec![],
                BTreeMap::from([(
                    Task::id(format!("ready-{i}")).untyped(),
                    DocOp::Upsert(BTreeMap::from([
                        ("title".to_string(), Value::Text(format!("Task {i}"))),
                        ("owner".to_string(), Value::Text("Worker".to_string())),
                    ])),
                )]),
                Hlc::new(2_000 + i, 0),
                NodeId([0x72; 32]),
            )
            .expect("ready block")
        })
        .collect();

    let (mut db, clock) = open_file_replica(&path, 0x73, 5_000);
    let reader = db.open_reader().expect("open wal reader");
    db.start_reactor_worker().expect("start worker");

    // Ingest blocked `a2` + all 60 ready blocks. Worker should materialize all 60 while `a2` stays parked.
    let mut mixed = vec![a2];
    mixed.extend(ready_blocks.clone());
    db.ingest_blocks(mixed).expect("ingest mixed");

    let reached = wait_until(Duration::from_secs(3), || {
        db.reactor_status()
            == ReactorStatus {
                ready: 0,
                pending: 1,
            }
    });
    assert!(reached, "worker must drain 60 ready blocks while a2 waits");

    // Independent WAL reader immediately observes all 60 rows.
    for i in 0..60u64 {
        let doc = reader
            .get(&Task::id(format!("ready-{i}")))
            .expect("reader get")
            .expect("row materialized");
        assert_eq!(doc.title, format!("Task {i}"));
    }
    assert!(reader.get(&blocked_id).expect("reader blocked").is_none());

    // Foreground local write while worker is active must sync frontier & anchor strictly to
    // materialized blocks (not pending `a2`).
    clock.advance_ms(10);
    let local_id = Task::id("fg-local");
    db.put(
        &local_id,
        &Task {
            title: "FG".to_string(),
            owner: "Local".to_string(),
            notes: None,
        },
    )
    .expect("foreground put");
    let local_block = db
        .export_blocks()
        .expect("export")
        .into_iter()
        .find(|b| b.node_id == NodeId([0x73; 32]))
        .expect("local block");
    assert_eq!(local_block.parents.len(), 60);
    assert_eq!(db.materialized_frontier(), vec![local_block.cid]);

    // Now supply missing ancestor `a1`: worker drains `a1` + `a2` within the 25ms coalescing window.
    db.ingest_blocks([a1]).expect("ingest a1");
    let drained_a = wait_until(Duration::from_secs(3), || {
        db.reactor_status()
            == ReactorStatus {
                ready: 0,
                pending: 0,
            }
    });
    assert!(drained_a, "worker must materialize a1 and cascaded a2");
    assert_eq!(
        reader
            .get(&blocked_id)
            .expect("reader a2")
            .expect("a2 live")
            .title,
        "A2"
    );

    db.stop_reactor_worker().expect("stop worker cleanly");
}

#[test]
fn background_worker_respects_50_block_threshold_and_25ms_window_and_stops_on_drop() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("microbatch.db");

    // 1. Threshold test: huge 10s wait window, 50-block threshold -> 50 blocks must flush immediately.
    {
        let (mut db, _) = open_file_replica(&path, 0x80, 1_000);
        assert_eq!(ReactorWorkerConfig::default().max_batch_blocks, 50);
        assert_eq!(
            ReactorWorkerConfig::default().max_batch_wait,
            Duration::from_millis(25)
        );
        db.start_reactor_worker_with_config(ReactorWorkerConfig {
            max_batch_blocks: 50,
            max_batch_wait: Duration::from_secs(10),
        })
        .expect("start threshold worker");

        let batch_50: Vec<EventBlock> = (0..50u64)
            .map(|i| {
                EventBlock::new(
                    vec![],
                    BTreeMap::from([(
                        Task::id(format!("t-{i}")).untyped(),
                        DocOp::Upsert(BTreeMap::from([
                            ("title".to_string(), Value::Text(format!("B{i}"))),
                            ("owner".to_string(), Value::Text("Batch".to_string())),
                        ])),
                    )]),
                    Hlc::new(10_000 + i, 0),
                    NodeId([0x81; 32]),
                )
                .expect("block")
            })
            .collect();

        let started = Instant::now();
        db.ingest_blocks(batch_50).expect("ingest 50");
        let done = wait_until(Duration::from_secs(2), || {
            db.reactor_status()
                == ReactorStatus {
                    ready: 0,
                    pending: 0,
                }
        });
        assert!(
            done && started.elapsed() < Duration::from_secs(2),
            "50-block threshold must flush immediately without waiting 10s"
        );
        // Drop `db` without explicit `stop_reactor_worker()` to verify Drop cleanly joins thread.
    }

    // 2. Timer window test: small batch (< 50) flushes after 25ms coalescing window.
    {
        let (mut db, _) = open_file_replica(&path, 0x80, 1_000);
        db.start_reactor_worker().expect("start default worker");
        let small_batch: Vec<EventBlock> = (0..3u64)
            .map(|i| {
                EventBlock::new(
                    vec![],
                    BTreeMap::from([(
                        Task::id(format!("small-{i}")).untyped(),
                        DocOp::Upsert(BTreeMap::from([
                            ("title".to_string(), Value::Text(format!("S{i}"))),
                            ("owner".to_string(), Value::Text("Small".to_string())),
                        ])),
                    )]),
                    Hlc::new(20_000 + i, 0),
                    NodeId([0x82; 32]),
                )
                .expect("small block")
            })
            .collect();
        db.ingest_blocks(small_batch).expect("ingest 3");
        let done = wait_until(Duration::from_secs(2), || {
            db.reactor_status()
                == ReactorStatus {
                    ready: 0,
                    pending: 0,
                }
        });
        assert!(done, "3-block batch must flush after 25ms window");
        assert_eq!(
            db.get(&Task::id("small-2"))
                .expect("get small-2")
                .expect("live")
                .title,
            "S2"
        );
        db.stop_reactor_worker().expect("stop worker");
    }
}

#[test]
fn non_root_hlc_zero_block_is_rejected_as_causal_violation() {
    let (mut db, _) = open_mem_replica(0x90, 1_000);
    let impossible = EventBlock::new(
        vec![Cid([0xab; 32])],
        BTreeMap::from([(
            Task::id("z").untyped(),
            DocOp::Upsert(BTreeMap::from([
                ("title".to_string(), Value::Text("Zero".to_string())),
                ("owner".to_string(), Value::Text("Nobody".to_string())),
            ])),
        )]),
        Hlc::ZERO,
        NodeId([0x91; 32]),
    )
    .expect("construct block");
    assert!(matches!(
        db.ingest_blocks([impossible]),
        Err(LoamError::CausalViolation(_))
    ));
    assert_eq!(db.export_blocks().expect("export empty").len(), 0);
}

#[test]
fn all_24_permutations_of_concurrent_column_tie_break_and_loam_map_edits_converge() {
    let task_id = Task::id("perm-task");
    let profile_id = Profile::id("perm-profile");

    // 4 independent root blocks exercising multi-column LWW, equal-HLC NodeId tie-break,
    // and recursive LoamMap disjoint nested edits + per-key tombstone removal.
    let b0 = EventBlock::new(
        vec![],
        BTreeMap::from([
            (
                task_id.untyped(),
                DocOp::Upsert(BTreeMap::from([
                    ("title".to_string(), Value::Text("Init".to_string())),
                    ("owner".to_string(), Value::Text("Root".to_string())),
                    ("notes".to_string(), Value::Text("n0".to_string())),
                ])),
            ),
            (
                profile_id.untyped(),
                DocOp::Upsert(BTreeMap::from([
                    ("name".to_string(), Value::Text("Ada".to_string())),
                    (
                        "prefs".to_string(),
                        Value::Map(LoamMap::from([
                            (MapKey::from("lang"), Value::from("en")),
                            (
                                MapKey::from("ui"),
                                Value::from(LoamMap::from([
                                    (MapKey::from("theme"), Value::from("light")),
                                    (MapKey::from("font"), Value::from(14_i64)),
                                ])),
                            ),
                        ])),
                    ),
                ])),
            ),
        ]),
        Hlc::new(1_000, 0),
        NodeId([0x01; 32]),
    )
    .expect("b0");

    let b1 = EventBlock::new(
        vec![],
        BTreeMap::from([
            (
                task_id.untyped(),
                DocOp::Upsert(BTreeMap::from([
                    ("title".to_string(), Value::Text("From-1".to_string())),
                    ("notes".to_string(), Value::Text("tie-low".to_string())),
                ])),
            ),
            (
                profile_id.untyped(),
                DocOp::Patch {
                    fields: BTreeMap::new(),
                    maps: BTreeMap::from([(
                        "prefs".to_string(),
                        loam::MapDelta {
                            ensure_map: true,
                            ops: BTreeMap::from([
                                (MapKey::from("lang"), loam::MapOp::Remove),
                                (
                                    MapKey::from("ui"),
                                    loam::MapOp::Patch(loam::MapDelta {
                                        ensure_map: true,
                                        ops: BTreeMap::from([(
                                            MapKey::from("theme"),
                                            loam::MapOp::Set(Value::from("dark")),
                                        )]),
                                    }),
                                ),
                            ]),
                        },
                    )]),
                },
            ),
        ]),
        Hlc::new(2_000, 0),
        NodeId([0x02; 32]),
    )
    .expect("b1");

    let b2 = EventBlock::new(
        vec![],
        BTreeMap::from([
            (
                task_id.untyped(),
                DocOp::Upsert(BTreeMap::from([
                    ("owner".to_string(), Value::Text("From-2".to_string())),
                    ("notes".to_string(), Value::Text("tie-high".to_string())),
                ])),
            ),
            (
                profile_id.untyped(),
                DocOp::Patch {
                    fields: BTreeMap::new(),
                    maps: BTreeMap::from([(
                        "prefs".to_string(),
                        loam::MapDelta {
                            ensure_map: true,
                            ops: BTreeMap::from([(
                                MapKey::from("ui"),
                                loam::MapOp::Patch(loam::MapDelta {
                                    ensure_map: true,
                                    ops: BTreeMap::from([(
                                        MapKey::from("font"),
                                        loam::MapOp::Set(Value::from(16_i64)),
                                    )]),
                                }),
                            )]),
                        },
                    )]),
                },
            ),
        ]),
        Hlc::new(2_000, 0),
        NodeId([0x05; 32]),
    )
    .expect("b2");

    let b3 = EventBlock::new(
        vec![],
        BTreeMap::from([(
            profile_id.untyped(),
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "prefs".to_string(),
                    loam::MapDelta {
                        ensure_map: true,
                        ops: BTreeMap::from([(
                            MapKey::from("tz"),
                            loam::MapOp::Set(Value::from("UTC")),
                        )]),
                    },
                )]),
            },
        )]),
        Hlc::new(2_500, 0),
        NodeId([0x03; 32]),
    )
    .expect("b3");

    let blocks = [b0, b1, b2, b3];
    let expected_task = Task {
        title: "From-1".to_string(),
        owner: "From-2".to_string(),
        notes: Some("tie-high".to_string()),
    };
    let expected_profile = Profile {
        name: "Ada".to_string(),
        prefs: LoamMap::from([
            (MapKey::from("tz"), Value::from("UTC")),
            (
                MapKey::from("ui"),
                Value::from(LoamMap::from([
                    (MapKey::from("font"), Value::from(16_i64)),
                    (MapKey::from("theme"), Value::from("dark")),
                ])),
            ),
        ]),
    };

    // Enumerate all 4! = 24 arrival orders and materialize 1 block at a time.
    let mut expected_root: Option<[u8; 32]> = None;
    let mut indices = [0usize, 1, 2, 3];
    let mut perms = Vec::with_capacity(24);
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
    gen_perms(4, &mut indices, &mut perms);
    assert_eq!(perms.len(), 24);

    for perm in perms {
        let mut db = LoamDb::open_in_memory(NodeId([0xaa; 32])).expect("open");
        db.register::<Task>().expect("register Task");
        db.register::<Profile>().expect("register Profile");

        for idx in perm {
            db.ingest_blocks([blocks[idx].clone()]).expect("ingest");
            assert_eq!(db.materialize_step(1).expect("step 1"), 1);
        }

        assert_eq!(
            db.get(&task_id).expect("get task").expect("live").data,
            expected_task,
            "task mismatch for perm {perm:?}"
        );
        assert_eq!(
            db.get(&profile_id)
                .expect("get profile")
                .expect("live")
                .data,
            expected_profile,
            "profile mismatch for perm {perm:?}"
        );
        let task_meta = db.meta(&task_id).expect("meta").expect("live");
        assert_eq!(task_meta.updated_hlc, Hlc::new(2_000, 0));
        assert_eq!(task_meta.updated_by, NodeId([0x05; 32]));

        let root = db.sync_root_hash().expect("root");
        match expected_root {
            None => expected_root = Some(root),
            Some(prev) => assert_eq!(root, prev, "MST root mismatch for perm {perm:?}"),
        }
    }
}

#[collection("extra_notes")]
#[derive(Debug, Clone, PartialEq)]
struct ExtraNote {
    body: String,
}

#[test]
fn register_and_ingest_after_worker_commit_preserve_materialized_frontier_and_dormant_revival() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("sync_caches.db");
    let (mut db, clock) = open_file_replica(&path, 0x95, 1_000);
    db.start_reactor_worker().expect("start worker");

    // 1. Seed a doc locally and delete it locally (`_loam_dormant_state` now populated on fg conn).
    let revive_id = Task::id("fg-deleted");
    db.put(
        &revive_id,
        &Task {
            title: "Original".to_string(),
            owner: "Alice".to_string(),
            notes: None,
        },
    )
    .expect("fg put");
    clock.advance_ms(10);
    db.delete(&revive_id).expect("fg delete");
    assert!(db.get(&revive_id).expect("deleted").is_none());

    // 2. Background worker receives a higher-HLC partial edit for the fg-deleted doc:
    //    worker must reload `has_dormant` and revive the doc with its retained `owner = "Alice"`.
    let remote_revive = EventBlock::new(
        vec![],
        BTreeMap::from([(
            revive_id.untyped(),
            DocOp::Upsert(BTreeMap::from([(
                "title".to_string(),
                Value::Text("WorkerRevived".to_string()),
            )])),
        )]),
        Hlc::new(2_000, 0),
        NodeId([0x96; 32]),
    )
    .expect("remote revive");
    db.ingest_blocks([remote_revive.clone()])
        .expect("ingest revive");
    assert!(
        wait_until(Duration::from_secs(2), || {
            db.reactor_status()
                == ReactorStatus {
                    ready: 0,
                    pending: 0,
                }
        }),
        "worker must materialize remote_revive"
    );
    let revived = db.get(&revive_id).expect("get revived").expect("revived");
    assert_eq!(revived.title, "WorkerRevived");
    assert_eq!(revived.owner, "Alice");

    // 3. Call `register::<ExtraNote>()` and `ingest_blocks` (with a blocked block) BEFORE the next
    //    foreground `tx()`. Regression check: neither call may suppress syncing `self.frontier`
    //    from the worker's commit!
    db.register::<ExtraNote>().expect("register ExtraNote");
    let parked_child = EventBlock::new(
        vec![Cid([0xde; 32])],
        BTreeMap::from([(
            Task::id("parked").untyped(),
            DocOp::Upsert(BTreeMap::from([
                ("title".to_string(), Value::Text("Parked".to_string())),
                ("owner".to_string(), Value::Text("Wait".to_string())),
            ])),
        )]),
        Hlc::new(2_500, 0),
        NodeId([0x97; 32]),
    )
    .expect("parked");
    db.ingest_blocks([parked_child]).expect("ingest parked");

    let expected_parents = db.materialized_frontier();
    assert!(
        expected_parents.contains(&remote_revive.cid),
        "frontier must include worker-materialized block"
    );

    clock.set_ms(3_000);
    db.put(
        &ExtraNote::id("n1"),
        &ExtraNote {
            body: "after register".to_string(),
        },
    )
    .expect("fg put after register");

    let fg_block = db
        .export_blocks()
        .expect("export")
        .into_iter()
        .find(|b| b.hlc_ts >= Hlc::new(3_000, 0) && b.node_id == NodeId([0x95; 32]))
        .expect("fg block");
    assert_eq!(
        fg_block.parents, expected_parents,
        "foreground write after register()+ingest_blocks() must preserve worker frontier"
    );

    db.stop_reactor_worker().expect("stop worker");
}

#[test]
fn background_worker_flushes_50_block_causal_chain_immediately_without_waiting_timer() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("chain_flush.db");
    let (mut db, _) = open_file_replica(&path, 0x98, 1_000);
    db.start_reactor_worker_with_config(ReactorWorkerConfig {
        max_batch_blocks: 50,
        max_batch_wait: Duration::from_secs(10),
    })
    .expect("start worker");

    // Build a 50-block linear causal chain (`b0 -> b1 -> ... -> b49`) so `ready_queue` only ever
    // holds 1 root (`b0`) while `b1..b49` sit in `pending_pool` awaiting cascade.
    let mut chain = Vec::with_capacity(50);
    let mut prev: Option<Cid> = None;
    for i in 0..50u64 {
        let block = EventBlock::new(
            prev.into_iter().collect(),
            BTreeMap::from([(
                Task::id(format!("chain-{i}")).untyped(),
                DocOp::Upsert(BTreeMap::from([
                    ("title".to_string(), Value::Text(format!("C{i}"))),
                    ("owner".to_string(), Value::Text("Chain".to_string())),
                ])),
            )]),
            Hlc::new(30_000 + i, 0),
            NodeId([0x99; 32]),
        )
        .expect("chain block");
        prev = Some(block.cid);
        chain.push(block);
    }

    // Ingest in two incremental chunks so the worker wakes when the remaining pending descendants
    // extend the already-ready root to 50 cascadable blocks.
    let started = Instant::now();
    db.ingest_blocks(chain[..20].iter().cloned())
        .expect("ingest first 20");
    std::thread::sleep(Duration::from_millis(10));
    db.ingest_blocks(chain[20..].iter().cloned())
        .expect("ingest remaining 30");

    let flushed = wait_until(Duration::from_secs(2), || {
        db.reactor_status()
            == ReactorStatus {
                ready: 0,
                pending: 0,
            }
    });
    assert!(
        flushed && started.elapsed() < Duration::from_secs(2),
        "50-block causal chain must flush immediately without waiting for the 10s batch timer"
    );
    assert_eq!(
        db.get(&Task::id("chain-49"))
            .expect("get chain-49")
            .expect("live")
            .title,
        "C49"
    );
    assert_eq!(db.materialized_frontier(), vec![chain[49].cid]);

    db.stop_reactor_worker().expect("stop worker");
}
