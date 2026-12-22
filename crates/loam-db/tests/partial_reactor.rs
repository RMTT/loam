use std::collections::BTreeMap;

use loam_core::codec::decode_parents;
use loam_core::{
    Cid, CollectionFilter, CoreError, DocOp, EventBlock, FieldType, Fields, Hlc, Id, MapDelta,
    MapKey, NodeId, SyncMode, Value,
};
use loam_db::rusqlite::{Connection, params};
use loam_db::{
    CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError, ProjectedEventBlock, ReactorStatus,
};
use tempfile::tempdir;

fn tasks_schema() -> CollectionSchema {
    CollectionSchema::new("tasks")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .scope_field("project_id")
}

fn notes_schema() -> CollectionSchema {
    CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false))
}

fn partial_mode_proj_a() -> SyncMode {
    SyncMode::from_collection_filters(vec![
        CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("tasks filter"),
    ])
    .expect("partial mode")
}

fn mark_bootstrapped(db_path: &std::path::Path) {
    let raw = Connection::open(db_path).expect("raw open");
    raw.execute(
        "INSERT OR REPLACE INTO _loam_meta (key, value) VALUES ('partial_bootstrapped', X'01')",
        [],
    )
    .expect("mark bootstrapped");
}

fn scoped_upsert_block(
    parents: Vec<Cid>,
    doc_id: &str,
    scope: &str,
    title: &str,
    hlc_ms: u64,
    node: NodeId,
) -> EventBlock {
    let id = Id::raw("tasks", doc_id);
    EventBlock::new_scoped(
        parents,
        BTreeMap::from([(
            id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text(scope.to_string())),
                ("title".to_string(), Value::Text(title.to_string())),
            ])),
        )]),
        BTreeMap::from([(id, scope.to_string())]),
        Hlc::new(hlc_ms, 0),
        node,
    )
    .expect("scoped block")
}

#[test]
fn projected_parents_materialize_linear_and_diamond_merges_and_keep_frontier_compact() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("partial.db");
    let remote = NodeId([0xAA; 32]);
    let local = NodeId([0x01; 32]);

    let cfg = LoamConfig::new(local).with_sync_mode(partial_mode_proj_a());
    let mut db = LoamDb::open_with_config(&db_path, cfg.clone()).expect("open");
    db.register_collection(&tasks_schema()).expect("register");

    // Full DAG on remote:
    //   E1[A] -> E2[B] -> E3[A]
    //   E5[A] -> E2[B] (diamond merge into E2[B], then E3[A] sees projected_parents = [E1, E5])
    let e1 = scoped_upsert_block(vec![], "t1", "proj:A", "one", 100, remote);
    let e5 = scoped_upsert_block(vec![], "t5", "proj:A", "five", 120, remote);
    let e2 = scoped_upsert_block(vec![e1.cid, e5.cid], "t2", "proj:B", "hidden", 200, remote);

    // Multi-doc E3 spanning proj:A (t3) and proj:B (t3_hidden), sliced to proj:A with DocsMerkleProof.
    let id_t3 = Id::raw("tasks", "t3");
    let id_t3_hidden = Id::raw("tasks", "t3_hidden");
    let e3_full = EventBlock::new_scoped(
        vec![e2.cid],
        BTreeMap::from([
            (
                id_t3.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:A".to_string())),
                    ("title".to_string(), Value::Text("three".to_string())),
                ])),
            ),
            (
                id_t3_hidden.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:B".to_string())),
                    ("title".to_string(), Value::Text("secret".to_string())),
                ])),
            ),
        ]),
        BTreeMap::from([
            (id_t3.clone(), "proj:A".to_string()),
            (id_t3_hidden, "proj:B".to_string()),
        ]),
        Hlc::new(300, 0),
        remote,
    )
    .expect("e3 full");
    let e3 = e3_full
        .slice(|_, scope| scope == Some("proj:A"))
        .expect("slice e3");
    assert!(e3.is_sliced());
    assert_eq!(e3.cid, e3_full.cid);
    assert_eq!(e3.mutations.len(), 1);

    // Stage E3 first out-of-order with projected_parents = [e1, e5] before parents arrive.
    let report_e3 = db
        .ingest_projected_blocks([ProjectedEventBlock::with_projection(
            e3.clone(),
            vec![e5.cid, e1.cid], // intentionally unsorted to verify canonicalization
            vec![],
        )])
        .expect("ingest e3");
    assert_eq!(report_e3.ready, 0);
    assert_eq!(report_e3.pending, 1);

    // Reopen database before E1 and E5 arrive to verify projected_parents_blob persists.
    drop(db);
    let mut db = LoamDb::open_with_config(&db_path, cfg).expect("reopen");
    assert_eq!(
        db.reactor_status(),
        ReactorStatus {
            ready: 0,
            pending: 1
        }
    );

    // Verify stored row kept immutable parents_blob == [e2.cid] and canonical projected_parents_blob == [e1, e5]
    // while e1 will store projected_parents_blob = NULL when equal to parents.
    let report_roots = db
        .ingest_projected_blocks([
            ProjectedEventBlock::with_projection(e1.clone(), vec![], vec![]),
            ProjectedEventBlock::from_block(e5.clone()),
        ])
        .expect("ingest roots");
    assert_eq!(report_roots.ready, 2);
    assert_eq!(report_roots.pending, 0);

    let applied = db.flush_reactor().expect("flush");
    assert_eq!(applied, 3);
    assert_eq!(
        db.reactor_status(),
        ReactorStatus {
            ready: 0,
            pending: 0
        }
    );

    // Both E1 and E5 must be retired from MaterializedFrontier, leaving only E3.
    assert_eq!(db.sync().frontier(), &[e3.cid]);

    // Verify on-disk SQLite columns.
    let raw = Connection::open(&db_path).expect("raw open");
    let (e1_parents, e1_proj): (Vec<u8>, Option<Vec<u8>>) = raw
        .query_row(
            "SELECT parents_blob, projected_parents_blob FROM _loam_history_log WHERE cid = ?1",
            params![e1.cid.0.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("e1 row");
    assert!(decode_parents(&e1_parents).expect("e1 parents").is_empty());
    assert!(
        e1_proj.is_none(),
        "projected_parents_blob must be NULL when equal to parents"
    );

    let (e3_parents, e3_proj): (Vec<u8>, Option<Vec<u8>>) = raw
        .query_row(
            "SELECT parents_blob, projected_parents_blob FROM _loam_history_log WHERE cid = ?1",
            params![e3.cid.0.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("e3 row");
    assert_eq!(
        decode_parents(&e3_parents).expect("e3 parents"),
        vec![e2.cid],
        "original immutable EventBlock.parents must remain intact"
    );
    let mut expected_proj = vec![e1.cid, e5.cid];
    expected_proj.sort_unstable();
    assert_eq!(
        decode_parents(&e3_proj.expect("e3 projected_parents_blob")).expect("decode e3 proj"),
        expected_proj
    );

    // All three proj:A documents are present and the stripped proj:B doc never leaked.
    assert!(db.get(&Id::raw("tasks", "t1")).expect("get t1").is_some());
    assert!(db.get(&Id::raw("tasks", "t3")).expect("get t3").is_some());
    assert!(db.get(&Id::raw("tasks", "t5")).expect("get t5").is_some());
    assert!(
        db.get(&Id::raw("tasks", "t3_hidden"))
            .expect("get t3_hidden")
            .is_none()
    );
}

#[test]
fn certified_compacted_anchors_satisfy_dependencies_while_uncertified_and_prehorizon_quarantine() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("anchors.db");
    let remote = NodeId([0xBB; 32]);
    let local = NodeId([0x02; 32]);

    // First verify an uncompacted replica rejects compacted_anchors.
    let mut uncompacted = LoamDb::open_in_memory(NodeId([0x03; 32])).expect("open uncompacted");
    uncompacted
        .register_collection(&tasks_schema())
        .expect("register");
    let e_old = scoped_upsert_block(vec![], "t0", "proj:A", "old", 100, remote);
    let e_child = scoped_upsert_block(vec![e_old.cid], "t1", "proj:A", "child", 300, remote);
    let err = uncompacted
        .ingest_projected_blocks([ProjectedEventBlock::with_projection(
            e_child.clone(),
            vec![e_old.cid],
            vec![e_old.cid],
        )])
        .expect_err("uncompacted node must reject compacted_anchors");
    assert!(matches!(err, LoamError::CausalViolation(_)));

    // Now test an active compacted partial node with horizon = 200.
    let cfg = LoamConfig::new(local).with_sync_mode(partial_mode_proj_a());
    let mut db = LoamDb::open_with_config(&db_path, cfg.clone()).expect("open partial");
    db.register_collection(&tasks_schema()).expect("register");
    db.apply_horizon_frontier(Hlc::new(200, 0), &[])
        .expect("set horizon");

    let missing_uncertified = Cid([0xDD; 32]);
    let b_uncertified = scoped_upsert_block(
        vec![missing_uncertified],
        "t2",
        "proj:A",
        "uncertified",
        310,
        remote,
    );
    let b_pre_horizon =
        scoped_upsert_block(vec![e_old.cid], "t3", "proj:A", "pre-horizon", 150, remote);

    // 1. Authority-certified anchor on post-horizon block is accepted and materialized.
    let report = db
        .ingest_projected_blocks([
            ProjectedEventBlock::with_projection(e_child.clone(), vec![e_old.cid], vec![e_old.cid]),
            ProjectedEventBlock::from_block(b_uncertified.clone()),
            ProjectedEventBlock::with_projection(
                b_pre_horizon.clone(),
                vec![e_old.cid],
                vec![e_old.cid],
            ),
        ])
        .expect("ingest batch");
    assert_eq!(report.ready, 1);
    assert_eq!(report.pending, 0);
    assert_eq!(db.flush_reactor().expect("flush"), 1);
    assert!(db.get(&Id::raw("tasks", "t1")).expect("get t1").is_some());
    assert!(db.get(&Id::raw("tasks", "t2")).expect("get t2").is_none());
    assert!(db.get(&Id::raw("tasks", "t3")).expect("get t3").is_none());

    // 2. Verify quarantined blocks landed in _loam_rejected_log and certified anchor persists across reopen.
    let raw = Connection::open(&db_path).expect("raw open");
    let rejected_count: i64 = raw
        .query_row("SELECT COUNT(*) FROM _loam_rejected_log", [], |r| r.get(0))
        .expect("rejected count");
    assert_eq!(rejected_count, 2);
    drop(raw);

    drop(db);
    let mut reopened = LoamDb::open_with_config(&db_path, cfg).expect("reopen");
    // A subsequent post-horizon block referencing the persisted anchor e_old without repeating
    // compacted_anchors must now be admitted immediately.
    let b_followup = scoped_upsert_block(vec![e_old.cid], "t4", "proj:A", "followup", 350, remote);
    let r2 = reopened
        .ingest_blocks([b_followup])
        .expect("ingest followup");
    assert_eq!(r2.ready, 1);
    assert_eq!(reopened.flush_reactor().expect("flush followup"), 1);
    assert!(
        reopened
            .get(&Id::raw("tasks", "t4"))
            .expect("get t4")
            .is_some()
    );
}

#[test]
fn remote_scope_immutability_rejects_live_dormant_docop_and_unscoped_mismatches_atomically() {
    let mut db = LoamDb::open_in_memory(NodeId([0x11; 32])).expect("open");
    db.register_collection(&tasks_schema())
        .expect("register tasks");
    db.register_collection(&notes_schema())
        .expect("register notes");
    let remote = NodeId([0xCC; 32]);

    // Seed a live doc t_live in proj:A and a dormant (deleted) doc t_dormant in proj:A.
    let b1 = scoped_upsert_block(vec![], "t_live", "proj:A", "alive", 100, remote);
    let b2 = scoped_upsert_block(vec![b1.cid], "t_dormant", "proj:A", "temp", 110, remote);
    let b2_del = EventBlock::new_scoped(
        vec![b2.cid],
        BTreeMap::from([(Id::raw("tasks", "t_dormant"), DocOp::DeleteDoc)]),
        BTreeMap::from([(Id::raw("tasks", "t_dormant"), "proj:A".to_string())]),
        Hlc::new(120, 0),
        remote,
    )
    .expect("delete block");
    db.ingest_blocks([b1, b2, b2_del.clone()]).expect("seed");
    assert_eq!(db.flush_reactor().expect("flush seed"), 3);

    // 1. Live doc scope mismatch.
    let live_mismatch =
        scoped_upsert_block(vec![b2_del.cid], "t_live", "proj:B", "bad", 200, remote);
    db.ingest_blocks([live_mismatch])
        .expect("stage live mismatch");
    let err = db.flush_reactor().expect_err("must reject live mismatch");
    assert!(matches!(err, LoamError::ImmutableScope(_)));
    let live_doc = db
        .get(&Id::raw("tasks", "t_live"))
        .expect("get")
        .expect("live");
    assert_eq!(
        live_doc.get("project_id"),
        Some(&Value::Text("proj:A".to_string()))
    );
    assert_eq!(
        live_doc.get("title"),
        Some(&Value::Text("alive".to_string()))
    );

    // Fresh DB per rejection case so previously staged bad block does not linger in ready queue.
    let make_seeded = || {
        let mut d = LoamDb::open_in_memory(NodeId([0x12; 32])).expect("open");
        d.register_collection(&tasks_schema())
            .expect("register tasks");
        d.register_collection(&notes_schema())
            .expect("register notes");
        let b1 = scoped_upsert_block(vec![], "t_live", "proj:A", "alive", 100, remote);
        let b2 = scoped_upsert_block(vec![b1.cid], "t_dormant", "proj:A", "temp", 110, remote);
        let b2_del = EventBlock::new_scoped(
            vec![b2.cid],
            BTreeMap::from([(Id::raw("tasks", "t_dormant"), DocOp::DeleteDoc)]),
            BTreeMap::from([(Id::raw("tasks", "t_dormant"), "proj:A".to_string())]),
            Hlc::new(120, 0),
            remote,
        )
        .expect("delete block");
        let tail = b2_del.cid;
        d.ingest_blocks([b1, b2, b2_del]).expect("seed");
        d.flush_reactor().expect("flush seed");
        (d, tail)
    };

    // 2. Dormant doc scope mismatch on revival.
    let (mut db2, tail2) = make_seeded();
    let dormant_mismatch =
        scoped_upsert_block(vec![tail2], "t_dormant", "proj:B", "revived", 210, remote);
    db2.ingest_blocks([dormant_mismatch])
        .expect("stage dormant");
    assert!(matches!(
        db2.flush_reactor(),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(
        db2.get(&Id::raw("tasks", "t_dormant"))
            .expect("get")
            .is_none()
    );

    // 3. EventBlock.scopes metadata conflicts with DocOp field value.
    let (mut db3, tail3) = make_seeded();
    let id_conflict = Id::raw("tasks", "t_conflict");
    let conflict_block = EventBlock::new_scoped(
        vec![tail3],
        BTreeMap::from([(
            id_conflict.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:B".to_string())),
                ("title".to_string(), Value::Text("x".to_string())),
            ])),
        )]),
        BTreeMap::from([(id_conflict.clone(), "proj:A".to_string())]),
        Hlc::new(220, 0),
        remote,
    )
    .expect("conflict block");
    db3.ingest_blocks([conflict_block]).expect("stage conflict");
    assert!(matches!(
        db3.flush_reactor(),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(db3.get(&id_conflict).expect("get").is_none());

    // 4. Scope metadata supplied for unscoped collection is rejected atomically.
    let (mut db4, tail4) = make_seeded();
    let note_id = Id::raw("notes", "n1");
    let unscoped_with_scope = EventBlock::new_scoped(
        vec![tail4],
        BTreeMap::from([
            (
                Id::raw("tasks", "t_ok_in_bad_batch"),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:A".to_string())),
                    ("title".to_string(), Value::Text("rolled back".to_string())),
                ])),
            ),
            (
                note_id.clone(),
                DocOp::Upsert(BTreeMap::from([(
                    "body".to_string(),
                    Value::Text("hello".to_string()),
                )])),
            ),
        ]),
        BTreeMap::from([
            (Id::raw("tasks", "t_ok_in_bad_batch"), "proj:A".to_string()),
            (note_id.clone(), "proj:A".to_string()),
        ]),
        Hlc::new(230, 0),
        remote,
    )
    .expect("unscoped with scope");
    db4.ingest_blocks([unscoped_with_scope]).expect("stage");
    assert!(matches!(
        db4.flush_reactor(),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(db4.get(&note_id).expect("get note").is_none());
    assert!(
        db4.get(&Id::raw("tasks", "t_ok_in_bad_batch"))
            .expect("get task")
            .is_none(),
        "valid sibling mutation in rejected block must roll back atomically"
    );

    // 5a. Upsert setting scope_field to Value::Null (attempting to clear scope) is rejected.
    let (mut db5, tail5) = make_seeded();
    let id_null_scope = Id::raw("tasks", "t_live");
    let null_scope_upsert = EventBlock::new_scoped(
        vec![tail5],
        BTreeMap::from([(
            id_null_scope.clone(),
            DocOp::Upsert(BTreeMap::from([("project_id".to_string(), Value::Null)])),
        )]),
        BTreeMap::from([(id_null_scope.clone(), "proj:A".to_string())]),
        Hlc::new(240, 0),
        remote,
    )
    .expect("null scope upsert");
    db5.ingest_blocks([null_scope_upsert])
        .expect("stage null scope upsert");
    assert!(matches!(
        db5.flush_reactor(),
        Err(LoamError::ImmutableScope(_))
    ));
    let live_after_null = db5.get(&id_null_scope).expect("get").expect("still live");
    assert_eq!(
        live_after_null.get("project_id"),
        Some(&Value::Text("proj:A".to_string()))
    );

    // 5b. EventBlock missing block.scopes metadata on a scoped collection is rejected.
    let (mut db5b, tail5b) = make_seeded();
    let id_no_meta_scope = Id::raw("tasks", "t_no_meta_scope");
    let no_meta_scope_block = EventBlock::new(
        vec![tail5b],
        BTreeMap::from([(
            id_no_meta_scope.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text("missing meta".to_string())),
            ])),
        )]),
        Hlc::new(245, 0),
        remote,
    )
    .expect("no meta scope block");
    db5b.ingest_blocks([no_meta_scope_block])
        .expect("stage no meta scope block");
    assert!(matches!(
        db5b.flush_reactor(),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(db5b.get(&id_no_meta_scope).expect("get").is_none());

    // 6. Patch targeting scope_field via map delta is rejected with ImmutableScope.
    let (mut db6, tail6) = make_seeded();
    let bad_map = MapDelta::new().set(MapKey::Text("k".to_string()), Value::Text("v".to_string()));
    let patch_map_scope = EventBlock::new_scoped(
        vec![tail6],
        BTreeMap::from([(
            Id::raw("tasks", "t_live"),
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([("project_id".to_string(), bad_map)]),
            },
        )]),
        BTreeMap::from([(Id::raw("tasks", "t_live"), "proj:A".to_string())]),
        Hlc::new(250, 0),
        remote,
    )
    .expect("patch map scope");
    db6.ingest_blocks([patch_map_scope])
        .expect("stage patch map scope");
    assert!(matches!(
        db6.flush_reactor(),
        Err(LoamError::ImmutableScope(_))
    ));
}

#[test]
fn apply_horizon_frontier_retires_superseded_prehorizon_tips_and_advances_hlc_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let partial_path = dir.path().join("partial_tip.db");
    let node_a = NodeId([0x0A; 32]);
    let node_b = NodeId([0x0B; 32]);

    // Partial node writes E1[A], receives E2[B] depending on E1[A], then compacts at horizon(E2) = [E2].
    let cfg = LoamConfig::new(node_a).with_sync_mode(partial_mode_proj_a());
    let mut partial = LoamDb::open_with_config(&partial_path, cfg.clone()).expect("open partial");
    partial
        .register_collection(&tasks_schema())
        .expect("register");
    drop(partial);
    mark_bootstrapped(&partial_path);
    let mut partial = LoamDb::open_with_config(&partial_path, cfg.clone()).expect("reopen partial");

    let t1 = partial
        .create_raw(
            "tasks",
            &Fields::new().set("project_id", "proj:A").set("title", "e1"),
        )
        .expect("create t1");
    let e1_blocks = partial.sync().export_since(&[]).expect("export e1");
    assert_eq!(e1_blocks.len(), 1);
    let e1 = e1_blocks[0].clone();

    let e2_hlc = Hlc::new(e1.hlc_ts.physical_ms + 50, 0);
    let e2 = scoped_upsert_block(
        vec![e1.cid],
        "t2",
        "proj:B",
        "e2",
        e2_hlc.physical_ms,
        node_b,
    );
    let cut_hlc = Hlc::new(e2_hlc.physical_ms + 500, 0);

    // Authority compacts through e2_hlc with horizon_frontier = [e2.cid] and cut_hlc.
    partial
        .apply_horizon_frontier_with_cut(e2_hlc, cut_hlc, &[e2.cid])
        .expect("apply horizon frontier");
    assert_eq!(
        partial.sync().frontier(),
        &[e2.cid],
        "E1 must be retired when horizon advances to E2"
    );

    // Reserved u64::MAX HLC must be rejected without mutating frontier or local state.
    let max_hlc = Hlc::new(u64::MAX, 0);
    assert!(matches!(
        partial.apply_horizon_frontier_with_cut(max_hlc, Hlc::ZERO, &[]),
        Err(LoamError::Core(CoreError::InvalidHlc(_)))
    ));
    assert!(matches!(
        partial.apply_horizon_frontier_with_cut(e2_hlc, max_hlc, &[]),
        Err(LoamError::Core(CoreError::InvalidHlc(_)))
    ));
    assert_eq!(partial.sync().frontier(), &[e2.cid]);

    // Stale horizon (< e2_hlc) and cut-only (horizon == e2_hlc, &[]) calls must preserve [e2.cid]
    // while monotonically advancing cut_hlc.
    let stale_horizon = Hlc::new(e2_hlc.physical_ms - 10, 0);
    let newer_cut = Hlc::new(cut_hlc.physical_ms + 250, 0);
    partial
        .apply_horizon_frontier_with_cut(stale_horizon, Hlc::ZERO, &[])
        .expect("stale horizon");
    assert_eq!(partial.sync().frontier(), &[e2.cid]);

    partial
        .apply_horizon_frontier_with_cut(e2_hlc, newer_cut, &[])
        .expect("cut-only advance");
    assert_eq!(partial.sync().frontier(), &[e2.cid]);

    let raw = Connection::open(&partial_path).expect("raw open");
    let compacted_frontier_bytes: Vec<u8> = raw
        .query_row(
            "SELECT value FROM _loam_meta WHERE key = 'compacted_frontier'",
            [],
            |r| r.get(0),
        )
        .expect("compacted_frontier row");
    assert_eq!(
        decode_parents(&compacted_frontier_bytes).expect("decode compacted_frontier"),
        vec![e2.cid],
        "cut-only call must not wipe META_COMPACTED_FRONTIER"
    );
    drop(raw);

    // Reopen and verify newer_cut advanced local HLC past newer_cut.
    drop(partial);
    let mut partial = LoamDb::open_with_config(&partial_path, cfg).expect("reopen after cut");
    assert_eq!(partial.sync().frontier(), &[e2.cid]);

    // Subsequent local write E3[A] must anchor on [e2.cid] with HLC > newer_cut.
    assert!(
        partial
            .patch(&t1, Fields::new().set("title", "e3"))
            .expect("patch t1")
    );
    let exported = partial.sync().export_since(&[]).expect("export all");
    let e3 = exported
        .into_iter()
        .find(|b| b.cid != e1.cid)
        .expect("e3 block");
    assert_eq!(e3.parents, vec![e2.cid]);
    assert!(e3.hlc_ts > newer_cut);

    // Full node compacted at e2_hlc with anchor [e2.cid] ingests E3 with zero UnanchoredParent.
    let mut full = LoamDb::open_in_memory(node_b).expect("open full");
    full.register_collection(&tasks_schema())
        .expect("register full");
    full.apply_horizon_frontier(e2_hlc, &[e2.cid])
        .expect("compact full at e2");
    let r = full.ingest_blocks([e3]).expect("ingest e3 on full");
    assert_eq!(r.ready, 1);
    assert_eq!(r.pending, 0);
    assert_eq!(full.flush_reactor().expect("flush e3"), 1);
}
