use std::sync::Arc;

use loam_core::{
    Cid, DocOp, EventBlock, FieldType, Fields, Hlc, HorizonState, Id, LoamMap, ManualClock,
    MapDelta, MapKey, NodeId, Value, encode_snapshot_block,
};
use loam_db::rusqlite::{Connection, params};
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb};
use tempfile::tempdir;

fn docs_schema() -> CollectionSchema {
    CollectionSchema::new("docs")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("prefs", FieldType::Map, true))
}

#[test]
fn compact_to_horizon_purges_stable_history_flattens_tombstones_and_reclaims_mst_nodes() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("compact.sqlite");
    let clock = Arc::new(ManualClock::new(1_000));
    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&docs_schema()).expect("register");

    // Seed 32 pre-horizon docs (so MST spans multiple nodes), including one tombstoned doc and
    // one live doc with a pre-horizon LoamMap key deletion (`k_dead` deleted at 1_500).
    for i in 0..30u64 {
        clock.set_ms(1_000 + i * 10);
        db.put(
            &Id::raw("docs", format!("doc-{i:02}")),
            &Fields::new().set("title", format!("T{i}")),
        )
        .expect("put pre");
    }

    clock.set_ms(1_400);
    db.put(
        &Id::raw("docs", "dormant-dead"),
        &Fields::new().set("title", "Temp"),
    )
    .expect("put dead");
    clock.set_ms(1_450);
    db.delete(&Id::raw("docs", "dormant-dead"))
        .expect("delete dead");

    clock.set_ms(1_500);
    db.put(
        &Id::raw("docs", "map-doc"),
        &Fields::new().set("title", "MapDoc").set(
            "prefs",
            LoamMap::from([(MapKey::from("k_dead"), Value::from(2i64))]),
        ),
    )
    .expect("put map-doc");
    clock.set_ms(1_550);
    db.put(
        &Id::raw("docs", "map-doc"),
        &Fields::new()
            .set("title", "MapDoc")
            .set("prefs", LoamMap::<MapKey, Value>::new()),
    )
    .expect("remove k_dead");

    // Advance horizon to 1_600 -> all 34 blocks above are stable.
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_600, 0),
            sealed_hlc: Hlc::new(1_600, 0),
            sealed_seq: 0,
        })
        .expect("apply horizon 1600");

    // Create post-horizon block (at 1_700) AND ingest an unmaterialized tentative parked block
    // at 1_580 (<= 1_600, is_stable = 0) to verify compact_to_horizon preserves BOTH!
    clock.set_ms(1_700);
    db.put(
        &Id::raw("docs", "post-doc"),
        &Fields::new().set("title", "PostHorizon"),
    )
    .expect("put post");

    let missing_parent = Cid([0xFD; 32]);
    let tentative_parked = EventBlock::new(
        vec![missing_parent],
        [(
            Id::raw("docs", "parked-doc"),
            DocOp::Upsert(Fields::new().set("title", "Parked").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_580, 0),
        NodeId([0x02; 32]),
    )
    .expect("parked");
    db.ingest_blocks(vec![tentative_parked.clone()])
        .expect("ingest parked");

    let mst_nodes_before: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert!(mst_nodes_before > 1);

    let map_doc_deltas_null_before: i64 = db
        .sql_query_one(
            "SELECT _loam_deltas IS NULL FROM docs WHERE _id = 'map-doc'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(map_doc_deltas_null_before, 0);

    let report = db.authority().compact_to_horizon().expect("compact");
    assert_eq!(report.horizon_hlc, Hlc::new(1_600, 0));
    assert_eq!(report.blocks_removed, 34);
    assert_eq!(report.dormant_rows_removed, 1);
    assert_eq!(report.boundary_anchors_retained, 1);

    // Only the post-horizon block and tentative parked block remain in _loam_history_log.
    let remaining_hist: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_history_log", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(remaining_hist, 2);

    // Dead pre-horizon dormant row was deleted; live pre-horizon map tombstone collapsed _loam_deltas to NULL.
    let dormant_count: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(dormant_count, 0);

    let map_doc_deltas_null: i64 = db
        .sql_query_one(
            "SELECT _loam_deltas IS NULL FROM docs WHERE _id = 'map-doc'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(map_doc_deltas_null, 1);

    // MST nodes were reclaimed and sync_root_hash matches rebuild_mst() after reopen.
    let mst_nodes_after: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert!(mst_nodes_after < mst_nodes_before);
    let hash_before_rebuild = db.sync_root_hash().unwrap();
    drop(db);

    let mut reopened = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("reopen");
    assert_eq!(reopened.rebuild_mst().unwrap(), hash_before_rebuild);
    assert!(reopened.get(&Id::raw("docs", "doc-00")).unwrap().is_some());
    assert!(
        reopened
            .get(&Id::raw("docs", "dormant-dead"))
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .get(&Id::raw("docs", "post-doc"))
            .unwrap()
            .is_some()
    );
}

#[test]
fn export_snapshot_and_cold_start_materialize_post_horizon_deltas_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(1_000));
    let mut src = LoamDb::open_with_config(
        dir.path().join("src.sqlite"),
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open src");
    src.register_collection(&docs_schema()).expect("reg src");

    // Pre-horizon history (hlc 1000, 1100).
    src.put(
        &Id::raw("docs", "d1"),
        &Fields::new().set("title", "V1").set(
            "prefs",
            LoamMap::from([(MapKey::from("theme"), Value::from("light"))]),
        ),
    )
    .expect("put d1");
    clock.set_ms(1_100);
    src.put(
        &Id::raw("docs", "d2"),
        &Fields::new().set("title", "Stable2"),
    )
    .expect("put d2");

    src.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_100, 0),
            sealed_hlc: Hlc::new(1_100, 0),
            sealed_seq: 0,
        })
        .expect("horizon 1100");

    // Post-horizon block (hlc 1200, chained on the 1100 frontier anchor).
    clock.set_ms(1_200);
    src.tx(|tx| {
        tx.patch(
            &Id::raw("docs", "d1"),
            Fields::new().set("title", "V2").set(
                "prefs",
                LoamMap::from([
                    (MapKey::from("theme"), Value::from("light")),
                    (MapKey::from("lang"), Value::from("en")),
                ]),
            ),
        )?;
        Ok(())
    })
    .expect("post patch d1");

    // Export snapshot at horizon 1100 (includes boundary_anchor for post-horizon block).
    let snap = src.authority().export_snapshot().expect("export snapshot");
    assert_eq!(snap.horizon_hlc, Hlc::new(1_100, 0));
    assert_eq!(snap.boundary_anchors, snap.frontier);
    let snap_bytes = encode_snapshot_block(&snap).expect("encode snap");
    let snap_sha = snap.sha256().expect("sha");

    // Export the post-horizon delta block (`prepare_push`).
    let post_block = src
        .authority()
        .prepare_push()
        .expect("prepare push")
        .expect("post block")
        .blocks[0]
        .decode_event_block()
        .expect("decode block");
    assert_eq!(post_block.hlc_ts, Hlc::new(1_200, 0));

    // Also test a subsequent post-horizon block created AFTER snapshot (rooted in d1 patch).
    clock.set_ms(1_300);
    src.patch(&Id::raw("docs", "d1"), Fields::new().set("title", "V3"))
        .expect("post 1300");
    let post_block_2 = src
        .sync()
        .export_since(&[post_block.cid])
        .expect("export 1300")
        .into_iter()
        .next()
        .expect("block 2");

    // Also compact src so src's MST contains only post-horizon blocks (1200, 1300).
    src.authority().compact_to_horizon().expect("compact src");

    // Cold-start a brand-new replica from `snap` (even after bytes round-trip).
    let cold_path = dir.path().join("cold.sqlite");
    let decoded_snap = loam_core::decode_snapshot_block(&snap_bytes).expect("decode");
    let mut cold = LoamDb::open_with_config(
        &cold_path,
        LoamConfig::new(NodeId([0x02; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open cold");
    cold.register_collection(&docs_schema()).expect("reg cold");
    cold.authority()
        .cold_start_from_snapshot(&decoded_snap, snap_sha)
        .expect("cold start");

    assert_eq!(
        cold.authority().horizon().unwrap().unwrap().horizon_hlc,
        Hlc::new(1_100, 0)
    );
    let d1_before_delta = cold.get(&Id::raw("docs", "d1")).unwrap().unwrap();
    assert_eq!(
        d1_before_delta.get("title"),
        Some(&Value::Text("V1".to_string()))
    );
    let Some(Value::Map(d1_prefs_before)) = d1_before_delta.get("prefs") else {
        panic!("expected d1 prefs map in snapshot");
    };
    assert_eq!(
        d1_prefs_before.get(&MapKey::from("theme")),
        Some(&Value::Text("light".to_string()))
    );
    assert!(!d1_prefs_before.contains_key(&MapKey::from("lang")));
    assert_eq!(
        cold.get(&Id::raw("docs", "d2"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("Stable2".to_string()))
    );

    // Close and reopen with a lagging clock (< horizon 1_100) before loading post-horizon deltas:
    // persisted snapshot/horizon HLC floor ensures local writes still mint `hlc_ts > 1_100`,
    // and boundary anchors still survive close/reopen.
    drop(cold);
    let lagging_clock = Arc::new(ManualClock::new(900));
    let mut cold_reopened = LoamDb::open_with_config(
        &cold_path,
        LoamConfig::new(NodeId([0x02; 32])).with_clock(lagging_clock),
    )
    .expect("reopen cold");
    cold_reopened
        .put(
            &Id::raw("docs", "d-lag"),
            &Fields::new().set("title", "LagWrite"),
        )
        .expect("local write on lagging clock");
    assert!(
        cold_reopened
            .meta(&Id::raw("docs", "d-lag"))
            .unwrap()
            .unwrap()
            .updated_hlc
            > Hlc::new(1_100, 0)
    );

    // Also create a second post-horizon block directly on top of a boundary anchor (hlc=1250) and
    // verify immediate materialization without stalling in PendingPool.
    let anchored_branch = EventBlock::new(
        snap.boundary_anchors.clone(),
        [(
            Id::raw("docs", "d3"),
            DocOp::Patch {
                fields: [("title".to_string(), Value::Text("Anchored".to_string()))]
                    .into_iter()
                    .collect(),
                maps: [("prefs".to_string(), MapDelta::new().set("mode", "fast"))]
                    .into_iter()
                    .collect(),
            },
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_250, 0),
        NodeId([0x03; 32]),
    )
    .expect("anchored branch");

    let report = cold_reopened
        .sync()
        .load_blocks([post_block, post_block_2, anchored_branch])
        .expect("load post blocks");
    assert_eq!(report.pending, 0);
    assert_eq!(report.applied, 3);
    assert_eq!(
        cold_reopened
            .get(&Id::raw("docs", "d1"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("V3".to_string()))
    );
    assert_eq!(
        cold_reopened
            .get(&Id::raw("docs", "d3"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("Anchored".to_string()))
    );

    // Check `_loam_snapshots` persisted the snapshot metadata and bytes.
    drop(cold_reopened);
    let raw = Connection::open(&cold_path).expect("raw cold");
    let persisted_sha: Vec<u8> = raw
        .query_row(
            "SELECT snapshot_sha256 FROM _loam_snapshots WHERE horizon_hlc = ?1",
            params![Hlc::new(1_100, 0).to_bytes().as_slice()],
            |r| r.get(0),
        )
        .expect("snapshot row");
    assert_eq!(persisted_sha.as_slice(), snap_sha.as_slice());
}
