use std::sync::Arc;

use loam_core::{
    AuthorityRecord, Cid, DocOp, EMPTY_ROOT_HASH, EventBlock, FieldType, Fields, Hlc, HorizonState,
    Id, LoamMap, ManualClock, MapDelta, MapKey, NodeId, RelayBlockEnvelope, RelayPullResponse,
    SNAPSHOT_WIRE_VERSION, SnapshotBlock, Value, decode_snapshot_block, encode_snapshot_block,
};
use loam_db::rusqlite::{Connection, params};
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError, ReactorStatus};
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

    // Seed at least 30 pre-horizon docs and continue until the MST spans multiple nodes
    // (random payload salts randomize base-16 MST split levels), staying below timestamp 1_400.
    let mut pre_count = 0usize;
    loop {
        assert!(
            pre_count < 350,
            "MST failed to split past 1 node after {pre_count} inserts"
        );
        clock.set_ms(1_000 + pre_count as u64);
        db.put(
            &Id::raw("docs", format!("doc-{pre_count:02}")),
            &Fields::new().set("title", format!("T{pre_count}")),
        )
        .expect("put pre");
        pre_count += 1;
        if pre_count >= 30 {
            let nodes: i64 = db
                .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
                .unwrap()
                .unwrap();
            if nodes > 1 {
                break;
            }
        }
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
    assert_eq!(report.blocks_removed, pre_count + 4);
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

fn drive_rbsr_sync(initiator: &mut LoamDb, responder: &mut LoamDb) {
    let (mut init_sess, first_msg) = initiator.sync().initiate().expect("init hello");
    let mut resp_sess = responder.sync().responder().expect("responder");
    let mut outbound = Some(first_msg);
    while let Some(msg) = outbound {
        let reply = responder
            .sync()
            .step(&mut resp_sess, msg)
            .expect("responder step");
        outbound = match reply {
            Some(r) => initiator.sync().step(&mut init_sess, r).expect("init step"),
            None => None,
        };
    }
    assert!(init_sess.is_complete());
    assert!(resp_sess.is_complete());
}

#[test]
fn stale_tentative_quarantine_and_fast_forward_recovery_preserve_local_only_and_authority_kv() {
    let dir = tempdir().expect("tempdir");
    let clock_p = Arc::new(ManualClock::new(1_000));
    let clock_l = Arc::new(ManualClock::new(1_000));

    let local_notes_schema = CollectionSchema::new("local_notes")
        .with_replicated(false)
        .field(FieldDef::new("note", FieldType::Text, false));

    let primary_path = dir.path().join("primary.sqlite");
    let mut primary = LoamDb::open_with_config(
        &primary_path,
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock_p)),
    )
    .expect("open primary");
    primary.register_collection(&docs_schema()).expect("reg p");

    let lagging_path = dir.path().join("lagging.sqlite");
    let mut lagging = LoamDb::open_with_config(
        &lagging_path,
        LoamConfig::new(NodeId([0x02; 32])).with_clock(Arc::clone(&clock_l)),
    )
    .expect("open lagging");
    lagging.register_collection(&docs_schema()).expect("reg l");
    lagging
        .register_collection(&local_notes_schema)
        .expect("reg local notes");

    // Pre-horizon baseline on primary, then share with lagging before primary compacts.
    primary
        .put(
            &Id::raw("docs", "base"),
            &Fields::new().set("title", "Base"),
        )
        .expect("put base");
    let base_blocks = primary.sync().export_since(&[]).expect("export base");
    assert_eq!(base_blocks.len(), 1);
    let base_cid = base_blocks[0].cid;
    lagging
        .sync()
        .load_blocks(base_blocks)
        .expect("load base on lagging");

    // Advance horizon to 1_100 on primary, export snapshot, and compact locally.
    primary
        .authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_100, 0),
            sealed_hlc: Hlc::new(1_100, 0),
            sealed_seq: 0,
        })
        .expect("apply 1100");
    let snap = primary.authority().export_snapshot().expect("export 1100");
    let snap_bytes = encode_snapshot_block(&snap).expect("encode snap");
    let decoded_snap = decode_snapshot_block(&snap_bytes).expect("decode snap");
    let snap_sha = decoded_snap.sha256().expect("snap sha");
    primary.authority().compact_to_horizon().expect("compact p");

    // A. Direct ingest_blocks on compacted primary:
    //    - `direct_at_horizon` (hlc == 1_100) -> quarantined
    //    - `direct_unanchored` (hlc = 1_200, missing parent not in anchors) -> quarantined
    //    - `direct_anchored` (hlc = 1_210, parent = base_cid in boundary anchor/frontier) -> admitted
    let direct_at_horizon = EventBlock::new(
        vec![base_cid],
        [(
            Id::raw("docs", "stale-at"),
            DocOp::Upsert(Fields::new().set("title", "StaleAt").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_100, 0),
        NodeId([0x09; 32]),
    )
    .expect("direct at");
    let direct_unanchored = EventBlock::new(
        vec![Cid([0xFE; 32])],
        [(
            Id::raw("docs", "stale-unanchored"),
            DocOp::Upsert(Fields::new().set("title", "Unanchored").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_200, 0),
        NodeId([0x09; 32]),
    )
    .expect("direct unanchored");
    let direct_anchored = EventBlock::new(
        vec![base_cid],
        [(
            Id::raw("docs", "good-anchored"),
            DocOp::Upsert(Fields::new().set("title", "AnchoredOK").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_210, 0),
        NodeId([0x09; 32]),
    )
    .expect("direct anchored");

    let direct_rep = primary
        .ingest_blocks([
            direct_at_horizon.clone(),
            direct_unanchored.clone(),
            direct_anchored.clone(),
        ])
        .expect("direct ingest");
    assert_eq!(direct_rep.ready, 1);
    assert_eq!(direct_rep.pending, 0);
    primary.flush_reactor().expect("flush primary");
    assert_eq!(
        primary
            .get(&Id::raw("docs", "good-anchored"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("AnchoredOK".to_string()))
    );
    assert!(primary.get(&Id::raw("docs", "stale-at")).unwrap().is_none());
    assert!(
        primary
            .get(&Id::raw("docs", "stale-unanchored"))
            .unwrap()
            .is_none()
    );
    let rej_after_direct = primary.authority().rejected_blocks().unwrap();
    assert_eq!(rej_after_direct.len(), 2);
    assert!(
        rej_after_direct
            .iter()
            .any(|b| b.cid == direct_at_horizon.cid)
    );
    assert!(
        rej_after_direct
            .iter()
            .any(|b| b.cid == direct_unanchored.cid)
    );

    // B. Create local tentative blocks + local-only draft + dormant row + parked PendingPool block
    //    + app KV + nonzero last_pulled_seq on uncompacted `lagging`, then run `SyncSession` with
    //    compacted `primary` -> stale branch on `lagging` quarantines on `primary` while valid
    //    post-horizon branch converges!
    clock_l.set_ms(1_050);
    lagging
        .put(
            &Id::raw("docs", "sync-stale-pre"),
            &Fields::new().set("title", "SyncStalePre"),
        )
        .expect("lag stale pre");
    let stale_pre_cid = lagging
        .sync()
        .frontier()
        .into_iter()
        .find(|&c| c != base_cid)
        .expect("stale pre cid");

    // Stale child rooted in `stale_pre_cid` at post-horizon HLC (1_250) quarantines on `primary`
    // because its pre-horizon parent `stale_pre_cid` was itself rejected/unanchored!
    clock_l.set_ms(1_250);
    lagging
        .put(
            &Id::raw("docs", "sync-stale-child"),
            &Fields::new().set("title", "SyncStaleChild"),
        )
        .expect("lag stale child");

    // Valid post-horizon branch created directly on `base_cid` (anchored on `primary`), ingested
    // onto `lagging` so both P2P branches flow across `SyncSession`.
    let anchored_sync_block = EventBlock::new(
        vec![base_cid],
        [(
            Id::raw("docs", "sync-anchored-post"),
            DocOp::Upsert(Fields::new().set("title", "SyncAnchored").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_280, 0),
        NodeId([0x04; 32]),
    )
    .expect("anchored sync block");
    lagging
        .sync()
        .load_blocks([anchored_sync_block.clone()])
        .expect("load anchored on lagging");

    drive_rbsr_sync(&mut primary, &mut lagging);
    assert_eq!(
        primary.reactor_status(),
        ReactorStatus {
            ready: 0,
            pending: 0
        }
    );
    assert_eq!(
        primary
            .get(&Id::raw("docs", "sync-anchored-post"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("SyncAnchored".to_string()))
    );
    assert!(
        primary
            .get(&Id::raw("docs", "sync-stale-pre"))
            .unwrap()
            .is_none()
    );
    assert!(
        primary
            .get(&Id::raw("docs", "sync-stale-child"))
            .unwrap()
            .is_none()
    );
    let rej_after_sync = primary.authority().rejected_blocks().unwrap();
    assert!(rej_after_sync.iter().any(|b| b.cid == stale_pre_cid));
    assert_eq!(rej_after_sync.len(), 4);

    // Add dormant tombstone, local-only doc, parked PendingPool block, _loam_authority app KV,
    // and non-zero last_pulled_seq on `lagging`, then execute `fast_forward_to_snapshot`.
    clock_l.set_ms(1_300);
    lagging
        .put(
            &Id::raw("docs", "dorm-old"),
            &Fields::new().set("title", "Dorm"),
        )
        .expect("put dorm");
    clock_l.set_ms(1_310);
    lagging
        .delete(&Id::raw("docs", "dorm-old"))
        .expect("del dorm");

    lagging
        .put(
            &Id::raw("local_notes", "n1"),
            &Fields::new().set("note", "KeepLocalNote"),
        )
        .expect("put local note");

    let parked = EventBlock::new(
        vec![Cid([0xFD; 32])],
        [(
            Id::raw("docs", "never-ready"),
            DocOp::Upsert(Fields::new().set("title", "Parked").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_320, 0),
        NodeId([0x05; 32]),
    )
    .expect("parked");
    lagging
        .ingest_blocks([parked])
        .expect("ingest parked block");
    assert_eq!(lagging.reactor_status().pending, 1);

    // Also include a local (`NodeId([0x02; 32])`) anchored post-horizon block that was already
    // pushed to the relay before fast-forward, to verify it is re-admitted on pull after reset.
    let lagging_anchored_post = EventBlock::new(
        vec![base_cid],
        [(
            Id::raw("docs", "lagging-anchored-post"),
            DocOp::Upsert(Fields::new().set("title", "ReAdmitted").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_350, 0),
        NodeId([0x02; 32]),
    )
    .expect("lagging anchored post");
    lagging
        .sync()
        .load_blocks([lagging_anchored_post.clone()])
        .expect("load lagging anchored post");

    lagging
        .authority()
        .apply_records(&[AuthorityRecord {
            key: "app/ui/theme".to_string(),
            version: 1,
            deleted: false,
            value: Some("\"dark\"".to_string()),
        }])
        .expect("apply app kv");
    lagging
        .authority()
        .apply_relay_blocks(&RelayPullResponse {
            blocks: Vec::new(),
            next_seq: 9,
            latest_relay_seq: 9,
            max_pruned_seq: 0,
            has_more: false,
        })
        .expect("set pulled seq 9");
    assert_eq!(lagging.authority().last_pulled_seq().unwrap(), 9);

    let ff = lagging
        .authority()
        .fast_forward_to_snapshot(&decoded_snap, snap_sha)
        .expect("fast forward");
    assert_eq!(ff.horizon_hlc, Hlc::new(1_100, 0));
    assert!(!ff.evicted_blocks.is_empty());
    assert_eq!(
        lagging.authority().rejected_blocks().unwrap(),
        ff.evicted_blocks
    );
    assert_eq!(
        lagging.reactor_status(),
        ReactorStatus {
            ready: 0,
            pending: 0
        }
    );
    assert_eq!(lagging.authority().last_pulled_seq().unwrap(), 0);
    assert_eq!(lagging.sync_root_hash().unwrap(), EMPTY_ROOT_HASH);
    assert_eq!(
        lagging
            .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r
                .get::<_, i64>(0))
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        lagging
            .sql_query_one("SELECT COUNT(*) FROM _loam_history_log", [], |r| r
                .get::<_, i64>(0))
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        lagging
            .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r
                .get::<_, i64>(0))
            .unwrap()
            .unwrap(),
        0
    );

    // Reopen with a lagging clock (< 1_100) and verify snapshot baseline, local-only data, app KV,
    // rejected log (via LoamReader), and post-horizon HLC monotonicity across reopen!
    drop(lagging);
    let reopened = LoamDb::open_with_config(
        &lagging_path,
        LoamConfig::new(NodeId([0x02; 32])).with_clock(Arc::new(ManualClock::new(500))),
    )
    .expect("reopen lagging");
    let mut reopened = reopened;
    assert_eq!(
        reopened
            .get(&Id::raw("docs", "base"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("Base".to_string()))
    );
    assert!(
        reopened
            .get(&Id::raw("docs", "sync-stale-pre"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        reopened
            .get(&Id::raw("local_notes", "n1"))
            .unwrap()
            .unwrap()
            .get("note"),
        Some(&Value::Text("KeepLocalNote".to_string()))
    );
    assert_eq!(
        reopened
            .authority()
            .consensus_get("app/ui/theme")
            .unwrap()
            .unwrap()
            .value
            .as_deref(),
        Some("\"dark\"")
    );
    let reader = reopened.open_reader().expect("open reader");
    assert_eq!(
        reader.authority().rejected_blocks().unwrap(),
        ff.evicted_blocks
    );
    drop(reader);

    reopened
        .put(
            &Id::raw("docs", "after-ff"),
            &Fields::new().set("title", "Fresh"),
        )
        .expect("fresh write after ff");
    assert!(
        reopened
            .meta(&Id::raw("docs", "after-ff"))
            .unwrap()
            .unwrap()
            .updated_hlc
            > Hlc::new(1_100, 0)
    );

    // Receiving an archived anchored post-horizon block back from the relay after
    // `fast_forward_to_snapshot` re-admits it cleanly, materializes it, and removes it from
    // `_loam_rejected_log`, whereas an archived stale pre-horizon block still deduplicates cleanly.
    let stale_evicted = ff
        .evicted_blocks
        .iter()
        .find(|b| b.cid == stale_pre_cid)
        .expect("stale evicted")
        .clone();
    let relay_back = RelayPullResponse {
        blocks: vec![
            RelayBlockEnvelope::from_event_block(&stale_evicted).unwrap(),
            RelayBlockEnvelope::from_event_block(&lagging_anchored_post).unwrap(),
        ],
        next_seq: 10,
        latest_relay_seq: 10,
        max_pruned_seq: 9,
        has_more: false,
    };
    let back_rep = reopened
        .authority()
        .apply_relay_blocks(&relay_back)
        .expect("re-admit relayed post-horizon block");
    assert_eq!(back_rep.applied, 1);
    assert_eq!(back_rep.pending, 0);
    assert_eq!(back_rep.duplicates, 1);
    assert_eq!(
        reopened
            .get(&Id::raw("docs", "lagging-anchored-post"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("ReAdmitted".to_string()))
    );
    let remaining_rejected: Vec<Cid> = reopened
        .authority()
        .rejected_blocks()
        .unwrap()
        .into_iter()
        .map(|b| b.cid)
        .collect();
    assert!(!remaining_rejected.contains(&lagging_anchored_post.cid));
    assert!(remaining_rejected.contains(&stale_pre_cid));
    assert_eq!(remaining_rejected.len(), ff.evicted_blocks.len() - 1);
}

#[test]
fn cold_start_from_snapshot_rejects_sha256_mismatch_atomically_without_mutation() {
    let mut db = LoamDb::open_in_memory(NodeId([0x01; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");

    let snap = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(1_000, 0),
        frontier: vec![Cid([0xAA; 32])],
        boundary_anchors: vec![Cid([0xBB; 32])],
        collections: Vec::new(),
    };
    let wrong_sha = [0xFF; 32];
    let err = db
        .authority()
        .cold_start_from_snapshot(&snap, wrong_sha)
        .expect_err("wrong sha256 must fail");
    assert!(matches!(err, LoamError::Authority(_)));

    assert!(db.authority().horizon().unwrap().is_none());
    assert!(db.authority().snapshot_meta().unwrap().is_none());
    assert!(db.sync().frontier().is_empty());

    let good_sha = snap.sha256().expect("sha");
    db.put(
        &Id::raw("items", "i1"),
        &Fields::new().set("title", "local"),
    )
    .expect("put local");
    let non_empty_err = db
        .authority()
        .cold_start_from_snapshot(&snap, good_sha)
        .expect_err("non-empty history must fail");
    assert!(matches!(non_empty_err, LoamError::Authority(_)));
    assert!(db.authority().horizon().unwrap().is_none());
}

#[test]
fn cold_start_from_snapshot_rejects_already_initialized_replica_without_history() {
    let mut db = LoamDb::open_in_memory(NodeId([0x01; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");

    let snap1 = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(500, 0),
        frontier: vec![Cid([0x01; 32])],
        boundary_anchors: Vec::new(),
        collections: Vec::new(),
    };
    let sha1 = snap1.sha256().expect("sha1");
    db.authority()
        .cold_start_from_snapshot(&snap1, sha1)
        .expect("initial cold start");

    // Second cold_start_from_snapshot with a newer horizon must be rejected atomically even
    // though `_loam_history_log` is still empty.
    let snap2 = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(1_000, 0),
        frontier: vec![Cid([0x02; 32])],
        boundary_anchors: Vec::new(),
        collections: Vec::new(),
    };
    let sha2 = snap2.sha256().expect("sha2");
    let err = db
        .authority()
        .cold_start_from_snapshot(&snap2, sha2)
        .expect_err("second cold start must fail");
    assert!(matches!(err, LoamError::Authority(_)));
    assert_eq!(
        db.authority().horizon().unwrap().unwrap().horizon_hlc,
        Hlc::new(500, 0)
    );
    assert_eq!(db.sync().frontier(), vec![Cid([0x01; 32])]);
}

#[test]
fn export_snapshot_reconstructs_exact_horizon_state_excluding_post_horizon_mutations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(1_000));
    let mut db = LoamDb::open_with_config(
        dir.path().join("reconstruct.sqlite"),
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");

    // Pre-horizon baseline: i1="KeepV1", i2="PreDeleteTarget", i3="TombstonedBefore".
    db.put(
        &Id::raw("items", "i1"),
        &Fields::new().set("title", "KeepV1"),
    )
    .expect("put i1");
    clock.set_ms(1_050);
    db.put(
        &Id::raw("items", "i2"),
        &Fields::new().set("title", "PreDeleteTarget"),
    )
    .expect("put i2");
    clock.set_ms(1_080);
    db.put(
        &Id::raw("items", "i3"),
        &Fields::new().set("title", "TombstonedBefore"),
    )
    .expect("put i3");
    clock.set_ms(1_100);
    db.delete(&Id::raw("items", "i3")).expect("del i3 pre");

    // Commit Stability Horizon at 1_100.
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_100, 0),
            sealed_hlc: Hlc::new(1_100, 0),
            sealed_seq: 0,
        })
        .expect("apply 1100");

    // Mutate locally post-horizon: overwrite i1, delete i2, insert i4.
    clock.set_ms(1_200);
    db.put(
        &Id::raw("items", "i1"),
        &Fields::new().set("title", "PostV2"),
    )
    .expect("overwrite i1 post");
    clock.set_ms(1_250);
    db.delete(&Id::raw("items", "i2")).expect("del i2 post");
    clock.set_ms(1_300);
    db.put(
        &Id::raw("items", "i4"),
        &Fields::new().set("title", "PostNew"),
    )
    .expect("put i4 post");

    // export_snapshot() at 1_100 must exclude all > 1_100 mutations AND keep pre-horizon i2!
    let snap = db.authority().export_snapshot().expect("export 1100");
    assert!(snap.validate().is_ok());
    assert_eq!(snap.collections.len(), 1);
    let docs = &snap.collections[0].documents;
    assert_eq!(docs.len(), 2);
    assert_eq!(docs[0].doc_id, "i1");
    assert_eq!(
        docs[0].fields["title"].value,
        Value::Text("KeepV1".to_string())
    );
    assert_eq!(docs[1].doc_id, "i2");
    assert_eq!(
        docs[1].fields["title"].value,
        Value::Text("PreDeleteTarget".to_string())
    );

    // Running `compact_to_horizon()` without a persisted snapshot while post-horizon
    // mutations are materialized makes reconstructing the pre-horizon baseline impossible.
    clock.set_ms(1_000);
    let mut db2 = LoamDb::open_with_config(
        dir.path().join("reconstruct2.sqlite"),
        LoamConfig::new(NodeId([0x02; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open2");
    db2.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("reg2");
    db2.put(&Id::raw("items", "a"), &Fields::new().set("title", "V1"))
        .expect("put a");
    db2.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_100, 0),
            sealed_hlc: Hlc::new(1_100, 0),
            sealed_seq: 0,
        })
        .expect("horizon 1100");
    clock.set_ms(1_200);
    db2.put(&Id::raw("items", "a"), &Fields::new().set("title", "V2"))
        .expect("put a post");
    db2.authority()
        .compact_to_horizon()
        .expect("compact without snapshot");
    let missing_hist_err = db2
        .authority()
        .export_snapshot()
        .expect_err("cannot export snapshot without base snapshot or pre-horizon history");
    assert!(matches!(missing_hist_err, LoamError::Authority(_)));
}

#[test]
fn fast_forward_to_snapshot_rejects_bad_sha256_or_older_horizon_atomically_without_mutation() {
    let mut db = LoamDb::open_in_memory(NodeId([0x01; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");
    db.put(
        &Id::raw("items", "local-item"),
        &Fields::new().set("title", "KeepMe"),
    )
    .expect("put local");
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(2_000, 0),
            sealed_hlc: Hlc::new(2_000, 0),
            sealed_seq: 0,
        })
        .expect("apply 2000");

    let newer_snap = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(2_500, 0),
        frontier: vec![Cid([0xAA; 32])],
        boundary_anchors: Vec::new(),
        collections: Vec::new(),
    };
    let wrong_sha_err = db
        .authority()
        .fast_forward_to_snapshot(&newer_snap, [0xFF; 32])
        .expect_err("bad sha256 must fail");
    assert!(matches!(wrong_sha_err, LoamError::Authority(_)));

    let older_snap = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(1_500, 0),
        frontier: vec![Cid([0xBB; 32])],
        boundary_anchors: Vec::new(),
        collections: Vec::new(),
    };
    let older_sha = older_snap.sha256().expect("older sha");
    let older_err = db
        .authority()
        .fast_forward_to_snapshot(&older_snap, older_sha)
        .expect_err("older horizon must fail");
    assert!(matches!(older_err, LoamError::Authority(_)));

    // Local state, horizon, and rejected log remain completely unmutated.
    assert_eq!(
        db.get(&Id::raw("items", "local-item"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::Text("KeepMe".to_string()))
    );
    assert_eq!(
        db.authority().horizon().unwrap().unwrap().horizon_hlc,
        Hlc::new(2_000, 0)
    );
    assert!(db.authority().rejected_blocks().unwrap().is_empty());
}

#[test]
fn export_snapshot_rejects_unmaterialized_pre_horizon_blocks() {
    let mut db = LoamDb::open_in_memory(NodeId([0x01; 32])).expect("open");
    db.register_collection(&docs_schema()).expect("register");

    let parked_pre = EventBlock::new(
        vec![Cid([0xDE; 32])],
        [(
            Id::raw("docs", "d1"),
            DocOp::Upsert(Fields::new().set("title", "Parked").into_map()),
        )]
        .into_iter()
        .collect(),
        Hlc::new(100, 0),
        NodeId([0x02; 32]),
    )
    .unwrap();
    db.ingest_blocks([parked_pre]).expect("ingest pre");

    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(200, 0),
            sealed_hlc: Hlc::new(200, 0),
            sealed_seq: 0,
        })
        .expect("apply horizon");

    assert!(matches!(
        db.authority().export_snapshot(),
        Err(LoamError::Authority(_))
    ));
}
