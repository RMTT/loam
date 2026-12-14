use std::sync::Arc;

use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AuthorityRecord, Cid, DocOp, EventBlock,
    FieldType, Fields, Hlc, HorizonState, Id, LoamMap, ManualClock, MapKey, NodeId,
    RelayBlockEnvelope, RelayPullResponse, Value,
};
use loam_db::rusqlite::{Connection, params};
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};
use tempfile::tempdir;

fn docs_schema() -> CollectionSchema {
    CollectionSchema::new("docs")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
        .field(FieldDef::new("prefs", FieldType::Map, true))
}

#[test]
fn authority_handle_reader_sql_guard_pinning_and_leave() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("auth.sqlite");
    let clock = Arc::new(ManualClock::new(1_000));
    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&docs_schema()).expect("register");

    db.put(
        &Id::raw("docs", "d1"),
        &Fields::new().set("title", "Alpha").set("score", 10i64).set(
            "prefs",
            LoamMap::from([(MapKey::from("k"), Value::from(1i64))]),
        ),
    )
    .expect("put d1");

    // Pin authority_id and reject mismatch until leave().
    db.authority().pin_authority_id("auth-a").expect("pin a");
    db.authority()
        .pin_authority_id("auth-a")
        .expect("idempotent pin a");
    let mismatch = db
        .authority()
        .pin_authority_id("auth-b")
        .expect_err("mismatch must fail");
    assert!(matches!(mismatch, LoamError::Authority(_)));

    // Apply consensus KV records including tombstones and verify WAL LoamReader + json_extract.
    let recs = vec![
        AuthorityRecord::live("app/cfg", 2, r#"{"mode":"prod","limit":42}"#).expect("rec"),
        AuthorityRecord::live("app/old", 3, r#"{"flag":true}"#).expect("old"),
        AuthorityRecord::tombstone("app/old", 4).expect("tombstone"),
    ];
    db.authority().apply_records(&recs).expect("apply records");
    assert_eq!(db.authority().max_consensus_version().unwrap(), 4);

    let reader = db.open_reader().expect("open reader");
    assert_eq!(
        reader.authority().authority_id().unwrap().as_deref(),
        Some("auth-a")
    );
    assert_eq!(
        reader
            .authority()
            .consensus_get("app/cfg")
            .unwrap()
            .unwrap()
            .value
            .as_deref(),
        Some(r#"{"mode":"prod","limit":42}"#)
    );
    assert!(
        reader
            .authority()
            .consensus_get("app/old")
            .unwrap()
            .unwrap()
            .deleted
    );
    assert_eq!(
        reader
            .authority()
            .consensus_list(Some("app/"))
            .unwrap()
            .len(),
        2
    );

    let mode: Option<String> = reader
        .sql_query_one(
            "SELECT json_extract(value, '$.mode') FROM _loam_authority WHERE key = ?1 AND deleted = 0",
            params!["app/cfg"],
            |r| r.get(0),
        )
        .expect("json_extract");
    assert_eq!(mode.as_deref(), Some("prod"));

    // `_loam_authority` is write-protected against SqlGuard and CRUD APIs.
    for bad_sql in [
        "INSERT INTO _loam_authority (key, version, deleted, value) VALUES ('x', 1, 0, '1')",
        "UPDATE _loam_authority SET value = '2' WHERE key = 'app/cfg'",
        "DELETE FROM _loam_authority WHERE key = 'app/cfg'",
        "DROP TABLE _loam_authority",
        "ALTER TABLE _loam_authority ADD COLUMN extra TEXT",
    ] {
        let err = db
            .sql_exec(bad_sql, [])
            .expect_err("must reject write to _loam_authority");
        assert!(
            matches!(err, LoamError::InvalidQuery(_)),
            "got {err:?} for {bad_sql}"
        );
    }
    assert!(matches!(
        db.put(
            &Id::raw("_loam_authority", "x"),
            &Fields::new().set("version", 1i64)
        ),
        Err(LoamError::UnknownSchemaItem(_))
    ));

    // Persist `authority_last_pulled_seq` via apply_relay_blocks across close/reopen.
    let remote_block = EventBlock::new(
        vec![],
        [(
            Id::raw("docs", "d2"),
            DocOp::Upsert(
                Fields::new()
                    .set("title", "Beta")
                    .set("score", 20i64)
                    .into_map(),
            ),
        )]
        .into_iter()
        .collect(),
        Hlc::new(2_000, 0),
        NodeId([0x02; 32]),
    )
    .expect("remote block");
    let pull_resp = RelayPullResponse {
        blocks: vec![RelayBlockEnvelope::from_event_block(&remote_block).expect("env")],
        next_seq: 7,
        latest_relay_seq: 7,
        max_pruned_seq: 0,
        has_more: false,
    };
    let report = db
        .authority()
        .apply_relay_blocks(&pull_resp)
        .expect("apply relay blocks");
    assert_eq!(report.applied, 1);
    assert_eq!(db.authority().last_pulled_seq().unwrap(), 7);
    let join_req = db.authority().prepare_join().unwrap();
    assert_eq!(join_req.protocol_version, AUTHORITY_PROTOCOL_VERSION);
    assert_eq!(join_req.pulled_seq, 7);

    drop(reader);
    drop(db);

    let mut reopened = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("reopen");
    assert_eq!(reopened.authority().last_pulled_seq().unwrap(), 7);
    assert_eq!(
        reopened.authority().authority_id().unwrap().as_deref(),
        Some("auth-a")
    );

    // `leave()` clears `_loam_authority` and `_loam_meta` keys while preserving Present Tables.
    reopened.authority().leave().expect("leave");
    assert!(reopened.authority().authority_id().unwrap().is_none());
    assert_eq!(reopened.authority().last_pulled_seq().unwrap(), 0);
    assert!(
        reopened
            .authority()
            .consensus_list(None)
            .unwrap()
            .is_empty()
    );
    assert!(reopened.get(&Id::raw("docs", "d1")).unwrap().is_some());
    assert!(reopened.get(&Id::raw("docs", "d2")).unwrap().is_some());

    // Can pin a different authority_id after leave().
    reopened
        .authority()
        .pin_authority_id("auth-b")
        .expect("pin b after leave");
    assert_eq!(
        reopened.authority().authority_id().unwrap().as_deref(),
        Some("auth-b")
    );
}

#[test]
fn incremental_apply_horizon_updates_history_inline_deltas_maps_dormant_and_strict_row_stability() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("horizon.sqlite");
    let clock = Arc::new(ManualClock::new(1_000));
    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([0x11; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&docs_schema()).expect("register");

    // 1. Uniform row d_uniform at t=1000 (_loam_deltas IS NULL).
    db.put(
        &Id::raw("docs", "d_uniform"),
        &Fields::new().set("title", "Uniform").set("score", 1i64),
    )
    .expect("put uniform");

    // 2. Delta row d_delta at t=1100, dormant row d_dormant put at t=1120 & deleted at t=1150,
    //    then d_delta patched at t=1200 (scalar + LoamMap sub-key) so HLC stays monotonic.
    clock.set_ms(1_100);
    db.put(
        &Id::raw("docs", "d_delta"),
        &Fields::new().set("title", "Delta").set("score", 10i64).set(
            "prefs",
            LoamMap::from([(MapKey::from("a"), Value::from(1i64))]),
        ),
    )
    .expect("put delta");

    clock.set_ms(1_120);
    db.put(
        &Id::raw("docs", "d_dormant"),
        &Fields::new().set("title", "Gone").set("score", 5i64),
    )
    .expect("put dormant");
    clock.set_ms(1_150);
    db.delete(&Id::raw("docs", "d_dormant"))
        .expect("delete dormant");

    clock.set_ms(1_200);
    db.tx(|tx| {
        tx.patch(
            &Id::raw("docs", "d_delta"),
            Fields::new().set("score", 20i64).set(
                "prefs",
                LoamMap::from([(MapKey::from("a"), Value::from(2i64))]),
            ),
        )?;
        Ok(())
    })
    .expect("patch delta");

    // 4. Parked unmaterialized block in PendingPool at t=1050 (waiting on missing parent).
    let missing_parent = Cid([0xFE; 32]);
    let parked = EventBlock::new(
        vec![missing_parent],
        [(
            Id::raw("docs", "d_parked"),
            DocOp::Upsert(
                Fields::new()
                    .set("title", "Parked")
                    .set("score", 9i64)
                    .into_map(),
            ),
        )]
        .into_iter()
        .collect(),
        Hlc::new(1_050, 0),
        NodeId([0x22; 32]),
    )
    .expect("parked");
    db.ingest_blocks(vec![parked.clone()])
        .expect("ingest parked");

    // Advance horizon to 1150: d_uniform (1000) and d_dormant (1150) become stable; d_delta (1200)
    // remains tentative because its latest column patch is above 1150.
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_150, 0),
            sealed_hlc: Hlc::new(1_150, 0),
            sealed_seq: 0,
        })
        .expect("apply horizon 1150");

    assert!(
        db.meta(&Id::raw("docs", "d_uniform"))
            .unwrap()
            .unwrap()
            .is_stable
    );
    assert!(
        db.meta(&Id::raw("docs", "d_dormant"))
            .unwrap()
            .unwrap()
            .is_stable
    );
    assert!(
        !db.meta(&Id::raw("docs", "d_delta"))
            .unwrap()
            .unwrap()
            .is_stable
    );

    // Parked block at t=1050 also flipped to is_stable = 1 in _loam_history_log.
    let parked_stable: i64 = db
        .sql_query_one(
            "SELECT is_stable FROM _loam_history_log WHERE cid = ?1",
            params![parked.cid.0.as_slice()],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(parked_stable, 1);

    // Advance horizon to 1200 -> d_delta (including delta/map stamps) flips to is_stable = true.
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_200, 0),
            sealed_hlc: Hlc::new(1_200, 0),
            sealed_seq: 0,
        })
        .expect("apply horizon 1200");
    assert!(
        db.meta(&Id::raw("docs", "d_delta"))
            .unwrap()
            .unwrap()
            .is_stable
    );

    // Verify via `<collection>_meta` view as well.
    let view_stable: i64 = db
        .sql_query_one(
            "SELECT is_stable FROM docs_meta WHERE _id = 'd_delta'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(view_stable, 1);

    // A tentative single-column patch at t=1300 flips d_delta's row is_stable back to 0!
    clock.set_ms(1_300);
    db.patch(
        &Id::raw("docs", "d_delta"),
        Fields::new().set("score", 99i64),
    )
    .expect("tentative patch");
    assert!(
        !db.meta(&Id::raw("docs", "d_delta"))
            .unwrap()
            .unwrap()
            .is_stable
    );

    // `prepare_push()` exports only post-horizon blocks (the t=1300 block).
    let push_req = db.authority().prepare_push().unwrap().expect("some push");
    assert_eq!(push_req.blocks.len(), 1);
    assert_eq!(push_req.blocks[0].hlc_ts, Hlc::new(1_300, 0));

    // Applying `_loam/horizon` via `apply_records` advances stability to 1300 atomically as well.
    let h1300 = HorizonState {
        horizon_hlc: Hlc::new(1_300, 0),
        sealed_hlc: Hlc::new(1_300, 0),
        sealed_seq: 1,
    };
    db.authority()
        .apply_records(&[AuthorityRecord::live(
            AUTHORITY_HORIZON_KEY,
            10,
            serde_json::to_string(&h1300).unwrap(),
        )
        .unwrap()])
        .expect("apply horizon via records");
    assert!(
        db.meta(&Id::raw("docs", "d_delta"))
            .unwrap()
            .unwrap()
            .is_stable
    );

    // Reject horizon regression and `_loam/horizon` deletion cleanly without mutating state.
    let regressed = HorizonState {
        horizon_hlc: Hlc::new(1_200, 0),
        sealed_hlc: Hlc::new(1_200, 0),
        sealed_seq: 1,
    };
    assert!(matches!(
        db.authority().apply_horizon(regressed),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        db.authority().apply_records(&[
            AuthorityRecord::tombstone(AUTHORITY_HORIZON_KEY, 11).expect("tombstone")
        ]),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        db.authority().apply_records(&[AuthorityRecord::live(
            AUTHORITY_HORIZON_KEY,
            11,
            serde_json::to_string(&regressed).unwrap(),
        )
        .unwrap()]),
        Err(LoamError::Authority(_))
    ));
    assert_eq!(db.authority().horizon().unwrap(), Some(h1300));

    // Direct raw SQLite check that _loam_dormant_state.is_stable is 1.
    drop(db);
    let raw = Connection::open(&db_path).expect("raw check");
    let dormant_stable: i64 = raw
        .query_row(
            "SELECT is_stable FROM _loam_dormant_state WHERE doc_id = 'd_dormant'",
            [],
            |r| r.get(0),
        )
        .expect("dormant row");
    assert_eq!(dormant_stable, 1);
}

#[test]
fn hot_doc_stability_projection_batch_push_and_snapshot_record_guards() {
    use loam_core::{AUTHORITY_SNAPSHOT_KEY, SnapshotMeta};

    let clock = Arc::new(ManualClock::new(1_000));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&docs_schema()).expect("register");

    // 1. Hot doc has pre-horizon map key tombstone (h=1_050) AND post-horizon scalar edit (h=2_000).
    let mut m1 = LoamMap::new();
    m1.insert(MapKey::from("k"), Value::Integer(1));
    db.put(
        &Id::raw("docs", "hot"),
        &Fields::new()
            .set("title", "pre")
            .set("score", 10i64)
            .set("prefs", m1),
    )
    .expect("put hot");
    clock.set_ms(1_050);
    let mut remove_k = loam_core::MapDelta::default();
    remove_k
        .ops
        .insert(MapKey::from("k"), loam_core::MapOp::Remove);
    let patch_block = EventBlock::new(
        db.sync().frontier(),
        std::collections::BTreeMap::from([(
            Id::raw("docs", "hot"),
            DocOp::Patch {
                fields: std::collections::BTreeMap::new(),
                maps: std::collections::BTreeMap::from([("prefs".into(), remove_k)]),
            },
        )]),
        Hlc::new(1_050, 0),
        NodeId([0x02; 32]),
    )
    .unwrap();
    db.sync()
        .load_blocks([patch_block])
        .expect("load map remove");

    clock.set_ms(2_000);
    db.patch(&Id::raw("docs", "hot"), Fields::new().set("score", 99i64))
        .expect("post-horizon hot patch");

    // Also stage an unmaterialized block (missing parent) that must be excluded from prepare_push_batch.
    let unmaterialized = EventBlock::new(
        vec![Cid([0xFE; 32])],
        std::collections::BTreeMap::from([(
            Id::raw("docs", "parked"),
            DocOp::Upsert(Fields::new().set("title", "x").set("score", 1i64).into()),
        )]),
        Hlc::new(2_100, 0),
        NodeId([0x03; 32]),
    )
    .unwrap();
    db.ingest_blocks([unmaterialized.clone()])
        .expect("stage parked");

    // apply_horizon(1_200) must still promote hot doc's pre-horizon tombstone so compaction flattens it,
    // leaving `_loam_deltas IS NULL` after the post-horizon score edit's stability vs tombstone cleanup?
    // Wait: post-horizon score is tentative (`_loam_deltas` still holds field stability for tentative field),
    // but compact_to_horizon must succeed and pre-horizon map tombstone is pruned cleanly.
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_200, 0),
            sealed_hlc: Hlc::new(1_200, 0),
            sealed_seq: 0,
        })
        .expect("horizon 1200");
    let compact_rep = db.authority().compact_to_horizon().expect("compact");
    assert!(compact_rep.blocks_removed >= 2);

    // 2. prepare_push_batch paginates materialized blocks > after_hlc and excludes unmaterialized blocks.
    let batch1 = db
        .authority()
        .prepare_push_batch(None, 1, usize::MAX)
        .expect("batch1")
        .expect("has post-horizon block");
    assert_eq!(batch1.blocks.len(), 1);
    assert_ne!(batch1.blocks[0].cid, unmaterialized.cid);
    db.authority()
        .record_pushed_hlc(batch1.blocks[0].hlc_ts)
        .expect("record pushed");
    assert_eq!(
        db.authority().last_pushed_hlc().unwrap(),
        batch1.blocks[0].hlc_ts
    );
    assert!(
        db.authority()
            .prepare_push_batch(None, 10, usize::MAX)
            .unwrap()
            .is_none(),
        "unmaterialized parked block must not be pushed"
    );

    // 3. apply_records rejects `_loam/snapshot` deletion and horizon regression cleanly.
    assert!(matches!(
        db.authority()
            .apply_records(&[AuthorityRecord::tombstone(AUTHORITY_SNAPSHOT_KEY, 1).unwrap()]),
        Err(LoamError::Authority(_))
    ));
    let s200 = serde_json::to_string(&SnapshotMeta {
        horizon_hlc: Hlc::new(1_200, 0),
        snapshot_sha256: [0x11; 32],
    })
    .unwrap();
    db.authority()
        .apply_records(&[AuthorityRecord::live(AUTHORITY_SNAPSHOT_KEY, 5, s200).unwrap()])
        .expect("record snapshot v5");
    let s_old = serde_json::to_string(&SnapshotMeta {
        horizon_hlc: Hlc::new(1_000, 0),
        snapshot_sha256: [0x22; 32],
    })
    .unwrap();
    assert!(matches!(
        db.authority()
            .apply_records(&[AuthorityRecord::live(AUTHORITY_SNAPSHOT_KEY, 6, s_old).unwrap()]),
        Err(LoamError::Authority(_))
    ));
}
