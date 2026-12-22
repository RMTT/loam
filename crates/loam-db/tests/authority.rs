use std::sync::Arc;

use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AuthorityRecord, Cid, CoreError, DocOp,
    EncryptionContext, EventBlock, FieldType, Fields, Hlc, HorizonState, Id, LoamMap, ManualClock,
    MapKey, NodeId, PayloadCipher, RelayPullResponse, SlicedRelayBlock, Value,
    generate_random_nonce,
};
use loam_db::rusqlite::{Connection, params};
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};
use tempfile::tempdir;

struct TestCipher;

impl PayloadCipher for TestCipher {
    fn encrypt_doc(
        &self,
        _ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(plaintext.iter().map(|b| b ^ 0x5A).collect())
    }

    fn decrypt_doc(
        &self,
        _ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(ciphertext.iter().map(|b| b ^ 0x5A).collect())
    }

    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError> {
        let mut out = [0u8; 16];
        for (i, b) in collection
            .bytes()
            .chain(scope.unwrap_or("").bytes())
            .chain(doc_id.bytes())
            .chain(field_name.bytes())
            .chain(path.iter().flat_map(|k| format!("{k:?}").into_bytes()))
            .enumerate()
        {
            out[i % 16] ^= b.rotate_left((i % 7) as u32);
        }
        Ok(out)
    }
}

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
    let cipher = Arc::new(TestCipher) as Arc<dyn PayloadCipher>;
    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([0x01; 32]))
            .with_clock(Arc::clone(&clock))
            .with_cipher(Arc::clone(&cipher)),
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

    // Persist `authority_last_pulled_seq` via encrypted apply_relay_blocks across close/reopen.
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
    let block_nonce = generate_random_nonce();
    let (meta, ciphertexts) = remote_block
        .to_encrypted_parts(cipher.as_ref(), block_nonce)
        .expect("encrypt remote block");
    let pull_resp = RelayPullResponse {
        blocks: vec![SlicedRelayBlock {
            causal_seq: 7,
            projected_parents: meta.parents.clone(),
            meta,
            block_nonce,
            ciphertexts,
            merkle_proof: None,
            compacted_anchors: vec![],
        }],
        next_seq: 7,
        latest_causal_seq: 7,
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
        LoamConfig::new(NodeId([0x01; 32]))
            .with_clock(Arc::clone(&clock))
            .with_cipher(Arc::clone(&cipher)),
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
        LoamConfig::new(NodeId([0x11; 32]))
            .with_clock(Arc::clone(&clock))
            .with_cipher(Arc::new(TestCipher)),
    )
    .expect("open");
    db.register_collection(&docs_schema()).expect("register");

    db.put(
        &Id::raw("docs", "d_uniform"),
        &Fields::new().set("title", "Uniform").set("score", 1i64),
    )
    .expect("put uniform");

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

    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_150, 0),
            sealed_hlc: Hlc::new(1_150, 0),
            sealed_seq: 0,
            horizon_frontier: vec![],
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

    let parked_stable: i64 = db
        .sql_query_one(
            "SELECT is_stable FROM _loam_history_log WHERE cid = ?1",
            params![parked.cid.0.as_slice()],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(parked_stable, 1);

    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_200, 0),
            sealed_hlc: Hlc::new(1_200, 0),
            sealed_seq: 0,
            horizon_frontier: vec![],
        })
        .expect("apply horizon 1200");
    assert!(
        db.meta(&Id::raw("docs", "d_delta"))
            .unwrap()
            .unwrap()
            .is_stable
    );

    let view_stable: i64 = db
        .sql_query_one(
            "SELECT is_stable FROM docs_meta WHERE _id = 'd_delta'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(view_stable, 1);

    // Record pushed cursor at 1200 so only the tentative t=1300 block is emitted by prepare_push.
    db.authority()
        .record_pushed_hlc(Hlc::new(1_200, 0))
        .expect("record pushed");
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

    let push_req = db.authority().prepare_push().unwrap().expect("some push");
    assert_eq!(push_req.blocks.len(), 1);
    assert_eq!(push_req.blocks[0].meta.hlc_ts, Hlc::new(1_300, 0));

    let h1300 = HorizonState {
        horizon_hlc: Hlc::new(1_300, 0),
        sealed_hlc: Hlc::new(1_300, 0),
        sealed_seq: 1,
        horizon_frontier: vec![push_req.blocks[0].meta.cid],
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

    let regressed = HorizonState {
        horizon_hlc: Hlc::new(1_200, 0),
        sealed_hlc: Hlc::new(1_200, 0),
        sealed_seq: 1,
        horizon_frontier: vec![],
    };
    assert!(matches!(
        db.authority().apply_horizon(regressed.clone()),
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
fn hot_doc_stability_projection_and_batch_push_exclude_unmaterialized_blocks() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([0x01; 32]))
            .with_clock(Arc::clone(&clock))
            .with_cipher(Arc::new(TestCipher)),
    )
    .expect("open");
    db.register_collection(&docs_schema()).expect("register");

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

    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_200, 0),
            sealed_hlc: Hlc::new(1_200, 0),
            sealed_seq: 0,
            horizon_frontier: vec![],
        })
        .expect("horizon 1200");
    let compact_rep = db.authority().compact_to_horizon().expect("compact");
    assert!(compact_rep.blocks_removed >= 2);

    let batch1 = db
        .authority()
        .prepare_push_batch(Some(Hlc::new(1_200, 0)), 1, usize::MAX)
        .expect("batch1")
        .expect("has post-horizon block");
    assert_eq!(batch1.blocks.len(), 1);
    assert_ne!(batch1.blocks[0].meta.cid, unmaterialized.cid);
    db.authority()
        .record_pushed_hlc(batch1.blocks[0].meta.hlc_ts)
        .expect("record pushed");
    assert_eq!(
        db.authority().last_pushed_hlc().unwrap(),
        batch1.blocks[0].meta.hlc_ts
    );
    assert!(
        db.authority()
            .prepare_push_batch(None, 10, usize::MAX)
            .unwrap()
            .is_none(),
        "unmaterialized parked block must not be pushed"
    );
}
