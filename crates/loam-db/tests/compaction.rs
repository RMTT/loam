use std::sync::Arc;

use loam_core::{
    BootstrapResponse, Cid, CollectionFilter, CoreError, DocOp, EncryptionContext, EventBlock,
    FieldType, Fields, Hlc, HorizonState, Id, LoamMap, ManualClock, MapKey, NodeId, PayloadCipher,
    SyncFilter, SyncMode, Value,
};
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb};
use tempfile::tempdir;

struct TestCipher;

impl PayloadCipher for TestCipher {
    fn encrypt_doc(
        &self,
        _ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(plaintext.to_vec())
    }

    fn decrypt_doc(
        &self,
        _ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(ciphertext.to_vec())
    }

    fn hash_map_path(
        &self,
        _collection: &str,
        _scope: Option<&str>,
        _doc_id: &str,
        _field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError> {
        let mut out = [0u8; 16];
        for (i, b) in path
            .iter()
            .flat_map(|k| format!("{k:?}").into_bytes())
            .enumerate()
        {
            out[i % 16] ^= b;
        }
        Ok(out)
    }
}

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

    let pre_horizon_frontier = db.sync().frontier();
    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_600, 0),
            sealed_hlc: Hlc::new(1_600, 0),
            sealed_seq: 0,
            horizon_frontier: pre_horizon_frontier,
        })
        .expect("apply horizon 1600");

    clock.set_ms(1_700);
    db.put(
        &Id::raw("docs", "post-doc"),
        &Fields::new().set("title", "PostHorizon"),
    )
    .expect("put post");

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

    let remaining_hist: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_history_log", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(remaining_hist, 2);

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
fn compact_to_horizon_in_partial_mode_skips_mst_nodes() {
    let clock = Arc::new(ManualClock::new(1_000));
    let filter = SyncFilter::partial(vec![CollectionFilter::whole("docs").unwrap()]).unwrap();
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([0x05; 32]))
            .with_clock(Arc::clone(&clock))
            .with_sync_mode(SyncMode::partial(filter).unwrap())
            .with_cipher(Arc::new(TestCipher)),
    )
    .expect("open partial");
    db.register_collection(&docs_schema()).expect("register");
    db.authority()
        .cold_start_from_bootstrap(&[BootstrapResponse {
            cut_seq: 0,
            cut_hlc: Hlc::ZERO,
            horizon_hlc: Hlc::ZERO,
            horizon_frontier: vec![],
            frontier: vec![],
            boundary_anchors: vec![],
            chunks: vec![],
            docs: vec![],
            next_cursor: None,
        }])
        .expect("bootstrap");

    db.put(&Id::raw("docs", "d1"), &Fields::new().set("title", "One"))
        .expect("put d1");
    clock.set_ms(2_000);
    db.put(&Id::raw("docs", "d2"), &Fields::new().set("title", "Two"))
        .expect("put d2");

    db.authority()
        .apply_horizon(HorizonState {
            horizon_hlc: Hlc::new(1_500, 0),
            sealed_hlc: Hlc::new(1_500, 0),
            sealed_seq: 0,
            horizon_frontier: vec![],
        })
        .expect("horizon");

    let report = db.authority().compact_to_horizon().expect("compact");
    assert_eq!(report.blocks_removed, 1);
    let mst_exists: i64 = db
        .sql_query_one(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_mst_nodes'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    if mst_exists > 0 {
        let count: i64 = db
            .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
            .unwrap()
            .unwrap();
        assert_eq!(count, 0);
    }
    assert!(db.get(&Id::raw("docs", "d1")).unwrap().is_some());
    assert!(db.get(&Id::raw("docs", "d2")).unwrap().is_some());
}
