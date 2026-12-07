use std::collections::BTreeMap;

use loam_core::{FieldType, Hlc, LwwStamp, NodeId, Value};
use loam_db::doc_state::{DocStamps, DocState, FieldStamp, FieldWinner, InlineMetaRow, PeerId};
use loam_db::{CollectionSchema, FieldDef};

#[derive(Default)]
struct TestPeers(Vec<NodeId>);

impl TestPeers {
    fn intern(&mut self, node: NodeId) -> Result<PeerId, loam_core::CoreError> {
        if let Some(pos) = self.0.iter().position(|n| *n == node) {
            return Ok(PeerId((pos + 1) as i64));
        }
        self.0.push(node);
        Ok(PeerId(self.0.len() as i64))
    }

    fn resolve(&self, id: PeerId) -> Result<NodeId, loam_core::CoreError> {
        let idx = usize::try_from(id.0 - 1).map_err(|_| {
            loam_core::CoreError::InvalidEncoding(format!("invalid peer_id {}", id.0))
        })?;
        self.0.get(idx).copied().ok_or_else(|| {
            loam_core::CoreError::InvalidEncoding(format!("unknown peer_id {}", id.0))
        })
    }
}

#[test]
fn fresh_live_doc_has_null_deltas_and_preserves_additive_unstamped_column() {
    let schema_v1 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));
    let schema_v2 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
        .field(FieldDef::new("tag", FieldType::Text, true));

    let peer_a = NodeId([0xAA; 32]);
    let peer_b = NodeId([0xBB; 32]);
    let stamp_100 = LwwStamp::new(Hlc::new(100, 0), peer_a);
    let stamp_90 = LwwStamp::new(Hlc::new(90, 0), peer_b);

    let mut peers = TestPeers::default();

    let mut stamps = DocStamps::default();
    stamps.apply_field_stamps(["title".to_owned(), "score".to_owned()], stamp_100, false);

    let row: InlineMetaRow = stamps
        .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
        .expect("encode v1");
    assert!(
        row.deltas.is_none(),
        "freshly created live doc must have NULL _loam_deltas"
    );

    // Decode under upgraded schema_v2: newly added `tag` column must be unstamped (None).
    let mut decoded = DocStamps::from_inline_meta(&row, &schema_v2, &mut |id| peers.resolve(id))
        .expect("decode under schema_v2");
    assert_eq!(
        decoded.fields.get("title"),
        Some(&FieldStamp {
            stamp: stamp_100,
            is_stable: false
        })
    );
    assert_eq!(
        decoded.fields.get("score"),
        Some(&FieldStamp {
            stamp: stamp_100,
            is_stable: false
        })
    );
    assert_eq!(
        decoded.fields.get("tag"),
        None,
        "column added via additive schema evolution must remain unstamped"
    );

    // Remote write to newly added `tag` at older hlc=90 must WIN over unstamped None.
    assert!(decoded.apply_field_stamps(["tag".to_owned()], stamp_90, false));
    assert_eq!(
        decoded.fields.get("tag"),
        Some(&FieldStamp {
            stamp: stamp_90,
            is_stable: false
        })
    );
}

#[test]
fn sparse_middle_column_omission_round_trips_losslessly() {
    let schema = CollectionSchema::new("sparse")
        .field(FieldDef::new("f0", FieldType::Text, false))
        .field(FieldDef::new("f1", FieldType::Text, true))
        .field(FieldDef::new("f2", FieldType::Integer, false))
        .field(FieldDef::new("f3", FieldType::Text, true));

    let peer_a = NodeId([1u8; 32]);
    let stamp_100 = LwwStamp::new(Hlc::new(100, 0), peer_a);
    let mut peers = TestPeers::default();

    // f1 in the middle was never stamped; f0, f2, f3 were stamped at 100.
    let mut stamps = DocStamps::default();
    stamps.apply_field_stamps(
        ["f0".to_owned(), "f2".to_owned(), "f3".to_owned()],
        stamp_100,
        false,
    );

    let row = stamps
        .to_inline_meta(&schema, &mut |n| peers.intern(n))
        .expect("encode");
    assert!(
        row.deltas.is_some(),
        "middle-column hole must encode unstamped mask in _loam_deltas"
    );

    let decoded =
        DocStamps::from_inline_meta(&row, &schema, &mut |id| peers.resolve(id)).expect("decode");
    assert_eq!(decoded, stamps);
    assert_eq!(decoded.fields.get("f1"), None);
}

#[test]
fn wide_table_single_column_patch_collapses_untouched_columns_into_one_delta_group() {
    let mut schema = CollectionSchema::new("wide");
    let mut all_names = Vec::new();
    for i in 0..20 {
        let name = format!("c{i:02}");
        schema = schema.field(FieldDef::new(name.clone(), FieldType::Integer, false));
        all_names.push(name);
    }

    let peer_a = NodeId([0x11; 32]);
    let stamp_create = LwwStamp::new(Hlc::new(1_000, 0), peer_a);
    let stamp_patch = LwwStamp::new(Hlc::new(2_500, 3), peer_a);
    let mut peers = TestPeers::default();

    let mut stamps = DocStamps::default();
    stamps.apply_field_stamps(all_names, stamp_create, false);
    stamps.apply_field_stamps(["c07".to_owned()], stamp_patch, false);

    let row = stamps
        .to_inline_meta(&schema, &mut |n| peers.intern(n))
        .expect("encode patched wide doc");
    assert_eq!(row.base_hlc, stamp_patch.hlc_ts);
    let delta_bytes = row.deltas.as_ref().expect("patched doc has deltas");
    // 19 untouched columns share one stamp group -> compact (< 20 bytes, not 19 * 10+ bytes).
    assert!(
        delta_bytes.len() <= 20,
        "expected stamp-grouped delta <= 20 B for 20-col single patch, got {} B",
        delta_bytes.len()
    );

    let decoded =
        DocStamps::from_inline_meta(&row, &schema, &mut |id| peers.resolve(id)).expect("decode");
    assert_eq!(decoded, stamps);
}

#[test]
fn revived_tombstone_watermark_keeps_doc_unstable_until_both_field_and_tombstone_ratified() {
    let schema = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));

    let peer_a = NodeId([0xA1; 32]);
    let peer_b = NodeId([0xB2; 32]);
    let stamp_create = LwwStamp::new(Hlc::new(100, 0), peer_a);
    let stamp_delete = LwwStamp::new(Hlc::new(150, 0), peer_b);
    let stamp_revive = LwwStamp::new(Hlc::new(200, 0), peer_a);
    let mut peers = TestPeers::default();

    // Create -> delete (tentative) -> revive field `score` (ratified) while create is also ratified.
    let mut dormant = DocState::default();
    dormant.apply_upsert(
        &BTreeMap::from([
            ("title".to_owned(), Value::Text("hello".to_owned())),
            ("score".to_owned(), Value::Integer(1)),
        ]),
        stamp_create,
        true,
    );
    dormant.apply_delete(stamp_delete, false);
    dormant.apply_upsert(
        &BTreeMap::from([("score".to_owned(), Value::Integer(2))]),
        stamp_revive,
        true,
    );

    let eval = dormant.evaluate(&schema);
    assert!(eval.is_live);
    assert!(
        !eval.is_stable,
        "tentative tombstone watermark must keep revived doc unstable"
    );

    let live_stamps = dormant.to_live_stamps(&schema);
    let row = live_stamps
        .to_inline_meta(&schema, &mut |n| peers.intern(n))
        .expect("encode revived");
    assert_eq!(row.flags & 1, 0, "inline is_stable bit must be 0");

    let decoded = DocStamps::from_inline_meta(&row, &schema, &mut |id| peers.resolve(id))
        .expect("decode revived");
    assert_eq!(decoded, live_stamps);
    assert!(!decoded.summary().is_stable);
    assert!(decoded.tombstone.is_some());

    // Once the tombstone is ratified too, doc flips to stable=1.
    let mut ratified = decoded;
    ratified.tombstone.as_mut().unwrap().is_stable = true;
    let row_stable = ratified
        .to_inline_meta(&schema, &mut |n| peers.intern(n))
        .expect("encode ratified");
    assert_eq!(
        row_stable.flags & 1,
        1,
        "inline is_stable bit must flip to 1"
    );
    let decoded_stable =
        DocStamps::from_inline_meta(&row_stable, &schema, &mut |id| peers.resolve(id))
            .expect("decode ratified");
    assert!(decoded_stable.summary().is_stable);
}

#[test]
fn rejects_reserved_loam_prefixed_field_names() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([1u8; 32])).expect("open");
    for bad_name in [
        "_loam_hlc",
        "_loam_peer",
        "_loam_flags",
        "_loam_deltas",
        "_loam_custom",
    ] {
        let schema = CollectionSchema::new("bad_cols").field(FieldDef::new(
            bad_name,
            FieldType::Text,
            false,
        ));
        assert!(
            matches!(
                db.register_collection(&schema),
                Err(loam_db::LoamError::InvalidSchema(_))
            ),
            "expected InvalidSchema for reserved field '{bad_name}'"
        );
    }
}

#[test]
fn replicated_table_inlines_loam_columns_and_local_only_omits_them() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([1u8; 32])).expect("open");

    let items_v1 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));
    db.register_collection(&items_v1).expect("register items");

    let drafts = CollectionSchema::new("drafts")
        .with_replicated(false)
        .field(FieldDef::new("body", FieldType::Text, false));
    db.register_collection(&drafts).expect("register drafts");

    let item_cols: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('items') ORDER BY cid ASC",
            [],
            |r| r.get(0),
        )
        .expect("pragma items");
    assert_eq!(
        item_cols,
        vec![
            "_id",
            "_loam_hlc",
            "_loam_peer",
            "_loam_flags",
            "_loam_deltas",
            "title",
            "score"
        ]
    );

    let draft_cols: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('drafts') ORDER BY cid ASC",
            [],
            |r| r.get(0),
        )
        .expect("pragma drafts");
    assert_eq!(draft_cols, vec!["_id", "body"]);

    // `_loam_peers` and `_loam_dormant_state` must exist.
    let tables: Vec<String> = db
        .sql_query(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
            [],
            |r| r.get(0),
        )
        .expect("sqlite_master");
    assert!(tables.iter().any(|t| t == "_loam_peers"));
    assert!(tables.iter().any(|t| t == "_loam_dormant_state"));

    // Additive schema evolution appends new column after domain fields, preserving `_loam_*` at 1..=4.
    let items_v2 = items_v1.field(FieldDef::new("tag", FieldType::Text, true));
    db.register_collection(&items_v2).expect("upgrade items");
    let upgraded_cols: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('items') ORDER BY cid ASC",
            [],
            |r| r.get(0),
        )
        .expect("pragma upgraded");
    assert_eq!(
        upgraded_cols,
        vec![
            "_id",
            "_loam_hlc",
            "_loam_peer",
            "_loam_flags",
            "_loam_deltas",
            "title",
            "score",
            "tag"
        ]
    );

    // `<collection>_meta WHERE _id = ?` must use PK/index search (no full table scan).
    let plan_details: Vec<String> = db
        .sql_query(
            "EXPLAIN QUERY PLAN SELECT _id, updated_hlc, updated_by, is_stable FROM items_meta WHERE _id = 'a1'",
            [],
            |r| r.get(3),
        )
        .expect("explain query plan");
    let joined = plan_details.join(" | ");
    assert!(
        joined.contains("SEARCH") && !joined.contains("SCAN"),
        "expected indexed SEARCH plan for items_meta WHERE _id = ?, got: {joined}"
    );
}

#[test]
fn opening_incompatible_storage_format_fails_fast() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Simulate a future/unknown storage_format_version in `_loam_meta`.
    let future_path = dir.path().join("future.db");
    {
        let conn = loam_db::rusqlite::Connection::open(&future_path).expect("raw sqlite");
        conn.execute_batch(
            "CREATE TABLE _loam_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);
             INSERT INTO _loam_meta (key, value) VALUES ('storage_format_version', X'00000063');",
        )
        .expect("create future");
    }
    let err = loam_db::LoamDb::open(&future_path, NodeId([1u8; 32]))
        .err()
        .expect("future db must fail fast");
    assert!(
        matches!(err, loam_db::LoamError::IncompatibleStorageFormat(_)),
        "expected IncompatibleStorageFormat, got {err:?}"
    );

    // Simulate a malformed (non-4-byte) storage_format_version in `_loam_meta`.
    let malformed_path = dir.path().join("malformed.db");
    {
        let conn = loam_db::rusqlite::Connection::open(&malformed_path).expect("raw sqlite");
        conn.execute_batch(
            "CREATE TABLE _loam_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);
             INSERT INTO _loam_meta (key, value) VALUES ('storage_format_version', X'0102');",
        )
        .expect("create malformed");
    }
    let err2 = loam_db::LoamDb::open(&malformed_path, NodeId([1u8; 32]))
        .err()
        .expect("malformed version must fail fast");
    assert!(
        matches!(err2, loam_db::LoamError::IncompatibleStorageFormat(_)),
        "expected IncompatibleStorageFormat, got {err2:?}"
    );
}

#[test]
fn local_lifecycle_uses_inline_meta_and_dormant_state_without_extra_selects() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("lifecycle.db");
    let clock = std::sync::Arc::new(loam_core::ManualClock::new(1_700_000_000_000));
    let node_id = NodeId([0x42; 32]);
    let config = loam_db::LoamConfig::new(node_id).with_clock(std::sync::Arc::clone(&clock));
    let mut db = loam_db::LoamDb::open_with_config(&path, config).expect("open");

    let schema = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
        .field(FieldDef::new("note", FieldType::Text, true));
    db.register_collection(&schema).expect("register");

    // 1. Create -> inline _loam_deltas IS NULL, 0 dormant rows, meta + view match.
    let id = db
        .create_raw(
            "items",
            &loam_core::Fields::new()
                .set("title", "alpha")
                .set("score", 10i64)
                .set("note", "first"),
        )
        .expect("create");

    let deltas: Option<Vec<u8>> = db
        .sql_query_one(
            "SELECT _loam_deltas FROM items WHERE _id = ?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .expect("select deltas")
        .expect("row exists");
    assert!(
        deltas.is_none(),
        "fresh create must leave _loam_deltas NULL"
    );

    let dormant_count: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r.get(0))
        .expect("dormant count")
        .unwrap();
    assert_eq!(dormant_count, 0);

    let meta_create = db.meta(&id).expect("meta").expect("live meta");
    assert!(meta_create.is_live);
    assert_eq!(meta_create.updated_by, node_id);
    assert!(!meta_create.is_stable);

    let reader = db.open_reader().expect("open reader");
    assert_eq!(reader.meta(&id).expect("reader meta"), Some(meta_create));

    // 2. Patch 1 field -> _loam_deltas populated, HLC advances.
    clock.advance_ms(50);
    db.patch(&id, loam_core::Fields::new().set("score", 25i64))
        .expect("patch");
    let deltas_after_patch: Option<Vec<u8>> = db
        .sql_query_one(
            "SELECT _loam_deltas FROM items WHERE _id = ?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .expect("select deltas")
        .expect("row exists");
    assert!(deltas_after_patch.is_some());
    let meta_patch = db.meta(&id).expect("meta").expect("live meta");
    assert!(meta_patch.updated_hlc > meta_create.updated_hlc);

    // 3. Delete -> moves pre-delete baseline into _loam_dormant_state; db.meta reports is_live=false.
    clock.advance_ms(50);
    db.delete(&id).expect("delete");
    assert!(db.get(&id).expect("get").is_none());

    let dormant_count: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r.get(0))
        .expect("dormant count")
        .unwrap();
    assert_eq!(dormant_count, 1);

    let meta_deleted = db.meta(&id).expect("meta").expect("dormant meta");
    assert!(!meta_deleted.is_live);
    assert!(meta_deleted.updated_hlc > meta_patch.updated_hlc);
    assert_eq!(
        reader.meta(&id).expect("reader dormant meta"),
        Some(meta_deleted)
    );

    // Confirm retained pre-delete values were captured in _loam_dormant_state.
    let dormant_blob: Vec<u8> = db
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE doc_id = ?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .expect("select dormant blob")
        .expect("dormant row");
    let dormant_state = DocState::from_bytes(&dormant_blob).expect("decode dormant");
    assert_eq!(
        dormant_state.fields.get("title").map(|w| &w.value),
        Some(&Value::Text("alpha".to_owned()))
    );
    assert_eq!(
        dormant_state.fields.get("score").map(|w| &w.value),
        Some(&Value::Integer(25))
    );
    assert!(dormant_state.tombstone.is_some());

    // 4. Re-insert previously deleted ID -> revives cleanly, removes from _loam_dormant_state.
    clock.advance_ms(50);
    db.put(
        &id,
        &loam_core::Fields::new()
            .set("title", "revived")
            .set("score", 99i64)
            .set("note", Option::<String>::None),
    )
    .expect("revive put");
    let dormant_after_revive: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r.get(0))
        .expect("dormant count")
        .unwrap();
    assert_eq!(dormant_after_revive, 0);
    let meta_revived = db.meta(&id).expect("meta").expect("revived meta");
    assert!(meta_revived.is_live);
    assert!(meta_revived.updated_hlc > meta_deleted.updated_hlc);

    // 5. Primary-key rename via raw SQL -> old ID moves to _loam_dormant_state, new ID is live.
    clock.advance_ms(50);
    let renamed_id = loam_core::Id::raw("items", "renamed-1");
    db.sql_exec(
        "UPDATE items SET _id = ?1 WHERE _id = ?2",
        loam_db::rusqlite::params![renamed_id.as_str(), id.as_str()],
    )
    .expect("rename _id");
    assert!(!db.meta(&id).expect("old meta").expect("exists").is_live);
    assert!(
        db.meta(&renamed_id)
            .expect("new meta")
            .expect("exists")
            .is_live
    );
    assert_eq!(
        db.get(&renamed_id)
            .expect("get renamed")
            .expect("doc")
            .data
            .get("title"),
        Some(&Value::Text("revived".to_owned()))
    );
}

#[test]
fn raw_sql_rejects_direct_mutation_of_internal_loam_columns() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([7u8; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");

    let id = db
        .create_raw("items", &loam_core::Fields::new().set("title", "safe"))
        .expect("create");
    let before_meta = db.meta(&id).expect("meta").expect("exists");

    let err_hlc = db.sql_exec(
        "UPDATE items SET _loam_hlc = X'0102030405060708090a' WHERE _id = ?1",
        [id.as_str()],
    );
    assert!(err_hlc.is_err(), "direct UPDATE of _loam_hlc must fail");

    let err_flags = db.sql_exec(
        "UPDATE items SET _loam_flags = 1 WHERE _id = ?1",
        [id.as_str()],
    );
    assert!(err_flags.is_err(), "direct UPDATE of _loam_flags must fail");

    assert_eq!(db.meta(&id).expect("meta"), Some(before_meta));
}

#[test]
fn zstd_history_log_preserves_event_blocks_cids_and_survives_vacuum_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("zstd_history.db");
    let node_id = NodeId([0x99; 32]);

    let (expected_root, expected_blocks) = {
        let mut db = loam_db::LoamDb::open(&path, node_id).expect("open");
        db.register_collection(
            &CollectionSchema::new("items")
                .field(FieldDef::new("title", FieldType::Text, false))
                .field(FieldDef::new("category", FieldType::Text, false))
                .field(FieldDef::new("score", FieldType::Integer, false)),
        )
        .expect("register");

        // Batched tx of 300 repetitive docs -> zstd (0x01) must compress ops_blob significantly.
        db.tx(|tx| {
            for i in 0..300i64 {
                tx.create_raw(
                    "items",
                    &loam_core::Fields::new()
                        .set("title", format!("item-title-repeating-prefix-{i}"))
                        .set("category", "work")
                        .set("score", i),
                )?;
            }
            Ok(())
        })
        .expect("batch create");

        // Tiny 1-field patch -> size guard must not bloat ops_blob.
        let sample_id: String = db
            .sql_query_one("SELECT _id FROM items LIMIT 1", [], |r| r.get(0))
            .expect("pick id")
            .unwrap();
        db.patch(
            &loam_core::Id::raw("items", sample_id),
            loam_core::Fields::new().set("score", 999i64),
        )
        .expect("tiny patch");

        // Verify `_loam_history_log` uses `peer_id` (no `node_id` column) and partial pending index.
        let hist_cols: Vec<String> = db
            .sql_query(
                "SELECT name FROM pragma_table_info('_loam_history_log') ORDER BY cid ASC",
                [],
                |r| r.get(0),
            )
            .expect("hist cols");
        assert!(hist_cols.iter().any(|c| c == "peer_id"));
        assert!(!hist_cols.iter().any(|c| c == "node_id"));

        let pending_sql: String = db
            .sql_query_one(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_loam_history_pending'",
                [],
                |r| r.get(0),
            )
            .expect("pending index sql")
            .expect("index exists");
        assert!(
            pending_sql.contains("WHERE is_materialized = 0"),
            "expected partial pending index, got: {pending_sql}"
        );

        let blobs: Vec<Vec<u8>> = db
            .sql_query(
                "SELECT ops_blob FROM _loam_history_log ORDER BY hlc_ts ASC",
                [],
                |r| r.get(0),
            )
            .expect("ops blobs");
        assert_eq!(blobs.len(), 2);
        assert_eq!(blobs[0][0], 1, "batched ops_blob should use zstd tag 0x01");
        assert_eq!(
            blobs[1][0], 0,
            "tiny 1-field patch ops_blob should stay raw (0x00) when zstd does not shrink it"
        );

        let blocks = db.export_blocks().expect("export");
        assert_eq!(blocks.len(), 2);
        let raw_batch_len = blocks[0].encode_ops_blob().expect("raw encode").len();
        assert!(
            blobs[0].len() * 2 < raw_batch_len,
            "expected >2x zstd compression on batched ops_blob: {} vs raw {}",
            blobs[0].len(),
            raw_batch_len
        );

        let root = db.sync_root_hash().expect("root");
        (root, blocks)
    };

    // Run SQLite VACUUM externally and reopen cold to prove VACUUM safety.
    {
        let conn = loam_db::rusqlite::Connection::open(&path).expect("raw sqlite");
        conn.execute_batch("VACUUM;").expect("vacuum");
    }

    let mut reopened = loam_db::LoamDb::open(&path, node_id).expect("reopen after vacuum");
    assert_eq!(reopened.sync_root_hash().expect("root"), expected_root);
    assert_eq!(reopened.rebuild_mst().expect("rebuild"), expected_root);
    assert_eq!(
        reopened.export_blocks().expect("export reopened"),
        expected_blocks
    );
}

#[test]
fn loam_config_applies_wal_synchronous_and_autocheckpoint_pragmas() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Default config: synchronous = NORMAL (1), wal_autocheckpoint = 4000.
    let default_path = dir.path().join("default_wal.db");
    let default_db = loam_db::LoamDb::open(&default_path, NodeId([1u8; 32])).expect("open default");
    let sync_mode: i64 = default_db
        .sql_query_one("SELECT synchronous FROM pragma_synchronous", [], |r| {
            r.get(0)
        })
        .expect("pragma sync")
        .unwrap();
    assert_eq!(sync_mode, 1, "default synchronous should be NORMAL (1)");
    assert_eq!(
        default_db.config().wal_autocheckpoint,
        loam_db::DEFAULT_WAL_AUTOCHECKPOINT
    );

    // Custom config: WalSynchronous::Full (2), wal_autocheckpoint = 0 (disabled) vs 5 pages.
    let no_ckpt_path = dir.path().join("no_ckpt.db");
    let cfg_no_ckpt = loam_db::LoamConfig::new(NodeId([2u8; 32]))
        .with_synchronous(loam_db::WalSynchronous::Full)
        .with_wal_autocheckpoint(0);
    let mut db_no_ckpt =
        loam_db::LoamDb::open_with_config(&no_ckpt_path, cfg_no_ckpt).expect("open custom");
    let custom_sync: i64 = db_no_ckpt
        .sql_query_one("SELECT synchronous FROM pragma_synchronous", [], |r| {
            r.get(0)
        })
        .expect("pragma sync")
        .unwrap();
    assert_eq!(custom_sync, 2, "custom synchronous should be FULL (2)");
    assert_eq!(db_no_ckpt.config().wal_autocheckpoint, 0);

    let schema =
        CollectionSchema::new("blobs").field(FieldDef::new("payload", FieldType::Text, false));
    db_no_ckpt.register_collection(&schema).expect("register");
    for i in 0..40 {
        db_no_ckpt
            .create_raw(
                "blobs",
                &loam_core::Fields::new().set("payload", format!("{i}-{}", "x".repeat(2_000))),
            )
            .expect("create");
    }
    let wal_no_ckpt = std::fs::metadata(format!("{}-wal", no_ckpt_path.display()))
        .expect("stat wal")
        .len();

    let small_ckpt_path = dir.path().join("small_ckpt.db");
    let cfg_small = loam_db::LoamConfig::new(NodeId([3u8; 32])).with_wal_autocheckpoint(5);
    let mut db_small =
        loam_db::LoamDb::open_with_config(&small_ckpt_path, cfg_small).expect("open small");
    db_small.register_collection(&schema).expect("register");
    for i in 0..40 {
        db_small
            .create_raw(
                "blobs",
                &loam_core::Fields::new().set("payload", format!("{i}-{}", "x".repeat(2_000))),
            )
            .expect("create");
    }
    let wal_small_ckpt = std::fs::metadata(format!("{}-wal", small_ckpt_path.display()))
        .expect("stat wal small")
        .len();
    assert!(
        wal_small_ckpt < wal_no_ckpt,
        "expected wal_autocheckpoint(5) to keep WAL smaller than disabled autocheckpoint: {wal_small_ckpt} vs {wal_no_ckpt}"
    );
}

#[test]
fn rollback_preserves_dormant_and_peer_cache_consistency() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([5u8; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");

    let id = db
        .create_raw("items", &loam_core::Fields::new().set("title", "keep-me"))
        .expect("create");

    // Aborted transaction deleting the doc must roll back cleanly.
    let aborted: Result<(), loam_db::LoamError> = db.tx(|tx| {
        tx.delete(&id)?;
        Err(loam_db::LoamError::Aborted("rollback delete".to_string()))
    });
    assert!(matches!(aborted, Err(loam_db::LoamError::Aborted(_))));

    assert!(db.get(&id).expect("get").is_some());
    assert!(db.meta(&id).expect("meta").expect("live").is_live);
    let dormant_n: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r.get(0))
        .expect("dormant count")
        .unwrap();
    assert_eq!(dormant_n, 0);

    // Subsequent fresh create and update continue working cleanly.
    let id2 = db
        .create_raw("items", &loam_core::Fields::new().set("title", "second"))
        .expect("create 2");
    assert!(db.meta(&id2).expect("meta 2").expect("live 2").is_live);
}

#[test]
fn batched_100k_rows_stays_under_1_6x_amplification_and_survives_vacuum_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let loam_path = dir.path().join("loam_100k.db");
    let plain_path = dir.path().join("plain_100k.db");
    let node_id = NodeId([0x77; 32]);

    const CATEGORIES: &[&str] = &["work", "personal", "ideas", "archive", "urgent", "reading"];
    const WORDS: &[&str] = &[
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliet", "kilo", "lima", "mango", "nectar", "olive", "quartz", "river", "solar", "timber",
        "vector",
    ];
    let total_rows = 100_000usize;
    let batch_size = 1_000usize;

    let expected_root = {
        let mut db = loam_db::LoamDb::open(&loam_path, node_id).expect("open loam");
        let schema = CollectionSchema::new("items")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("category", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false))
            .field(FieldDef::new("active", FieldType::Bool, false))
            .field(FieldDef::new("note", FieldType::Text, true))
            .index(loam_db::IndexDef::new(
                "idx_items_category",
                vec!["category"],
            ));
        db.register_collection(&schema).expect("register items");

        let mut inserted = 0usize;
        while inserted < total_rows {
            let end = (inserted + batch_size).min(total_rows);
            db.tx(|tx| {
                for i in inserted..end {
                    let w1 = WORDS[i % WORDS.len()];
                    let w2 = WORDS[(i * 7 + 3) % WORDS.len()];
                    let cat = CATEGORIES[i % CATEGORIES.len()];
                    let note = if i % 2 == 0 {
                        Some(format!("note-{i}-{w1}-{w2}"))
                    } else {
                        None
                    };
                    tx.create_raw(
                        "items",
                        &loam_core::Fields::new()
                            .set("title", format!("{w1}-{w2}-{i}"))
                            .set("category", cat)
                            .set("score", (i * 37 % 100_000) as i64)
                            .set("active", i % 4 != 0)
                            .set("note", note),
                    )?;
                }
                Ok(())
            })
            .expect("batch insert");
            inserted = end;
        }
        db.sync_root_hash().expect("root")
    };

    // Build equivalent plain SQLite baseline (same 100k rows + UUIDv7 _id + secondary index).
    {
        let plain = loam_db::rusqlite::Connection::open(&plain_path).expect("open plain");
        plain
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 CREATE TABLE items (
                     _id TEXT PRIMARY KEY NOT NULL,
                     title TEXT NOT NULL,
                     category TEXT NOT NULL,
                     score INTEGER NOT NULL,
                     active INTEGER NOT NULL,
                     note TEXT
                 ) STRICT;
                 CREATE INDEX idx_items_category ON items(category);",
            )
            .expect("plain ddl");
        let mut inserted = 0usize;
        while inserted < total_rows {
            let end = (inserted + batch_size).min(total_rows);
            plain.execute_batch("BEGIN IMMEDIATE;").expect("begin");
            {
                let mut stmt = plain
                    .prepare_cached(
                        "INSERT INTO items (_id, title, category, score, active, note)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .expect("prep");
                for i in inserted..end {
                    let w1 = WORDS[i % WORDS.len()];
                    let w2 = WORDS[(i * 7 + 3) % WORDS.len()];
                    let cat = CATEGORIES[i % CATEGORIES.len()];
                    let note = if i % 2 == 0 {
                        Some(format!("note-{i}-{w1}-{w2}"))
                    } else {
                        None
                    };
                    let id = loam_db::generate_uuid_v7(1_700_000_000_000 + i as u64);
                    stmt.execute(loam_db::rusqlite::params![
                        id,
                        format!("{w1}-{w2}-{i}"),
                        cat,
                        (i * 37 % 100_000) as i64,
                        i64::from(i % 4 != 0),
                        note,
                    ])
                    .expect("plain insert");
                }
            }
            plain.execute_batch("COMMIT;").expect("commit");
            inserted = end;
        }
        plain
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .expect("plain ckpt");
    }

    // Checkpoint Loam DB and compare dbstat sizes.
    let (loam_total_bytes, pending_idx_bytes) = {
        let raw = loam_db::rusqlite::Connection::open(&loam_path).expect("raw loam");
        raw.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .expect("loam ckpt");
        let total: i64 = raw
            .query_row("SELECT SUM(pgsize) FROM dbstat", [], |r| r.get(0))
            .expect("loam dbstat");
        let pending: i64 = raw
            .query_row(
                "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name = 'idx_loam_history_pending'",
                [],
                |r| r.get(0),
            )
            .expect("pending dbstat");
        (total, pending)
    };
    let plain_total_bytes: i64 = {
        let raw = loam_db::rusqlite::Connection::open(&plain_path).expect("raw plain");
        raw.query_row("SELECT SUM(pgsize) FROM dbstat", [], |r| r.get(0))
            .expect("plain dbstat")
    };

    let ratio = loam_total_bytes as f64 / plain_total_bytes as f64;
    eprintln!(
        "100k batched dbstat: loam={:.2} MiB, plain={:.2} MiB, ratio={ratio:.3}x, pending_idx={pending_idx_bytes} B",
        loam_total_bytes as f64 / (1024.0 * 1024.0),
        plain_total_bytes as f64 / (1024.0 * 1024.0),
    );
    assert!(
        ratio <= 1.60,
        "expected <= 1.60x total dbstat amplification vs plain SQLite, got {ratio:.3}x \
         (loam={loam_total_bytes} B, plain={plain_total_bytes} B)"
    );
    assert!(
        pending_idx_bytes <= 4096,
        "partial idx_loam_history_pending should stay <= 1 page (4096 B) in steady state, got {pending_idx_bytes} B"
    );

    // VACUUM + cold reopen + rebuild_mst integrity check at 100k scale.
    {
        let raw = loam_db::rusqlite::Connection::open(&loam_path).expect("raw loam vacuum");
        raw.execute_batch("VACUUM;").expect("vacuum");
    }
    let mut reopened = loam_db::LoamDb::open(&loam_path, node_id).expect("reopen 100k");
    assert_eq!(reopened.sync_root_hash().expect("root"), expected_root);
    assert_eq!(reopened.rebuild_mst().expect("rebuild"), expected_root);
    let count: i64 = reopened
        .sql_query_one("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .expect("count")
        .unwrap();
    assert_eq!(count, total_rows as i64);

    // Also measure single-row commit overhead on 1,000 individual 1-row transactions against a plain 1k baseline.
    let single_path = dir.path().join("loam_single_1k.db");
    let plain_single_path = dir.path().join("plain_single_1k.db");
    {
        let mut sdb = loam_db::LoamDb::open(&single_path, node_id).expect("open single");
        let schema = CollectionSchema::new("items")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("category", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false))
            .field(FieldDef::new("active", FieldType::Bool, false))
            .field(FieldDef::new("note", FieldType::Text, true))
            .index(loam_db::IndexDef::new(
                "idx_items_category",
                vec!["category"],
            ));
        sdb.register_collection(&schema).expect("register");
        for i in 0..1_000usize {
            let w1 = WORDS[i % WORDS.len()];
            let w2 = WORDS[(i * 7 + 3) % WORDS.len()];
            sdb.create_raw(
                "items",
                &loam_core::Fields::new()
                    .set("title", format!("{w1}-{w2}-{i}"))
                    .set("category", CATEGORIES[i % CATEGORIES.len()])
                    .set("score", i as i64)
                    .set("active", i % 4 != 0)
                    .set("note", (i % 2 == 0).then(|| format!("note-{i}"))),
            )
            .expect("single create");
        }
    }
    {
        let plain = loam_db::rusqlite::Connection::open(&plain_single_path).expect("open plain 1k");
        plain
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 CREATE TABLE items (
                     _id TEXT PRIMARY KEY NOT NULL,
                     title TEXT NOT NULL,
                     category TEXT NOT NULL,
                     score INTEGER NOT NULL,
                     active INTEGER NOT NULL,
                     note TEXT
                 ) STRICT;
                 CREATE INDEX idx_items_category ON items(category);",
            )
            .expect("plain 1k ddl");
        for i in 0..1_000usize {
            let w1 = WORDS[i % WORDS.len()];
            let w2 = WORDS[(i * 7 + 3) % WORDS.len()];
            plain
                .execute(
                    "INSERT INTO items (_id, title, category, score, active, note)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    loam_db::rusqlite::params![
                        loam_db::generate_uuid_v7(1_700_000_000_000 + i as u64),
                        format!("{w1}-{w2}-{i}"),
                        CATEGORIES[i % CATEGORIES.len()],
                        i as i64,
                        i64::from(i % 4 != 0),
                        (i % 2 == 0).then(|| format!("note-{i}")),
                    ],
                )
                .expect("plain 1k insert");
        }
        plain
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .expect("plain 1k ckpt");
    }
    let single_bytes: i64 = {
        let raw = loam_db::rusqlite::Connection::open(&single_path).expect("raw single");
        raw.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .expect("single ckpt");
        raw.query_row("SELECT SUM(pgsize) FROM dbstat", [], |r| r.get(0))
            .expect("single dbstat")
    };
    let plain_single_bytes: i64 = {
        let raw = loam_db::rusqlite::Connection::open(&plain_single_path).expect("raw plain 1k");
        raw.query_row("SELECT SUM(pgsize) FROM dbstat", [], |r| r.get(0))
            .expect("plain 1k dbstat")
    };
    eprintln!(
        "1k single-row tx dbstat: loam={:.2} KiB, plain={:.2} KiB, ratio={:.2}x",
        single_bytes as f64 / 1024.0,
        plain_single_bytes as f64 / 1024.0,
        single_bytes as f64 / plain_single_bytes as f64,
    );
}

#[test]
fn review_regressions_sql_loam_meta_guard_savepoints_and_doc_stamps_validation() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([0x33; 32])).expect("open");
    let schema =
        CollectionSchema::new("items").field(FieldDef::new("title", FieldType::Text, false));
    db.register_collection(&schema).expect("register");

    let id = db
        .create_raw("items", &loam_core::Fields::new().set("title", "orig"))
        .expect("create");

    // 0-row UPDATE, idempotent NULL update, and explicit-default INSERT targeting `_loam_*` must all fail.
    assert!(
        db.sql_exec("UPDATE items SET _loam_flags = 1 WHERE 0", [])
            .is_err()
    );
    assert!(
        db.sql_exec(
            "UPDATE items SET \"_loam_deltas\" = NULL WHERE _id = ?1",
            [id.as_str()],
        )
        .is_err()
    );
    assert!(
        db.sql_exec(
            "INSERT INTO items (_id, _loam_hlc, title) VALUES ('bad', X'00000000000000000000', 'x')",
            [],
        )
        .is_err()
    );

    // String literal mentioning '_loam_hlc' as a value (not an identifier) must STILL succeed!
    db.sql_exec(
        "UPDATE items SET title = '_loam_hlc' WHERE _id = ?1",
        [id.as_str()],
    )
    .expect("string literal '_loam_hlc' is allowed");

    // Savepoint catching an error must not poison the outer transaction.
    db.tx(|tx| {
        let sp_res: Result<(), loam_db::LoamError> = tx.savepoint(|sp| {
            sp.sql_exec("UPDATE items SET _loam_flags = 1 WHERE 0", [])?;
            Ok(())
        });
        assert!(sp_res.is_err());
        tx.patch(&id, loam_core::Fields::new().set("title", "after-sp"))?;
        Ok(())
    })
    .expect("outer tx succeeds after failed savepoint");
    assert_eq!(
        db.get(&id).expect("get").expect("exists").data.get("title"),
        Some(&Value::Text("after-sp".to_owned()))
    );

    // Empty DocStamps and unknown schema fields in DocStamps.fields must return Err.
    let mut peers = TestPeers::default();
    assert!(
        DocStamps::default()
            .to_inline_meta(&schema, &mut |n| peers.intern(n))
            .is_err()
    );
    let mut unknown = DocStamps::default();
    unknown.apply_field_stamps(
        ["not_in_schema".to_owned()],
        LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
        false,
    );
    assert!(
        unknown
            .to_inline_meta(&schema, &mut |n| peers.intern(n))
            .is_err()
    );

    // Incompatible DB rejection must NOT flip journal_mode to WAL before failing.
    let dir = tempfile::tempdir().expect("tempdir");
    let bad_ver_path = dir.path().join("bad_ver_no_wal.db");
    {
        let raw = loam_db::rusqlite::Connection::open(&bad_ver_path).expect("raw");
        raw.execute_batch(
            "CREATE TABLE _loam_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);
             INSERT INTO _loam_meta (key, value) VALUES ('storage_format_version', X'00000063');",
        )
        .expect("create incompatible db");
    }
    assert!(matches!(
        loam_db::LoamDb::open(&bad_ver_path, NodeId([1u8; 32])),
        Err(loam_db::LoamError::IncompatibleStorageFormat(_))
    ));
    assert!(
        !std::path::Path::new(&format!("{}-wal", bad_ver_path.display())).exists(),
        "failed incompatible open must not create a WAL file"
    );

    // `wal_autocheckpoint(u32::MAX)` must clamp cleanly without error.
    let clamp_path = dir.path().join("clamp_ckpt.db");
    let clamped = loam_db::LoamDb::open_with_config(
        &clamp_path,
        loam_db::LoamConfig::new(NodeId([1u8; 32])).with_wal_autocheckpoint(u32::MAX),
    )
    .expect("clamped wal_autocheckpoint opens cleanly");
    assert_eq!(clamped.config().wal_autocheckpoint, u32::MAX);
}

#[test]
fn review_regressions_clause_aware_sql_guard_and_end_to_end_additive_unstamped() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([0x55; 32])).expect("open");
    let schema_v1 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));
    db.register_collection(&schema_v1).expect("register v1");

    let id1 = db
        .create_raw(
            "items",
            &loam_core::Fields::new()
                .set("title", "pre-upgrade")
                .set("score", 10i64),
        )
        .expect("create v1");

    // 1. Positional INSERT/REPLACE without column list (on replicated tables), multi-column UPDATE SET,
    // ON CONFLICT SET, and SQLite 3.35+ chained ON CONFLICT SET targeting `_loam_*` must all fail pre-execution.
    assert!(
        db.sql_exec(
            "INSERT INTO items VALUES ('p1', X'00000000000000000000', 0, 0, NULL, 'bad', 1)",
            [],
        )
        .is_err()
    );
    assert!(
        db.sql_exec(
            "UPDATE items SET (title, _loam_deltas) = ('x', NULL) WHERE _id = ?1",
            [id1.as_str()],
        )
        .is_err()
    );
    assert!(
        db.sql_exec(
            "INSERT INTO items (_id, title, score) VALUES (?1, 'dup', 2) \
             ON CONFLICT(_id) DO UPDATE SET _loam_hlc = X'00000000000000000000'",
            [id1.as_str()],
        )
        .is_err()
    );
    assert!(
        db.sql_exec(
            "INSERT INTO items (_id, title, score) VALUES (?1, 'dup', 2) \
             ON CONFLICT(_id) DO UPDATE SET title = 'ok' \
             ON CONFLICT(_id) DO UPDATE SET _loam_deltas = NULL",
            [id1.as_str()],
        )
        .is_err()
    );

    // 1b. Positional INSERT on a `replicated = false` collection (no `_loam_*` columns) MUST succeed.
    let drafts = CollectionSchema::new("drafts")
        .with_replicated(false)
        .field(FieldDef::new("body", FieldType::Text, false));
    db.register_collection(&drafts).expect("register drafts");
    db.sql_exec("INSERT INTO drafts VALUES ('d1', 'local-positional')", [])
        .expect("positional INSERT on local-only table must succeed");
    assert_eq!(
        db.get(&loam_core::Id::raw("drafts", "d1"))
            .expect("get draft")
            .expect("draft exists")
            .data
            .get("body"),
        Some(&Value::Text("local-positional".to_owned()))
    );

    // 2. Named bind param `:_loam_hlc` and read-only `_loam_flags` in WHERE predicate MUST be allowed.
    db.sql_exec(
        "UPDATE items SET title = :_loam_hlc WHERE _id = :id",
        loam_db::rusqlite::named_params! { ":_loam_hlc": "renamed-via-param", ":id": id1.as_str() },
    )
    .expect("named param :_loam_hlc must be allowed");
    assert_eq!(
        db.get(&id1)
            .expect("get")
            .expect("exists")
            .data
            .get("title"),
        Some(&Value::Text("renamed-via-param".to_owned()))
    );

    let id_del = db
        .create_raw(
            "items",
            &loam_core::Fields::new()
                .set("title", "delete-via-where")
                .set("score", 20i64),
        )
        .expect("create del");
    db.sql_exec(
        "DELETE FROM items WHERE _id = ?1 AND (_loam_flags & 1) = 0",
        [id_del.as_str()],
    )
    .expect("read-only _loam_flags in WHERE predicate must be allowed");
    assert!(db.get(&id_del).expect("get del").is_none());

    // 3. End-to-end LoamDb additive schema upgrade preserves stable `collection_id` and unstamped `None` for newly added column.
    let col_id_before: i64 = db
        .sql_query_one(
            "SELECT collection_id FROM _loam_collections WHERE collection = 'items'",
            [],
            |r| r.get(0),
        )
        .expect("select collection_id before")
        .expect("items registered");
    let schema_v2 = schema_v1.field(FieldDef::new("tag", FieldType::Text, true));
    db.register_collection(&schema_v2).expect("upgrade v2");
    let col_id_after: i64 = db
        .sql_query_one(
            "SELECT collection_id FROM _loam_collections WHERE collection = 'items'",
            [],
            |r| r.get(0),
        )
        .expect("select collection_id after")
        .expect("items registered");
    assert_eq!(
        col_id_before, col_id_after,
        "additive schema evolution must preserve stable collection_id"
    );

    // Patch existing `score` on pre-upgrade row `id1` — `tag` was never written and must stay unstamped.
    db.patch(&id1, loam_core::Fields::new().set("score", 42i64))
        .expect("patch pre-upgrade row");
    let flags: i64 = db
        .sql_query_one(
            "SELECT _loam_flags FROM items WHERE _id = ?1",
            [id1.as_str()],
            |r| r.get(0),
        )
        .expect("select flags")
        .expect("row");
    let (base_field_count, _) = InlineMetaRow::unpack_flags(flags).expect("unpack flags");
    assert_eq!(
        base_field_count, 2,
        "patching pre-upgrade row must leave newly added 3rd column (`tag`) unstamped"
    );

    // Deleting `id1` moves it to `_loam_dormant_state` with stamps ONLY for `title` and `score` (not `tag`).
    db.delete(&id1).expect("delete pre-upgrade row");
    let dormant_blob: Vec<u8> = db
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE doc_id = ?1",
            [id1.as_str()],
            |r| r.get(0),
        )
        .expect("select dormant")
        .expect("dormant row");
    let dormant = DocState::from_bytes(&dormant_blob).expect("decode dormant");
    assert!(dormant.fields.contains_key("title"));
    assert!(dormant.fields.contains_key("score"));
    assert!(
        !dormant.fields.contains_key("tag"),
        "newly added column `tag` must remain unstamped in dormant state too"
    );
}

#[test]
fn sql_exec_rejects_loam_meta_mutation_after_is_distinct_from() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([0x71; 32])).expect("open");
    let schema = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));
    db.register_collection(&schema).expect("register");

    let id = db
        .create_raw(
            "items",
            &loam_core::Fields::new()
                .set("title", "distinct-test")
                .set("score", 5i64),
        )
        .expect("create");

    // `IS [NOT] DISTINCT FROM` in an UPDATE SET RHS must NOT terminate SET clause scanning at `FROM`.
    for bad_sql in [
        "UPDATE items SET score = 1 IS DISTINCT FROM 2, _loam_deltas = NULL WHERE _id = ?1",
        "UPDATE items SET score = 1 IS NOT DISTINCT FROM 2, _loam_flags = 1 WHERE _id = ?1",
        "UPDATE items SET score = 1 IS /* comment */ DISTINCT FROM 2, _loam_peer = 99 WHERE 0 AND _id = ?1",
    ] {
        let err = db.sql_exec(bad_sql, [id.as_str()]).expect_err(&format!(
            "must reject _loam_* write after IS DISTINCT FROM: {bad_sql}"
        ));
        assert!(
            matches!(err, loam_db::LoamError::InvalidQuery(_)),
            "expected InvalidQuery for {bad_sql}, got {err:?}"
        );
    }

    // Legitimate `IS [NOT] DISTINCT FROM` UPDATE without touching `_loam_*` columns still succeeds.
    db.sql_exec(
        "UPDATE items SET score = (score IS DISTINCT FROM 5) + 10 WHERE _id = ?1",
        [id.as_str()],
    )
    .expect("valid IS DISTINCT FROM expression in UPDATE SET must succeed");
    let doc = db.get(&id).expect("get").expect("present");
    assert_eq!(doc.data.get("score"), Some(&Value::Integer(10)));

    // CTEs whose names collide with DML verbs (like `replace`, `update`, `delete`) must NOT bypass
    // column-list, positional-INSERT, or UPDATE SET checks on the main statement.
    for bad_cte_sql in [
        "WITH replace AS (SELECT 1) INSERT INTO items (_id, _loam_hlc, title, score) VALUES ('cte1', X'00000000000000000000', 'a', 1)",
        "WITH replace AS (SELECT 1) INSERT INTO items VALUES ('cte2', X'00000000000000000000', 0, 0, NULL, 'a', 1)",
        "WITH RECURSIVE update(x) AS MATERIALIZED (SELECT 1), delete AS NOT MATERIALIZED (SELECT 2) UPDATE items SET _loam_flags = 1 WHERE _id = ?1",
    ] {
        let err = if bad_cte_sql.contains("?1") {
            db.sql_exec(bad_cte_sql, [id.as_str()])
        } else {
            db.sql_exec(bad_cte_sql, [])
        }
        .expect_err(&format!(
            "must reject _loam_* write after WITH CTE: {bad_cte_sql}"
        ));
        assert!(
            matches!(err, loam_db::LoamError::InvalidQuery(_)),
            "expected InvalidQuery for {bad_cte_sql}, got {err:?}"
        );
    }

    // Legitimate `WITH replace AS (...) INSERT ...` targeting only domain columns still succeeds.
    db.sql_exec(
        "WITH replace AS (SELECT 'cte-ok' AS t, 77 AS s) INSERT INTO items (_id, title, score) SELECT 'cte-row-1', t, s FROM replace",
        [],
    )
    .expect("valid WITH replace AS (...) INSERT into domain columns must succeed");
    let cte_doc = db
        .get(&loam_core::Id::raw("items", "cte-row-1"))
        .expect("get cte doc")
        .expect("cte doc present");
    assert_eq!(cte_doc.data.get("score"), Some(&Value::Integer(77)));
}

#[test]
fn incomplete_not_null_doc_state_evaluates_dormant_and_round_trips_dormant_table() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("incomplete_dormant.db");
    let writer_node = NodeId([0x72; 32]);
    let mut db = loam_db::LoamDb::open(&db_path, writer_node).expect("open");
    let schema = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
        .field(FieldDef::new("note", FieldType::Text, true));
    db.register_collection(&schema).expect("register");

    // Partial remote-like DocState containing only `title` (missing NOT NULL `score`).
    let stamp1 = LwwStamp::new(Hlc::new(10_000, 0), writer_node);
    let mut partial = DocState::default();
    let mut fields1 = BTreeMap::new();
    fields1.insert("title".to_string(), Value::Text("partial-only".to_string()));
    partial.apply_upsert(&fields1, stamp1, false);

    let summary = partial.evaluate(&schema);
    assert!(
        !summary.is_live,
        "missing NOT NULL `score` must keep Document dormant (is_live = false)"
    );
    assert!(
        partial.tombstone.is_none(),
        "incomplete NOT NULL Document is not tombstoned"
    );
    assert_eq!(summary.updated_hlc, stamp1.hlc_ts);
    assert_eq!(summary.updated_by, writer_node);

    // Round-trip the serialized incomplete DocState through `_loam_dormant_state` and verify `db.meta`.
    let col_id: i64 = db
        .sql_query_one(
            "SELECT collection_id FROM _loam_collections WHERE collection = 'items'",
            [],
            |r| r.get(0),
        )
        .expect("col_id query")
        .expect("col_id");
    let doc_id = "incomplete-doc-1";
    let state_bytes = partial.to_bytes().expect("encode partial DocState");
    {
        let raw = loam_db::rusqlite::Connection::open(&db_path).expect("raw open");
        raw.execute(
            "INSERT OR IGNORE INTO _loam_peers (node_id) VALUES (?1)",
            [writer_node.0.as_slice()],
        )
        .expect("insert peer");
        let peer_id: i64 = raw
            .query_row(
                "SELECT peer_id FROM _loam_peers WHERE node_id = ?1",
                [writer_node.0.as_slice()],
                |r| r.get(0),
            )
            .expect("peer_id");
        raw.execute(
            "INSERT INTO _loam_dormant_state
             (collection_id, doc_id, updated_hlc, updated_peer_id, is_stable, state_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            loam_db::rusqlite::params![
                col_id,
                doc_id,
                summary.updated_hlc.to_bytes().as_slice(),
                peer_id,
                i64::from(summary.is_stable),
                state_bytes.as_slice(),
            ],
        )
        .expect("insert dormant incomplete state");
    }

    // Reopen so `has_dormant` reflects the stored incomplete row, and verify `meta()` + `DocState` decode.
    drop(db);
    let reopened = loam_db::LoamDb::open(&db_path, writer_node).expect("reopen");
    let id = loam_core::Id::raw("items", doc_id);
    assert!(
        reopened.get(&id).expect("get").is_none(),
        "incomplete NOT NULL Document must not appear in Present Table"
    );
    let meta = reopened
        .meta(&id)
        .expect("meta")
        .expect("dormant meta present");
    assert!(!meta.is_live);
    assert!(!meta.is_stable);
    assert_eq!(meta.updated_hlc, stamp1.hlc_ts);
    assert_eq!(meta.updated_by, writer_node);

    let stored_blob: Vec<u8> = reopened
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE collection_id = ?1 AND doc_id = ?2",
            loam_db::rusqlite::params![col_id, doc_id],
            |r| r.get(0),
        )
        .expect("query state_blob")
        .expect("state_blob");
    let mut decoded = DocState::from_bytes(&stored_blob).expect("decode dormant partial state");
    assert_eq!(decoded, partial);

    // Completing the missing NOT NULL `score` flips `evaluate` to `is_live = true`.
    let stamp2 = LwwStamp::new(Hlc::new(11_000, 0), writer_node);
    let mut fields2 = BTreeMap::new();
    fields2.insert("score".to_string(), Value::Integer(99));
    decoded.apply_upsert(&fields2, stamp2, false);
    let live_summary = decoded.evaluate(&schema);
    assert!(
        live_summary.is_live,
        "supplying missing NOT NULL `score` must make Document live"
    );
    assert_eq!(live_summary.updated_hlc, stamp2.hlc_ts);
}

#[test]
fn whole_update_after_single_field_patch_collapses_loam_deltas_to_null() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([0x81; 32])).expect("open");
    let schema_v1 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));
    db.register_collection(&schema_v1).expect("register v1");

    let id = db
        .create_raw(
            "items",
            &loam_core::Fields::new()
                .set("title", "initial")
                .set("score", 1i64),
        )
        .expect("create");

    let read_deltas_and_flags = |db: &loam_db::LoamDb, doc_id: &str| -> (Option<Vec<u8>>, i64) {
        db.sql_query_one(
            "SELECT _loam_deltas, _loam_flags FROM items WHERE _id = ?1",
            [doc_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("query _loam_deltas")
        .expect("row exists")
    };

    assert_eq!(read_deltas_and_flags(&db, id.as_str()).0, None);

    // Single-field patch diverges field stamps -> `_loam_deltas` becomes non-NULL.
    assert!(
        db.patch(&id, loam_core::Fields::new().set("score", 2i64))
            .expect("patch score")
    );
    assert!(
        read_deltas_and_flags(&db, id.as_str()).0.is_some(),
        "single-field patch must populate _loam_deltas"
    );

    // Whole-updating all fields in one transaction collapses `_loam_deltas` back to NULL.
    db.put(
        &id,
        &loam_core::Fields::new()
            .set("title", "rewritten")
            .set("score", 3i64),
    )
    .expect("whole put");
    assert_eq!(
        read_deltas_and_flags(&db, id.as_str()).0,
        None,
        "whole-updating a patched live Document must collapse _loam_deltas back to NULL"
    );

    // After additive schema evolution adds `tag` (unstamped), patching one v1 field and then
    // updating both v1 fields (leaving `tag` unstamped NULL) also collapses `_loam_deltas` to NULL
    // while keeping `base_field_count == 2`.
    let schema_v2 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
        .field(FieldDef::new("tag", FieldType::Text, true));
    db.register_collection(&schema_v2).expect("register v2");

    assert!(
        db.patch(&id, loam_core::Fields::new().set("score", 4i64))
            .expect("patch score under v2")
    );
    assert!(read_deltas_and_flags(&db, id.as_str()).0.is_some());

    assert!(
        db.patch(
            &id,
            loam_core::Fields::new()
                .set("title", "both-v1-updated")
                .set("score", 5i64),
        )
        .expect("update all stamped prefix columns")
    );
    let (deltas_after, flags_after) = read_deltas_and_flags(&db, id.as_str());
    assert_eq!(
        deltas_after, None,
        "updating all 0..base_field_count fields must collapse _loam_deltas to NULL"
    );
    assert_eq!(
        InlineMetaRow::unpack_flags(flags_after).expect("unpack"),
        (2, false),
        "unstamped additive column >= base_field_count must remain unstamped"
    );
}

#[test]
fn unclosed_quoted_utf8_identifiers_return_sqlite_error_without_panicking() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([0x82; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");

    for malformed_write in [
        "UPDATE items SET \"é",
        "UPDATE items SET `é",
        "UPDATE items SET [é",
        "UPDATE items SET \"\"\"é",
        "INSERT INTO items (\"é",
        "UPDATE items SET \"",
    ] {
        let err = db
            .sql_exec(malformed_write, [])
            .expect_err("malformed unclosed quote must fail");
        assert!(
            matches!(err, loam_db::LoamError::Sqlite(_)),
            "expected LoamError::Sqlite for `{malformed_write}`, got {err:?}"
        );
    }

    for malformed_read in ["SELECT \"é", "SELECT `é", "SELECT [é", "SELECT \""] {
        let err = db
            .sql_query(malformed_read, [], |_| Ok(()))
            .expect_err("malformed unclosed quote in sql_query must fail");
        assert!(
            matches!(err, loam_db::LoamError::Sqlite(_)),
            "expected LoamError::Sqlite for `{malformed_read}`, got {err:?}"
        );
    }
}

#[test]
fn extra_fields_reconcile_cleanly_across_additive_schema_evolution() {
    let schema_v1 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));
    let schema_v2 = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
        .field(FieldDef::new("tag", FieldType::Text, true));

    let peer_a = NodeId([0x91; 32]);
    let peer_b = NodeId([0x92; 32]);
    let stamp_100 = LwwStamp::new(Hlc::new(100, 0), peer_a);
    let stamp_150 = LwwStamp::new(Hlc::new(150, 0), peer_a);
    let stamp_200 = LwwStamp::new(Hlc::new(200, 0), peer_b);
    let stamp_300 = LwwStamp::new(Hlc::new(300, 0), peer_a);
    let mut peers = TestPeers::default();

    // 1. Direct in-memory `DocStamps` / `DocState` LWW arbitration against `extra_fields`:
    let mut in_mem = DocStamps::default();
    in_mem.apply_field_stamps(["title".to_owned(), "score".to_owned()], stamp_100, true);
    in_mem.extra_fields.insert(
        "tag".to_owned(),
        FieldWinner {
            stamp: stamp_200,
            value: Value::Text("remote-v2".to_owned()),
            is_stable: false,
        },
    );

    // Older incoming stamp (150 < 200) must NOT overwrite or shadow `extra_fields["tag"]`.
    assert!(!in_mem.apply_field_stamps(["tag".to_owned()], stamp_150, true));
    assert!(!in_mem.fields.contains_key("tag"));
    let state_at_150 = DocState::from_live_stamps_and_values(
        &in_mem,
        &BTreeMap::from([
            ("title".to_owned(), Value::Text("a".to_owned())),
            ("score".to_owned(), Value::Integer(1)),
            ("tag".to_owned(), Value::Null),
        ]),
    );
    assert_eq!(state_at_150.fields["tag"].stamp, stamp_200);
    assert_eq!(
        state_at_150.fields["tag"].value,
        Value::Text("remote-v2".to_owned())
    );

    // Newer whole-doc ratified stamp (300 > 200) evicts `extra_fields["tag"]`, flips `is_stable`
    // to `true`, and collapses `_loam_deltas` back to `NULL` under `schema_v2`.
    let mut ratified = in_mem.clone();
    assert!(ratified.apply_field_stamps(
        ["title".to_owned(), "score".to_owned(), "tag".to_owned()],
        stamp_300,
        true,
    ));
    assert!(ratified.extra_fields.is_empty());
    assert!(ratified.summary().is_stable);
    let collapsed = ratified
        .to_inline_meta(&schema_v2, &mut |n| peers.intern(n))
        .expect("encode v2");
    assert_eq!(collapsed.deltas, None);

    // Decoding a v1 `InlineMetaRow` carrying `FLAG_HAS_EXTRA_FIELDS` under `schema_v2` promotes
    // `tag` directly into `fields`.
    let row_v1 = in_mem
        .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
        .expect("encode v1 with extra_fields");
    assert!(row_v1.deltas.is_some());
    let decoded_v2 = DocStamps::from_inline_meta(&row_v1, &schema_v2, &mut |p| peers.resolve(p))
        .expect("decode under v2");
    assert!(decoded_v2.extra_fields.is_empty());
    assert_eq!(
        decoded_v2.fields.get("tag"),
        Some(&FieldStamp {
            stamp: stamp_200,
            is_stable: false,
        })
    );

    // 2. End-to-end `LoamDb::register_collection(&schema_v2)` backfills promoted `extra_fields`
    // into the newly added Present Table column and cleans up `_loam_deltas`.
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("promote_extra.db");
    let mut db = loam_db::LoamDb::open(&db_path, peer_a).expect("open");
    db.register_collection(&schema_v1).expect("register v1");
    let id = db
        .create_raw(
            "items",
            &loam_core::Fields::new()
                .set("title", "v1-doc")
                .set("score", 10i64),
        )
        .expect("create");
    drop(db);

    // Inject a remote `extra_fields["tag"] = "from-future"` into `_loam_deltas` while still on v1.
    {
        let raw = loam_db::rusqlite::Connection::open(&db_path).expect("raw open");
        raw.execute(
            "INSERT OR IGNORE INTO _loam_peers (node_id) VALUES (?1)",
            [peer_b.0.as_slice()],
        )
        .expect("insert peer_b");
        let peer_a_id: i64 = raw
            .query_row(
                "SELECT peer_id FROM _loam_peers WHERE node_id = ?1",
                [peer_a.0.as_slice()],
                |r| r.get(0),
            )
            .expect("peer_a_id");
        let peer_b_id: i64 = raw
            .query_row(
                "SELECT peer_id FROM _loam_peers WHERE node_id = ?1",
                [peer_b.0.as_slice()],
                |r| r.get(0),
            )
            .expect("peer_b_id");
        let mut s = DocStamps::default();
        s.apply_field_stamps(["title".to_owned(), "score".to_owned()], stamp_100, false);
        s.extra_fields.insert(
            "tag".to_owned(),
            FieldWinner {
                stamp: stamp_200,
                value: Value::Text("from-future".to_owned()),
                is_stable: false,
            },
        );
        let encoded = s
            .to_inline_meta(&schema_v1, &mut |nid| {
                if nid == peer_a {
                    Ok::<_, loam_core::CoreError>(PeerId(peer_a_id))
                } else {
                    Ok(PeerId(peer_b_id))
                }
            })
            .expect("encode injected row");
        raw.execute(
            "UPDATE items SET _loam_hlc = ?1, _loam_peer = ?2, _loam_flags = ?3, _loam_deltas = ?4 WHERE _id = ?5",
            loam_db::rusqlite::params![
                encoded.base_hlc.to_bytes().as_slice(),
                encoded.base_peer_id.0,
                encoded.flags,
                encoded.deltas.as_deref(),
                id.as_str(),
            ],
        )
        .expect("inject inline meta");
    }

    let mut db = loam_db::LoamDb::open(&db_path, peer_a).expect("reopen");
    db.register_collection(&schema_v2)
        .expect("upgrade v1 -> v2");

    let upgraded_doc = db.get(&id).expect("get upgraded").expect("present");
    assert_eq!(
        upgraded_doc.data.get("tag"),
        Some(&Value::Text("from-future".to_owned())),
        "additive register() must backfill promoted extra_fields into the new Present Table column"
    );

    // Whole-updating all three fields now collapses `_loam_deltas` cleanly to NULL.
    db.put(
        &id,
        &loam_core::Fields::new()
            .set("title", "v2-whole")
            .set("score", 20i64)
            .set("tag", "settled"),
    )
    .expect("whole put on v2");
    let deltas_after: Option<Vec<u8>> = db
        .sql_query_one(
            "SELECT _loam_deltas FROM items WHERE _id = ?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .expect("query")
        .expect("row");
    assert_eq!(deltas_after, None);
}

#[test]
fn peer_table_sqlite_error_surfaces_as_loam_error_sqlite() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("peer_err.db");
    let mut db = loam_db::LoamDb::open(&db_path, NodeId([0x93; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "title",
        FieldType::Text,
        false,
    )))
    .expect("register");

    // Drop `_loam_peers` externally while `db` is open with an empty `PeerCache` so `PeerCache::intern`
    // hits a genuine SQLite error during `seal_local_mutations`.
    {
        let raw = loam_db::rusqlite::Connection::open(&db_path).expect("raw open");
        raw.execute_batch("DROP TABLE _loam_peers;")
            .expect("drop _loam_peers");
    }

    let err = db
        .create_raw("items", &loam_core::Fields::new().set("title", "boom"))
        .expect_err("missing _loam_peers must fail");
    assert!(
        matches!(err, loam_db::LoamError::Sqlite(_)),
        "SQLite failure in PeerCache must surface LoamError::Sqlite, got {err:?}"
    );
}

#[test]
fn round_trip_id_rename_elides_noop_and_update_then_delete_preserves_pre_tx_dormant_baseline() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([0x94; 32])).expect("open");
    let schema = CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false));
    db.register_collection(&schema).expect("register");

    let a_id = loam_core::Id::raw("items", "doc-a");
    db.put(
        &a_id,
        &loam_core::Fields::new()
            .set("title", "orig-title")
            .set("score", 10i64),
    )
    .expect("put doc-a");
    // Patch one field so `_loam_deltas` is non-NULL before the round-trip rename.
    assert!(
        db.patch(&a_id, loam_core::Fields::new().set("score", 20i64))
            .expect("patch doc-a")
    );

    let read_raw_meta = |db: &loam_db::LoamDb, id: &str| -> (Vec<u8>, i64, i64, Option<Vec<u8>>) {
        db.sql_query_one(
            "SELECT _loam_hlc, _loam_peer, _loam_flags, _loam_deltas FROM items WHERE _id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("query raw meta")
        .expect("row present")
    };
    let meta_before = read_raw_meta(&db, "doc-a");
    assert!(meta_before.3.is_some());
    let blocks_before = db.export_blocks().expect("export").len();

    // 1. Round-trip rename `doc-a -> doc-b -> doc-a` with zero field edits must emit 0 EventBlocks
    // and preserve `doc-a`'s exact inline `_loam_*` metadata.
    db.tx(|tx| {
        tx.sql_exec("UPDATE items SET _id = 'doc-b' WHERE _id = 'doc-a'", [])?;
        tx.sql_exec("UPDATE items SET _id = 'doc-a' WHERE _id = 'doc-b'", [])?;
        Ok(())
    })
    .expect("round-trip rename tx");
    assert_eq!(db.export_blocks().expect("export").len(), blocks_before);
    assert_eq!(read_raw_meta(&db, "doc-a"), meta_before);

    // 2. Updating a row in-place and then deleting it in the SAME transaction must store the
    // pre-tx domain values (`orig-title`, `20`)—not the mid-tx temporary edit—in `_loam_dormant_state`.
    db.tx(|tx| {
        tx.patch(
            &a_id,
            loam_core::Fields::new()
                .set("title", "transient-mid-tx")
                .set("score", 999i64),
        )?;
        tx.delete(&a_id)?;
        Ok(())
    })
    .expect("update-then-delete tx");

    let dormant_blob: Vec<u8> = db
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE doc_id = 'doc-a'",
            [],
            |r| r.get(0),
        )
        .expect("query dormant")
        .expect("dormant row");
    let dormant = DocState::from_bytes(&dormant_blob).expect("decode dormant");
    assert_eq!(
        dormant.fields["title"].value,
        Value::Text("orig-title".to_owned())
    );
    assert_eq!(dormant.fields["score"].value, Value::Integer(20));
}

#[test]
fn nested_savepoints_merge_and_rollback_delta_undo_frames_cleanly() {
    let mut db = loam_db::LoamDb::open_in_memory(NodeId([0x95; 32])).expect("open");
    db.register_collection(
        &CollectionSchema::new("items")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false)),
    )
    .expect("register");

    let k1 = loam_core::Id::raw("items", "k1");
    let k2 = loam_core::Id::raw("items", "k2");
    db.put(
        &k1,
        &loam_core::Fields::new()
            .set("title", "k1-v0")
            .set("score", 1i64),
    )
    .expect("put k1");
    db.put(
        &k2,
        &loam_core::Fields::new()
            .set("title", "k2-v0")
            .set("score", 2i64),
    )
    .expect("put k2");

    db.tx(|tx| {
        // Outer tx edits k1 -> score=10.
        tx.patch(&k1, loam_core::Fields::new().set("score", 10i64))?;

        // sp1 edits k1 -> score=20, then nested sp2 edits k1 -> score=30 AND k2 -> score=40
        // and commits sp2, then sp1 fails -> BOTH k1 (back to 10) and k2 (back to 2) must revert!
        let sp1_res: Result<(), loam_db::LoamError> = tx.savepoint(|sp1| {
            sp1.patch(&k1, loam_core::Fields::new().set("score", 20i64))?;
            sp1.savepoint(|sp2| {
                sp2.patch(&k1, loam_core::Fields::new().set("score", 30i64))?;
                sp2.patch(&k2, loam_core::Fields::new().set("score", 40i64))?;
                Ok(())
            })?;
            Err(loam_db::LoamError::Aborted("abort sp1".to_string()))
        });
        assert!(sp1_res.is_err());

        // Next savepoint succeeds on outer, rolls back inner.
        tx.savepoint(|sp_ok| {
            sp_ok.patch(&k2, loam_core::Fields::new().set("title", "k2-v1"))?;
            let inner_err: Result<(), loam_db::LoamError> = sp_ok.savepoint(|sp_fail| {
                sp_fail.delete(&k2)?;
                Err(loam_db::LoamError::Aborted(
                    "abort inner delete".to_string(),
                ))
            });
            assert!(inner_err.is_err());
            Ok(())
        })?;
        Ok(())
    })
    .expect("outer tx");

    let doc1 = db.get(&k1).expect("get k1").expect("k1 live");
    let doc2 = db.get(&k2).expect("get k2").expect("k2 live");
    assert_eq!(doc1.data.get("score"), Some(&Value::Integer(10)));
    assert_eq!(
        doc1.data.get("title"),
        Some(&Value::Text("k1-v0".to_owned()))
    );
    assert_eq!(doc2.data.get("score"), Some(&Value::Integer(2)));
    assert_eq!(
        doc2.data.get("title"),
        Some(&Value::Text("k2-v1".to_owned()))
    );

    let blocks = db.export_blocks().expect("export");
    let last = blocks.last().expect("block");
    assert_eq!(
        last.mutations.get(&k1),
        Some(&loam_core::DocOp::Upsert(BTreeMap::from([(
            "score".to_owned(),
            Value::Integer(10)
        )])))
    );
    assert_eq!(
        last.mutations.get(&k2),
        Some(&loam_core::DocOp::Upsert(BTreeMap::from([(
            "title".to_owned(),
            Value::Text("k2-v1".to_owned())
        )])))
    );
}

#[test]
fn live_wal_checkpoint_and_vacuum_compact_database_without_closing_loam_db() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("live_maint.db");
    let mut wal_path = db_path.as_os_str().to_os_string();
    wal_path.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_path);

    let mut db = loam_db::LoamDb::open(&db_path, NodeId([0x96; 32])).expect("open");
    db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
        "payload",
        FieldType::Text,
        false,
    )))
    .expect("register");

    let ids: Vec<loam_core::Id> = db
        .tx(|tx| {
            let mut created = Vec::new();
            for i in 0..200 {
                created.push(
                    tx.create_raw(
                        "items",
                        &loam_core::Fields::new()
                            .set("payload", format!("blob-{i}-{}", "x".repeat(256))),
                    )?,
                );
            }
            Ok(created)
        })
        .expect("bulk insert");

    // Delete 150 rows to create free pages, checkpoint+truncate WAL, then VACUUM live.
    db.tx(|tx| {
        for id in &ids[..150] {
            tx.delete(id)?;
        }
        Ok(())
    })
    .expect("bulk delete");

    let ckpt = db
        .wal_checkpoint(loam_db::WalCheckpointMode::Truncate)
        .expect("wal_checkpoint truncate");
    assert!(!ckpt.busy);
    if wal_path.exists() {
        assert_eq!(
            std::fs::metadata(&wal_path).expect("wal stat").len(),
            0,
            "Truncate checkpoint must reduce -wal file to 0 bytes"
        );
    }

    let root_before = db.sync_root_hash().expect("root before");
    let blocks_before = db.export_blocks().expect("blocks before");
    db.vacuum().expect("live vacuum");
    assert_eq!(db.sync_root_hash().expect("root after"), root_before);
    assert_eq!(db.export_blocks().expect("blocks after"), blocks_before);

    // Subsequent writes and reads on the same open `LoamDb` continue working cleanly.
    let post_id = db
        .create_raw(
            "items",
            &loam_core::Fields::new().set("payload", "after-vacuum"),
        )
        .expect("write after vacuum");
    assert!(db.get(&post_id).expect("get").is_some());
    assert!(
        db.meta(&ids[0])
            .expect("dormant meta")
            .is_some_and(|m| !m.is_live)
    );
}

#[test]
fn corrupt_oversized_length_prefixes_fail_gracefully_without_oom() {
    // 1. `decode_parents` with count = u32::MAX on a 4-byte buffer must return InvalidEncoding, not OOM.
    let err_parents = loam_core::codec::decode_parents(&u32::MAX.to_be_bytes())
        .expect_err("truncated u32::MAX parent count must fail");
    assert!(matches!(
        err_parents,
        loam_core::CoreError::InvalidEncoding(_)
    ));

    // 2. `CollectionSchema::from_bytes` with field_count = u32::MAX on a tiny buffer must return Err, not OOM.
    let mut bad_schema_fields = Vec::new();
    loam_core::codec::put_str(&mut bad_schema_fields, "items").unwrap();
    bad_schema_fields.push(1); // replicated = true
    loam_core::codec::put_u32(&mut bad_schema_fields, u32::MAX);
    let err_fields = CollectionSchema::from_bytes(&bad_schema_fields)
        .expect_err("truncated u32::MAX field_count must fail");
    assert!(matches!(
        err_fields,
        loam_db::LoamError::Core(loam_core::CoreError::InvalidEncoding(_))
    ));

    // 3. `CollectionSchema::from_bytes` with idx_count = u32::MAX on a tiny buffer must return Err, not OOM.
    let mut bad_schema_indexes = Vec::new();
    loam_core::codec::put_str(&mut bad_schema_indexes, "items").unwrap();
    bad_schema_indexes.push(1);
    loam_core::codec::put_u32(&mut bad_schema_indexes, 0); // 0 fields
    loam_core::codec::put_u32(&mut bad_schema_indexes, u32::MAX); // u32::MAX indexes
    let err_indexes = CollectionSchema::from_bytes(&bad_schema_indexes)
        .expect_err("truncated u32::MAX idx_count must fail");
    assert!(matches!(
        err_indexes,
        loam_db::LoamError::Core(loam_core::CoreError::InvalidEncoding(_))
    ));
}

#[test]
fn long_lived_loam_reader_auto_discovers_new_collections_and_additive_columns() {
    struct ReaderNoteV2 {
        title: String,
        tag: Option<String>,
    }

    impl loam_db::CollectionName for ReaderNoteV2 {
        fn collection_name() -> &'static str {
            "notes"
        }
    }

    impl loam_db::Document for ReaderNoteV2 {
        fn schema() -> CollectionSchema {
            CollectionSchema::new("notes")
                .field(FieldDef::new("title", FieldType::Text, false))
                .field(FieldDef::new("tag", FieldType::Text, true))
        }

        fn to_fields(&self) -> BTreeMap<String, Value> {
            BTreeMap::from([
                ("title".to_owned(), Value::Text(self.title.clone())),
                (
                    "tag".to_owned(),
                    self.tag
                        .as_ref()
                        .map_or(Value::Null, |t| Value::Text(t.clone())),
                ),
            ])
        }

        fn from_sql_row(row: &loam_db::rusqlite::Row<'_>) -> loam_db::rusqlite::Result<Self> {
            Ok(Self {
                title: row.get(1)?,
                tag: row.get(2)?,
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("reader_live_schema.db");
    let mut db = loam_db::LoamDb::open(&db_path, NodeId([0x97; 32])).expect("open");

    // Open a long-lived WAL reader BEFORE any collection is registered on `db`.
    let mut reader = db.open_reader().expect("open_reader before register");

    let schema_v1 =
        CollectionSchema::new("notes").field(FieldDef::new("title", FieldType::Text, false));
    db.register_collection(&schema_v1).expect("register v1");
    let id = db
        .create_raw("notes", &loam_core::Fields::new().set("title", "hello-v1"))
        .expect("create v1");

    // `reader` lazily reloads `_loam_collections` on collection miss without reopening!
    let raw_v1 = reader.get(&id).expect("reader get v1").expect("present");
    assert_eq!(
        raw_v1.data.get("title"),
        Some(&Value::Text("hello-v1".to_owned()))
    );
    assert!(reader.meta(&id).expect("reader meta").is_some());
    assert_eq!(reader.query_raw("notes").count().expect("count"), 1);

    // Upgrade `notes` to v2 (adding nullable `tag`) on `db` while keeping `reader` open.
    db.register::<ReaderNoteV2>().expect("register v2");
    db.patch(&id, loam_core::Fields::new().set("tag", "live-upgraded"))
        .expect("patch tag");

    // Typed `reader.get::<ReaderNoteV2>` & `reader.query::<ReaderNoteV2>` auto-reload on column miss!
    let typed_id = <ReaderNoteV2 as loam_db::Document>::id(id.as_str());
    let typed_v2 = reader
        .get(&typed_id)
        .expect("reader get typed v2")
        .expect("present");
    assert_eq!(typed_v2.data.tag.as_deref(), Some("live-upgraded"));
    assert_eq!(
        reader
            .query::<ReaderNoteV2>()
            .fetch()
            .expect("query v2")
            .len(),
        1
    );

    // Explicit `refresh_schemas()` also keeps dynamic `query_raw` aligned with newly added columns.
    reader.refresh_schemas().expect("refresh_schemas");
    let raw_v2 = reader
        .query_raw("notes")
        .first()
        .expect("query_raw v2")
        .expect("present");
    assert_eq!(
        raw_v2.data.get("tag"),
        Some(&Value::Text("live-upgraded".to_owned()))
    );
}
