use std::sync::Arc;

use loam_core::{CoreError, FieldType, Fields, Id, ManualClock, NodeId, Value};
use loam_db::doc_state::{DocState, InlineMetaRow};
use loam_db::rusqlite::{Connection, params};
use loam_db::{
    CollectionSchema, FieldDef, IndexDef, LoamConfig, LoamDb, LoamError, WalCheckpointMode,
    WalSynchronous, generate_uuid_v7,
};
use tempfile::tempdir;

fn items_schema() -> CollectionSchema {
    CollectionSchema::new("items")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
}

#[test]
fn inline_meta_lifecycle_dormant_state_and_whole_update_delta_collapse() {
    let dir = tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut db = LoamDb::open_with_config(
        dir.path().join("lifecycle.db"),
        LoamConfig::new(NodeId([0x41; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register_collection(&items_schema()).expect("register");
    let reader = db.open_reader().expect("reader");

    // 1. Create -> _loam_deltas IS NULL, 0 dormant rows.
    let id = db
        .create_raw(
            "items",
            &Fields::new().set("title", "v1").set("score", 10i64),
        )
        .expect("create");
    let deltas: Option<Vec<u8>> = db
        .sql_query_one(
            "SELECT _loam_deltas FROM items WHERE _id = ?1",
            params![id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert!(deltas.is_none());

    // 2. Single-column patch -> _loam_deltas populated; whole update collapses it back to NULL.
    clock.advance_ms(10);
    db.patch(&id, Fields::new().set("score", 20i64))
        .expect("patch");
    let deltas_after_patch: Option<Vec<u8>> = db
        .sql_query_one(
            "SELECT _loam_deltas FROM items WHERE _id = ?1",
            params![id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert!(deltas_after_patch.is_some());

    clock.advance_ms(10);
    db.put(&id, &Fields::new().set("title", "v2").set("score", 30i64))
        .expect("whole update");
    let deltas_collapsed: Option<Vec<u8>> = db
        .sql_query_one(
            "SELECT _loam_deltas FROM items WHERE _id = ?1",
            params![id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert!(deltas_collapsed.is_none());

    // 3. Patch-then-delete in one tx stores PRE-TX baseline values in `_loam_dormant_state`,
    //    and both writer and WAL reader observe `meta.is_live == false`.
    clock.advance_ms(10);
    db.tx(|tx| {
        tx.patch(&id, Fields::new().set("score", 999i64))?;
        tx.delete(&id)?;
        Ok(())
    })
    .expect("patch then delete");

    assert!(db.get(&id).unwrap().is_none());
    assert!(!db.meta(&id).unwrap().unwrap().is_live);
    assert!(!reader.meta(&id).unwrap().unwrap().is_live);

    let dormant_blob: Vec<u8> = db
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE doc_id = ?1",
            params![id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    let dormant = DocState::from_bytes(&dormant_blob).expect("decode dormant");
    assert_eq!(dormant.fields["score"].value, Value::Integer(30));

    // 4. Revival clears `_loam_dormant_state` and restores live row.
    clock.advance_ms(10);
    db.put(
        &id,
        &Fields::new().set("title", "revived").set("score", 40i64),
    )
    .expect("revive");
    let dormant_cnt: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(dormant_cnt, 0);

    // 5. After additive schema upgrade, updating all original columns preserves base_field_count == 2.
    db.register_collection(&items_schema().field(FieldDef::new("tag", FieldType::Text, true)))
        .expect("upgrade");
    clock.advance_ms(10);
    db.patch(&id, Fields::new().set("title", "v3").set("score", 50i64))
        .expect("patch v1 cols");
    let flags: i64 = db
        .sql_query_one(
            "SELECT _loam_flags FROM items WHERE _id = ?1",
            params![id.as_str()],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    let (base_field_count, _) = InlineMetaRow::unpack_flags(flags).unwrap();
    assert_eq!(base_field_count, 2);
}

#[test]
fn zstd_history_log_incompatible_format_and_peer_table_errors() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("zstd.db");
    let mut db = LoamDb::open(&db_path, NodeId([0x55; 32])).expect("open");
    db.register_collection(&items_schema()).expect("register");

    // Large batch uses zstd framing (tag 0x01) with >2x compression; tiny 1-field patch stays raw (0x00).
    let first_id = Id::raw("items", "k0");
    db.tx(|tx| {
        tx.put(
            &first_id,
            &Fields::new()
                .set("title", "repetitive-payload-prefix-0000")
                .set("score", 0i64),
        )?;
        for i in 1..300 {
            tx.create_raw(
                "items",
                &Fields::new()
                    .set("title", format!("repetitive-payload-prefix-{i:04}"))
                    .set("score", i as i64),
            )?;
        }
        Ok(())
    })
    .expect("batch");
    db.patch(&first_id, Fields::new().set("score", 1i64))
        .expect("tiny patch");

    let blocks = db.sync().export_since(&[]).expect("export");
    assert_eq!(blocks.len(), 2);
    let stored_blobs: Vec<Vec<u8>> = db
        .sql_query(
            "SELECT ops_blob FROM _loam_history_log ORDER BY rowid",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        stored_blobs[0][0], 0x01,
        "300-doc batch must compress with zstd"
    );
    assert!(
        stored_blobs[0].len() * 2 < blocks[0].encode_ops_blob().unwrap().len(),
        "expected >2x zstd compression on repetitive batch"
    );
    assert_eq!(stored_blobs[1][0], 0x00, "small patch stays uncompressed");

    // Corrupted/incompatible storage_format_version fails fast without creating a `-wal` file.
    let bad_path = dir.path().join("incompatible.db");
    {
        let raw = Connection::open(&bad_path).expect("raw");
        raw.execute_batch(
            "CREATE TABLE _loam_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);
             INSERT INTO _loam_meta (key, value) VALUES ('storage_format_version', X'00000063');",
        )
        .unwrap();
    }
    assert!(matches!(
        LoamDb::open(&bad_path, NodeId([1u8; 32])),
        Err(LoamError::IncompatibleStorageFormat { .. })
    ));
    assert!(!bad_path.with_extension("db-wal").exists());

    // Dropping `_loam_peers` out of band while open surfaces as `LoamError::Sqlite` on peer intern.
    drop(db);
    let broken_path = dir.path().join("broken_peers.db");
    let mut broken = LoamDb::open(&broken_path, NodeId([0x99; 32])).expect("open broken");
    broken
        .register_collection(&items_schema())
        .expect("register");
    {
        let raw = Connection::open(&broken_path).expect("raw");
        raw.execute("DROP TABLE _loam_peers", []).unwrap();
    }
    assert!(matches!(
        broken.create_raw("items", &Fields::new().set("title", "x").set("score", 1i64)),
        Err(LoamError::Sqlite(_))
    ));
}

#[test]
fn node_id_pinning_enforces_identity_across_reopens() {
    let dir = tempdir().expect("tempdir");
    let node_a = NodeId([0x11; 32]);
    let node_b = NodeId([0x22; 32]);

    // 1. Fresh open persists `_loam_meta['local_node_id']`, reopen with same NodeId succeeds.
    let db_path = dir.path().join("pinned.db");
    {
        let db = LoamDb::open(&db_path, node_a).expect("open A");
        let stored: Vec<u8> = db
            .sql_query_one(
                "SELECT value FROM _loam_meta WHERE key = 'local_node_id'",
                [],
                |r| r.get(0),
            )
            .unwrap()
            .unwrap();
        assert_eq!(stored.as_slice(), node_a.as_bytes());
    }
    drop(LoamDb::open(&db_path, node_a).expect("reopen A"));

    // 2. Reopen with a different NodeId fails with NodeIdMismatch.
    let err = LoamDb::open(&db_path, node_b)
        .err()
        .expect("mismatch error");
    assert!(matches!(
        err,
        LoamError::NodeIdMismatch { expected, provided }
            if expected == node_a && provided == node_b
    ));

    // 3. Pre-WAL fail-fast: non-WAL DB with pinned local_node_id rejects mismatch without `-wal`.
    let prewal_path = dir.path().join("prewal_mismatch.db");
    {
        let raw = Connection::open(&prewal_path).expect("raw prewal");
        raw.execute_batch(
            "CREATE TABLE _loam_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);",
        )
        .unwrap();
        raw.execute(
            "INSERT INTO _loam_meta (key, value) VALUES ('storage_format_version', ?1), ('local_node_id', ?2)",
            params![1u32.to_be_bytes().as_slice(), node_a.as_bytes().as_slice()],
        )
        .unwrap();
    }
    let prewal_err = LoamDb::open(&prewal_path, node_b)
        .err()
        .expect("prewal mismatch");
    assert!(matches!(
        prewal_err,
        LoamError::NodeIdMismatch { expected, provided }
            if expected == node_a && provided == node_b
    ));
    assert!(!prewal_path.with_extension("db-wal").exists());

    // 4. Legacy DB missing `local_node_id` pins on open and rejects mismatch afterwards.
    let legacy_path = dir.path().join("legacy.db");
    {
        let raw = Connection::open(&legacy_path).expect("raw legacy");
        raw.execute_batch(
            "CREATE TABLE _loam_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);",
        )
        .unwrap();
        raw.execute(
            "INSERT INTO _loam_meta (key, value) VALUES ('storage_format_version', ?1)",
            params![1u32.to_be_bytes().as_slice()],
        )
        .unwrap();
    }
    drop(LoamDb::open(&legacy_path, node_a).expect("legacy upgrade open"));
    let legacy_err = LoamDb::open(&legacy_path, node_b)
        .err()
        .expect("legacy mismatch");
    assert!(matches!(
        legacy_err,
        LoamError::NodeIdMismatch { expected, provided }
            if expected == node_a && provided == node_b
    ));

    // 5. Malformed `local_node_id` fails fast without creating a `-wal` file.
    let malformed_path = dir.path().join("malformed_node.db");
    {
        let raw = Connection::open(&malformed_path).expect("raw malformed");
        raw.execute_batch(
            "CREATE TABLE _loam_meta (key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);",
        )
        .unwrap();
        raw.execute(
            "INSERT INTO _loam_meta (key, value) VALUES ('storage_format_version', ?1), ('local_node_id', X'AABB')",
            params![1u32.to_be_bytes().as_slice()],
        )
        .unwrap();
    }
    let malformed_err = LoamDb::open(&malformed_path, node_a)
        .err()
        .expect("malformed error");
    assert!(matches!(
        malformed_err,
        LoamError::Core(CoreError::InvalidEncoding(_))
    ));
    assert!(!malformed_path.with_extension("db-wal").exists());
}

#[test]
fn wal_config_live_checkpoint_and_vacuum_compaction() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("wal_ops.db");
    let config = LoamConfig::new(NodeId([0x66; 32]))
        .with_synchronous(WalSynchronous::Full)
        .with_wal_autocheckpoint(0);
    let mut db = LoamDb::open_with_config(&path, config).expect("open");
    db.register_collection(&items_schema()).expect("register");

    let sync_mode: i64 = db
        .sql_query_one("SELECT synchronous FROM pragma_synchronous", [], |r| {
            r.get(0)
        })
        .unwrap()
        .unwrap();
    assert_eq!(sync_mode, 2, "WalSynchronous::Full maps to synchronous=2");

    let mut ids = Vec::new();
    for i in 0..40 {
        ids.push(
            db.create_raw(
                "items",
                &Fields::new()
                    .set("title", format!("item-{i}"))
                    .set("score", i as i64),
            )
            .expect("create"),
        );
    }
    db.delete(&ids[0]).expect("delete");

    let root_before = db.sync_root_hash().unwrap();
    let blocks_before = db.sync().export_since(&[]).unwrap();

    // Live WAL checkpoint truncates `-wal`, and live `vacuum()` preserves all state without closing.
    let ckpt = db
        .wal_checkpoint(WalCheckpointMode::Truncate)
        .expect("ckpt");
    assert!(!ckpt.busy);
    db.vacuum().expect("live vacuum");

    assert_eq!(db.sync_root_hash().unwrap(), root_before);
    assert_eq!(db.sync().export_since(&[]).unwrap(), blocks_before);
    assert!(!db.meta(&ids[0]).unwrap().unwrap().is_live);

    // Subsequent writes succeed after live vacuum.
    let post = db
        .create_raw(
            "items",
            &Fields::new()
                .set("title", "after-vacuum")
                .set("score", 100i64),
        )
        .expect("post-vacuum write");
    assert!(db.get(&post).unwrap().is_some());
}

#[test]
fn batched_100k_rows_stays_under_1_6x_amplification_and_survives_vacuum() {
    let dir = tempdir().expect("tempdir");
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
        let mut db = LoamDb::open(&loam_path, node_id).expect("open loam");
        let schema = CollectionSchema::new("items")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("category", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false))
            .field(FieldDef::new("active", FieldType::Bool, false))
            .field(FieldDef::new("note", FieldType::Text, true))
            .index(IndexDef::new("idx_items_category", vec!["category"]));
        db.register_collection(&schema).expect("register");

        for start in (0..total_rows).step_by(batch_size) {
            let end = (start + batch_size).min(total_rows);
            db.tx(|tx| {
                for i in start..end {
                    let w1 = WORDS[i % WORDS.len()];
                    let w2 = WORDS[(i * 7 + 3) % WORDS.len()];
                    let note = (i % 2 == 0).then(|| format!("note-{i}-{w1}-{w2}"));
                    tx.create_raw(
                        "items",
                        &Fields::new()
                            .set("title", format!("{w1}-{w2}-{i}"))
                            .set("category", CATEGORIES[i % CATEGORIES.len()])
                            .set("score", (i * 37 % 100_000) as i64)
                            .set("active", i % 4 != 0)
                            .set("note", note),
                    )?;
                }
                Ok(())
            })
            .expect("batch");
        }
        db.sync_root_hash().unwrap()
    };

    // Equivalent plain SQLite baseline.
    {
        let plain = Connection::open(&plain_path).expect("open plain");
        plain
            .execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
                 CREATE TABLE items (
                     _id TEXT PRIMARY KEY NOT NULL, title TEXT NOT NULL, category TEXT NOT NULL,
                     score INTEGER NOT NULL, active INTEGER NOT NULL, note TEXT
                 ) STRICT;
                 CREATE INDEX idx_items_category ON items(category);",
            )
            .unwrap();
        for start in (0..total_rows).step_by(batch_size) {
            let end = (start + batch_size).min(total_rows);
            plain.execute_batch("BEGIN IMMEDIATE;").unwrap();
            {
                let mut stmt = plain
                    .prepare_cached(
                        "INSERT INTO items (_id, title, category, score, active, note) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .unwrap();
                for i in start..end {
                    let w1 = WORDS[i % WORDS.len()];
                    let w2 = WORDS[(i * 7 + 3) % WORDS.len()];
                    let note = (i % 2 == 0).then(|| format!("note-{i}-{w1}-{w2}"));
                    stmt.execute(params![
                        generate_uuid_v7(1_700_000_000_000 + i as u64),
                        format!("{w1}-{w2}-{i}"),
                        CATEGORIES[i % CATEGORIES.len()],
                        (i * 37 % 100_000) as i64,
                        i64::from(i % 4 != 0),
                        note,
                    ])
                    .unwrap();
                }
            }
            plain.execute_batch("COMMIT;").unwrap();
        }
        plain
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }

    let (loam_bytes, pending_idx_bytes) = {
        let raw = Connection::open(&loam_path).unwrap();
        raw.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        let total: i64 = raw
            .query_row("SELECT SUM(pgsize) FROM dbstat", [], |r| r.get(0))
            .unwrap();
        let pending: i64 = raw
            .query_row(
                "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name = 'idx_loam_history_pending'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (total, pending)
    };
    let plain_bytes: i64 = Connection::open(&plain_path)
        .unwrap()
        .query_row("SELECT SUM(pgsize) FROM dbstat", [], |r| r.get(0))
        .unwrap();

    let ratio = loam_bytes as f64 / plain_bytes as f64;
    assert!(
        ratio <= 1.60,
        "expected <= 1.60x amplification, got {ratio:.3}x"
    );
    assert!(
        pending_idx_bytes <= 4096,
        "pending index exceeded 1 page: {pending_idx_bytes} B"
    );

    // External VACUUM + cold reopen + rebuild_mst integrity.
    Connection::open(&loam_path)
        .unwrap()
        .execute_batch("VACUUM;")
        .unwrap();
    let mut reopened = LoamDb::open(&loam_path, node_id).expect("reopen 100k");
    assert_eq!(reopened.sync_root_hash().unwrap(), expected_root);
    assert_eq!(reopened.rebuild_mst().unwrap(), expected_root);
    let count: i64 = reopened
        .sql_query_one("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(count, total_rows as i64);
}
