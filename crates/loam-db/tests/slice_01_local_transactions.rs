use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::{Cid, DocKey, DocOp, FieldType, Hlc, ManualClock, NodeId, Value};
use loam_db::{CollectionSchema, FieldDef, IndexDef, LoamConfig, LoamDb, LoamError};

fn users_collection() -> CollectionSchema {
    CollectionSchema::new("users")
        .field(FieldDef::new("name", FieldType::Text, false))
        .field(FieldDef::new("email", FieldType::Text, false))
        .field(FieldDef::new("bio", FieldType::Text, true))
        .index(IndexDef::new("idx_users_email", vec!["email"]))
}

fn tasks_collection() -> CollectionSchema {
    CollectionSchema::new("tasks")
        .field(FieldDef::new("user_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("done", FieldType::Bool, false))
}

#[test]
fn pure_domain_present_tables_and_constraint_validation() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let config = LoamConfig::new(NodeId([1u8; 32])).with_clock(clock);
    let mut db = LoamDb::open_in_memory_with_config(config).unwrap();

    db.register_collection(&users_collection()).unwrap();

    // Secondary UNIQUE constraints must be rejected on Present Tables.
    let bad_unique = CollectionSchema::new("accounts")
        .field(FieldDef::new("email", FieldType::Text, false).unique());
    assert!(matches!(
        db.register_collection(&bad_unique),
        Err(LoamError::InvalidSchema(_))
    ));

    // Foreign key constraints must be rejected on Present Tables.
    let bad_fk = CollectionSchema::new("memberships")
        .field(FieldDef::new("user_id", FieldType::Text, false).foreign_key("users", "_id"));
    assert!(matches!(
        db.register_collection(&bad_fk),
        Err(LoamError::InvalidSchema(_))
    ));

    // Reserved `_id` domain field name must be rejected on Present Tables.
    let bad_reserved_id =
        CollectionSchema::new("reserved_ids").field(FieldDef::new("_id", FieldType::Text, false));
    assert!(matches!(
        db.register_collection(&bad_reserved_id),
        Err(LoamError::InvalidSchema(_))
    ));

    // Insert via raw SQL: SELECT * exposes `_id` followed by pure Document fields.
    db.transaction(|tx| {
        tx.execute(
            "INSERT INTO users (_id, name, email, bio) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["u1", "Alice", "alice@example.com", Option::<String>::None],
        )?;
        Ok(())
    })
    .unwrap();

    let col_names: Vec<String> = db
        .with_read_conn(|conn| {
            let stmt = conn.prepare("SELECT * FROM users")?;
            Ok(stmt.column_names().into_iter().map(str::to_owned).collect())
        })
        .unwrap();
    assert_eq!(col_names, vec!["_id", "name", "email", "bio"]);

    // Companion users_meta view exposes updated_hlc, updated_by, and is_stable=0.
    let (meta_hlc, meta_by, meta_stable): (Vec<u8>, Vec<u8>, i64) = db
        .with_read_conn(|conn| {
            Ok(conn.query_row(
                "SELECT updated_hlc, updated_by, is_stable FROM users_meta WHERE _id = 'u1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(
        Hlc::from_slice(&meta_hlc).unwrap().physical_ms(),
        1_700_000_000_000
    );
    assert_eq!(meta_by, vec![1u8; 32]);
    assert_eq!(meta_stable, 0);
}

#[test]
fn multi_collection_c_hook_capture_and_materialized_frontier_chaining() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_100));
    let node_id = NodeId([7u8; 32]);
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(node_id).with_clock(Arc::clone(&clock)))
            .unwrap();
    db.register_collection(&users_collection()).unwrap();
    db.register_collection(&tasks_collection()).unwrap();

    // Tx 1 mixes raw SQL and dynamic Document helper across two Collections -> 1 EventBlock.
    let (_, block1) = db
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO users (_id, name, email, bio) VALUES ('u1', 'Alice', 'a@x.com', 'rust')",
                [],
            )?;
            let mut task_fields = BTreeMap::new();
            task_fields.insert("user_id".to_string(), Value::Text("u1".to_string()));
            task_fields.insert("title".to_string(), Value::Text("Ship Loam".to_string()));
            task_fields.insert("done".to_string(), Value::Bool(false));
            tx.put_doc("tasks", "t1", &task_fields)?;
            Ok(())
        })
        .unwrap();

    let block1 = block1.expect("tx1 mutated two collections");
    assert!(block1.parents.is_empty());
    assert_eq!(block1.cid, block1.compute_cid().unwrap());
    assert_eq!(block1.mutations.len(), 2);
    assert_eq!(db.materialized_frontier(), vec![block1.cid]);
    assert_eq!(block1.hlc_ts.physical_ms, 1_700_000_000_100);
    assert_eq!(block1.hlc_ts.counter, 0);

    // Tx 2 happens at same physical ms -> logical counter increments monotonically, parent is block1.
    let (_, block2) = db
        .transaction(|tx| {
            let mut patch = BTreeMap::new();
            patch.insert("done".to_string(), Value::Bool(true));
            tx.patch_doc("tasks", "t1", &patch)?;
            Ok(())
        })
        .unwrap();
    let block2 = block2.expect("tx2 updated done");
    assert_eq!(block2.parents, vec![block1.cid]);
    assert!(block2.hlc_ts > block1.hlc_ts);
    assert_eq!(
        block2.mutations.get(&DocKey::new("tasks", "t1")),
        Some(&DocOp::Upsert(BTreeMap::from([(
            "done".to_string(),
            Value::Bool(true),
        )])))
    );
    assert_eq!(db.materialized_frontier(), vec![block2.cid]);
}

#[test]
fn intra_tx_coalescing_id_rename_noop_and_rollback_safety() {
    let mut db = LoamDb::open_in_memory(NodeId([3u8; 32])).unwrap();
    db.register_collection(&users_collection()).unwrap();

    let (_, init_block) = db
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO users (_id, name, email, bio) VALUES ('u1', 'Init', 'i@x.com', NULL)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let init_cid: Cid = init_block.unwrap().cid;

    // Coalescing: multiple updates to u1 + transient insert-then-delete of u_temp in one tx.
    let (_, coalesced) = db
        .transaction(|tx| {
            tx.execute("UPDATE users SET name = 'Step1' WHERE _id = 'u1'", [])?;
            tx.execute("UPDATE users SET bio = 'builder' WHERE _id = 'u1'", [])?;
            tx.execute("UPDATE users SET name = 'Final' WHERE _id = 'u1'", [])?;
            tx.execute(
                "INSERT INTO users (_id, name, email, bio) VALUES ('u_temp', 'Tmp', 't@x.com', NULL)",
                [],
            )?;
            tx.delete_doc("users", "u_temp")?;
            Ok(())
        })
        .unwrap();

    let coalesced = coalesced.expect("u1 changed");
    assert_eq!(coalesced.mutations.len(), 1, "transient u_temp must vanish");
    assert_eq!(
        coalesced.mutations.get(&DocKey::new("users", "u1")),
        Some(&DocOp::Upsert(BTreeMap::from([
            ("bio".to_string(), Value::Text("builder".to_string())),
            ("name".to_string(), Value::Text("Final".to_string())),
        ])))
    );

    // No-op transaction emits None.
    let (_, noop) = db
        .transaction(|tx| {
            tx.execute("UPDATE users SET name = 'Final' WHERE _id = 'u1'", [])?;
            Ok(())
        })
        .unwrap();
    assert!(noop.is_none());
    assert_eq!(db.materialized_frontier(), vec![coalesced.cid]);

    // Document ID rename via UPDATE decomposes into DeleteDoc(u1) + Upsert(u2).
    let (_, id_rename) = db
        .transaction(|tx| {
            tx.execute("UPDATE users SET _id = 'u2' WHERE _id = 'u1'", [])?;
            Ok(())
        })
        .unwrap();
    let id_rename = id_rename.expect("id renamed");
    assert_eq!(
        id_rename.mutations.get(&DocKey::new("users", "u1")),
        Some(&DocOp::DeleteDoc)
    );
    assert!(matches!(
        id_rename.mutations.get(&DocKey::new("users", "u2")),
        Some(DocOp::Upsert(_))
    ));

    // Failed / rolled-back transaction discards buffered C-hook state completely.
    let res: Result<((), Option<_>), LoamError> = db.transaction(|tx| {
        tx.execute("UPDATE users SET name = 'Ghosted' WHERE _id = 'u2'", [])?;
        Err(LoamError::Aborted("simulated failure".to_string()))
    });
    assert!(res.is_err());

    let blocks = db.export_blocks().unwrap();
    assert_eq!(
        blocks.iter().map(|b| b.cid).collect::<Vec<_>>(),
        vec![init_cid, coalesced.cid, id_rename.cid]
    );
    let current_name: String = db
        .with_read_conn(|conn| {
            Ok(conn.query_row("SELECT name FROM users WHERE _id = 'u2'", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(current_name, "Final");
}

#[test]
fn file_backed_persistence_and_concurrent_readonly_wal_readers() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("loam_slice01.sqlite");

    let expected_cid = {
        let mut db = LoamDb::open(&db_path, NodeId([9u8; 32])).unwrap();
        db.register_collection(&users_collection()).unwrap();
        db.register_collection(&tasks_collection()).unwrap();

        let (_, block) = db
            .transaction(|tx| {
                tx.execute(
                    "INSERT INTO users (_id, name, email, bio) VALUES ('u1', 'Bob', 'b@x.com', NULL)",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO tasks (_id, user_id, title, done) VALUES ('t1', 'u1', 'Test WAL', 1)",
                    [],
                )?;
                Ok(())
            })
            .unwrap();

        let reader = db.open_reader().unwrap();
        let joined: String = reader
            .query_row(
                "SELECT u.name || ':' || t.title FROM users u JOIN tasks t ON t.user_id = u._id",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(joined, "Bob:Test WAL");

        // Reader connection enforces query_only = ON.
        assert!(reader.execute("DELETE FROM users", []).is_err());

        block.unwrap().cid
    };

    let reopened = LoamDb::open(&db_path, NodeId([9u8; 32])).unwrap();
    assert_eq!(reopened.materialized_frontier(), vec![expected_cid]);
    assert_eq!(reopened.export_blocks().unwrap().len(), 1);
}

#[test]
fn caught_statement_error_savepoint_rollback_and_schema_trailing_bytes() {
    let mut db = LoamDb::open_in_memory(NodeId([2u8; 32])).unwrap();
    let schema = users_collection();
    db.register_collection(&schema).unwrap();

    // CollectionSchema::from_bytes rejects trailing bytes.
    let mut corrupted = schema.to_bytes().unwrap();
    corrupted.push(0xFF);
    assert!(CollectionSchema::from_bytes(&corrupted).is_err());

    db.transaction(|tx| {
        tx.execute(
            "INSERT INTO users (_id, name, email, bio) VALUES ('u1', 'Alice', 'a@x.com', NULL)",
            [],
        )?;
        tx.execute(
            "INSERT INTO users (_id, name, email, bio) VALUES ('u2', 'Bob', 'b@x.com', NULL)",
            [],
        )?;
        Ok(())
    })
    .unwrap();

    let (_, block) = db
        .transaction(|tx| {
            // Raw transaction/savepoint SQL is rejected cleanly.
            assert!(matches!(
                tx.execute("SAVEPOINT raw_sp", []),
                Err(LoamError::Aborted(_))
            ));
            assert!(matches!(
                tx.execute("/* comment */ ROLLBACK", []),
                Err(LoamError::Aborted(_))
            ));

            // Valid outer update that should survive.
            tx.execute("UPDATE users SET name = 'Alice-OK' WHERE _id = 'u1'", [])?;

            // Multi-row INSERT inserts 'u_phantom' (firing preupdate_hook) then fails PK on 'u1'.
            // Caller catches the error; 'u_phantom' must NOT leak into the EventBlock!
            let stmt_err = tx.execute(
                "INSERT INTO users (_id, name, email, bio) VALUES \
                 ('u_phantom', 'Ghost', 'g@x.com', NULL), \
                 ('u1', 'Dup', 'dup@x.com', NULL)",
                [],
            );
            assert!(stmt_err.is_err());

            // Rolled-back savepoint must discard both SQLite changes and hook diffs.
            let sp_err: Result<(), LoamError> = tx.savepoint(|sp| {
                sp.execute(
                    "INSERT INTO users (_id, name, email, bio) VALUES ('u_sp', 'SP', 'sp@x.com', NULL)",
                    [],
                )?;
                sp.execute("UPDATE users SET name = 'Bob-SP' WHERE _id = 'u2'", [])?;
                Err(LoamError::Aborted("abort savepoint".to_string()))
            });
            assert!(sp_err.is_err());

            Ok(())
        })
        .unwrap();

    let block = block.expect("outer update to u1 committed");
    assert_eq!(block.mutations.len(), 1);
    assert_eq!(
        block.mutations.get(&DocKey::new("users", "u1")),
        Some(&DocOp::Upsert(BTreeMap::from([(
            "name".to_string(),
            Value::Text("Alice-OK".to_string()),
        )])))
    );
    assert!(
        !block
            .mutations
            .contains_key(&DocKey::new("users", "u_phantom"))
    );
    assert!(!block.mutations.contains_key(&DocKey::new("users", "u_sp")));
    assert!(!block.mutations.contains_key(&DocKey::new("users", "u2")));

    let names: Vec<(String, String)> = db
        .with_read_conn(|conn| {
            let mut stmt = conn.prepare("SELECT _id, name FROM users ORDER BY _id ASC")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>().map_err(LoamError::from)
        })
        .unwrap();
    assert_eq!(
        names,
        vec![
            ("u1".to_string(), "Alice-OK".to_string()),
            ("u2".to_string(), "Bob".to_string()),
        ]
    );
}
