use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::{DocOp, FieldType, Fields, Hlc, Id, ManualClock, NodeId, Value};
use loam_db::rusqlite::params;
use loam_db::{
    CollectionSchema, FieldDef, IndexDef, LoamConfig, LoamDb, LoamError, Reader, Writer,
};

fn users_schema() -> CollectionSchema {
    CollectionSchema::new("users")
        .field(FieldDef::new("name", FieldType::Text, false))
        .field(FieldDef::new("score", FieldType::Integer, false))
        .field(FieldDef::new("bio", FieldType::Text, true))
        .index(IndexDef::new("idx_users_name", vec!["name"]))
}

fn notes_schema() -> CollectionSchema {
    CollectionSchema::new("notes")
        .field(FieldDef::new("user_id", FieldType::Text, false))
        .field(FieldDef::new("body", FieldType::Text, false))
}

#[test]
fn present_tables_inline_metadata_and_reject_forbidden_constraints() {
    let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).expect("open");

    assert!(matches!(
        db.register_collection(
            &CollectionSchema::new("bad_unique")
                .field(FieldDef::new("email", FieldType::Text, false).unique())
        ),
        Err(LoamError::InvalidSchema(_))
    ));
    assert!(matches!(
        db.register_collection(
            &CollectionSchema::new("bad_fk").field(
                FieldDef::new("user_id", FieldType::Text, false).foreign_key("users", "_id")
            )
        ),
        Err(LoamError::InvalidSchema(_))
    ));
    for reserved in ["_id", "_loam_hlc", "_loam_custom"] {
        assert!(matches!(
            db.register_collection(&CollectionSchema::new("bad_col").field(FieldDef::new(
                reserved,
                FieldType::Text,
                false
            ))),
            Err(LoamError::InvalidSchema(_))
        ));
    }

    db.register_collection(&users_schema())
        .expect("register users");
    db.register_collection(
        &CollectionSchema::new("prefs")
            .with_replicated(false)
            .field(FieldDef::new("theme", FieldType::Text, false)),
    )
    .expect("register local prefs");

    let user_cols: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('users') ORDER BY cid",
            [],
            |r| r.get(0),
        )
        .expect("pragma users");
    assert_eq!(
        user_cols,
        vec![
            "_id",
            "_loam_hlc",
            "_loam_peer",
            "_loam_flags",
            "_loam_deltas",
            "name",
            "score",
            "bio",
        ]
    );

    let local_cols: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('prefs') ORDER BY cid",
            [],
            |r| r.get(0),
        )
        .expect("pragma prefs");
    assert_eq!(local_cols, vec!["_id", "theme"]);

    // `<collection>_meta` uses indexed SEARCH (not table SCAN) and surfaces CRDT metadata.
    let plan: Vec<String> = db
        .sql_query(
            "EXPLAIN QUERY PLAN SELECT * FROM users_meta WHERE _id = ?1",
            params!["u1"],
            |r| r.get(3),
        )
        .expect("explain meta");
    assert!(plan.iter().any(|s| s.contains("SEARCH")));
    assert!(!plan.iter().any(|s| s.contains("SCAN")));

    db.put(
        &Id::raw("users", "u1"),
        &Fields::new().set("name", "Ada").set("score", 10i64),
    )
    .expect("put user");
    let meta = db
        .meta(&Id::raw("users", "u1"))
        .expect("meta")
        .expect("present");
    assert!(meta.is_live && !meta.is_stable);
    assert_eq!(meta.updated_by, NodeId([1u8; 32]));
}

#[test]
fn multi_collection_tx_coalesces_diffs_elides_noops_and_chains_frontier() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(NodeId([2u8; 32])).with_clock(clock))
            .expect("open");
    db.register_collection(&users_schema()).expect("users");
    db.register_collection(&notes_schema()).expect("notes");
    db.register_collection(
        &CollectionSchema::new("scratch")
            .with_replicated(false)
            .field(FieldDef::new("text", FieldType::Text, false)),
    )
    .expect("scratch");

    // 1. Mixed replicated + local writes in one tx produce one EventBlock containing only replicated ops.
    db.tx(|tx| {
        tx.put(
            &Id::raw("users", "u1"),
            &Fields::new().set("name", "Ada").set("score", 1i64),
        )?;
        tx.sql_exec(
            "INSERT INTO notes (_id, user_id, body) VALUES (?1, ?2, ?3)",
            params!["n1", "u1", "hello"],
        )?;
        tx.put(
            &Id::raw("scratch", "s1"),
            &Fields::new().set("text", "local"),
        )?;
        Ok(())
    })
    .expect("tx 1");

    let blocks = db.export_blocks().expect("export");
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].parents.is_empty());
    assert_eq!(blocks[0].mutations.len(), 2);
    assert_eq!(db.materialized_frontier(), vec![blocks[0].cid]);

    // 2. Coalescing: multiple updates, vanishing insert+delete, and round-trip _id rename.
    db.tx(|tx| {
        tx.patch(&Id::raw("users", "u1"), Fields::new().set("score", 2i64))?;
        tx.patch(&Id::raw("users", "u1"), Fields::new().set("score", 5i64))?;
        tx.put(
            &Id::raw("users", "ephemeral"),
            &Fields::new().set("name", "Temp").set("score", 0i64),
        )?;
        tx.delete(&Id::raw("users", "ephemeral"))?;
        Ok(())
    })
    .expect("tx 2");

    let blocks = db.export_blocks().expect("export 2");
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1].parents, vec![blocks[0].cid]);
    assert_eq!(blocks[1].hlc_ts, Hlc::new(1_700_000_000_000, 1));
    assert_eq!(
        blocks[1].mutations,
        BTreeMap::from([(
            Id::raw("users", "u1"),
            DocOp::Upsert(BTreeMap::from([("score".to_owned(), Value::Integer(5))])),
        )])
    );

    // 3. No-op update and round-trip _id rename emit zero EventBlocks.
    db.tx(|tx| {
        tx.patch(&Id::raw("users", "u1"), Fields::new().set("score", 5i64))?;
        tx.sql_exec("UPDATE users SET _id = 'u1-tmp' WHERE _id = 'u1'", [])?;
        tx.sql_exec("UPDATE users SET _id = 'u1' WHERE _id = 'u1-tmp'", [])?;
        Ok(())
    })
    .expect("noop tx");
    assert_eq!(db.export_blocks().expect("export 3").len(), 2);

    // 4. Permanent _id rename decomposes into DeleteDoc + Upsert.
    db.tx(|tx| {
        tx.sql_exec("UPDATE users SET _id = 'u2' WHERE _id = 'u1'", [])?;
        Ok(())
    })
    .expect("rename tx");
    let blocks = db.export_blocks().expect("export 4");
    assert_eq!(blocks.len(), 3);
    assert_eq!(
        blocks[2].mutations.get(&Id::raw("users", "u1")),
        Some(&DocOp::DeleteDoc)
    );
    assert!(matches!(
        blocks[2].mutations.get(&Id::raw("users", "u2")),
        Some(DocOp::Upsert(_))
    ));
}

#[test]
fn savepoints_statement_errors_and_rollback_preserve_state_and_hooks() {
    let mut db = LoamDb::open_in_memory(NodeId([3u8; 32])).expect("open");
    db.register_collection(&users_schema()).expect("users");

    db.put(
        &Id::raw("users", "u1"),
        &Fields::new().set("name", "Ada").set("score", 10i64),
    )
    .expect("seed");
    let baseline_blocks = db.export_blocks().expect("export").len();

    // 1. Aborted transaction rolls back SQLite, dormant state, and hook buffers.
    let err: Result<(), LoamError> = db.tx(|tx| {
        tx.delete(&Id::raw("users", "u1"))?;
        Err(LoamError::Aborted("cancel".into()))
    });
    assert!(matches!(err, Err(LoamError::Aborted(_))));
    assert!(db.get(&Id::raw("users", "u1")).expect("get").is_some());
    assert_eq!(db.export_blocks().expect("export").len(), baseline_blocks);

    // 2. Caught statement error inside tx does not leak partial rows, and nested savepoints
    //    merge/rollback delta undo frames cleanly.
    db.tx(|tx| {
        let _ = tx.sql_exec(
            "INSERT INTO users (_id, name, score) VALUES ('ok-before-dup', 'X', 1), ('u1', 'Dup', 2)",
            [],
        );

        let outer_abort: Result<(), LoamError> = tx.savepoint(|sp1| {
            sp1.patch(&Id::raw("users", "u1"), Fields::new().set("score", 50i64))?;
            sp1.savepoint(|sp2| {
                sp2.put(
                    &Id::raw("users", "u2"),
                    &Fields::new().set("name", "Grace").set("score", 20i64),
                )?;
                Ok(())
            })?;
            Err(LoamError::Aborted("revert sp1".into()))
        });
        assert!(outer_abort.is_err());

        tx.savepoint(|sp| {
            sp.patch(&Id::raw("users", "u1"), Fields::new().set("score", 99i64))?;
            let inner: Result<(), LoamError> = sp.savepoint(|sp_del| {
                sp_del.delete(&Id::raw("users", "u1"))?;
                Err(LoamError::Aborted("keep u1".into()))
            });
            assert!(inner.is_err());
            Ok(())
        })?;
        Ok(())
    })
    .expect("nested savepoint tx");

    assert!(
        db.get(&Id::raw("users", "ok-before-dup"))
            .expect("get")
            .is_none()
    );
    assert!(db.get(&Id::raw("users", "u2")).expect("get").is_none());
    assert_eq!(
        db.get(&Id::raw("users", "u1"))
            .expect("get")
            .unwrap()
            .get("score"),
        Some(&Value::Integer(99))
    );
    let last = db.export_blocks().expect("export").pop().unwrap();
    assert_eq!(
        last.mutations,
        BTreeMap::from([(
            Id::raw("users", "u1"),
            DocOp::Upsert(BTreeMap::from([("score".to_owned(), Value::Integer(99))])),
        )])
    );

    // 3. Panic inside db.tx rolls back cleanly and leaves db usable.
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.tx(|tx| -> Result<(), LoamError> {
            tx.put(
                &Id::raw("users", "panicked"),
                &Fields::new().set("name", "Boom").set("score", 0i64),
            )?;
            panic!("simulated crash");
        });
    }));
    assert!(panic_res.is_err());
    assert!(
        db.get(&Id::raw("users", "panicked"))
            .expect("get")
            .is_none()
    );
}

#[test]
fn dynamic_crud_update_patch_and_error_paths() {
    fn read_name<R: Reader>(store: &R, id: &Id) -> Result<Option<String>, LoamError> {
        Ok(store.get(id)?.and_then(|d| {
            d.get("name").and_then(|v| match v {
                Value::Text(s) => Some(s.clone()),
                _ => None,
            })
        }))
    }

    fn bump_score<W: Writer>(store: &mut W, id: &Id) -> Result<(), LoamError> {
        store.update(id, |f| {
            let cur = match f.get("score") {
                Some(Value::Integer(n)) => *n,
                _ => 0,
            };
            f.insert("score".to_owned(), Value::Integer(cur + 1));
        })?;
        Ok(())
    }

    let mut db = LoamDb::open_in_memory(NodeId([4u8; 32])).expect("open");
    db.register_collection(&users_schema()).expect("users");

    let id = db
        .create_raw(
            "users",
            &Fields::new()
                .set("name", "Linus")
                .set("score", 1i64)
                .set("bio", "kernel"),
        )
        .expect("create_raw");
    assert_eq!(read_name(&db, &id).expect("read").as_deref(), Some("Linus"));

    bump_score(&mut db, &id).expect("update");
    assert_eq!(
        db.get(&id).unwrap().unwrap().get("score"),
        Some(&Value::Integer(2))
    );

    // Removing a nullable key in update persists Value::Null.
    db.update(&id, |f| {
        f.remove("bio");
    })
    .expect("clear bio");
    assert_eq!(db.get(&id).unwrap().unwrap().get("bio"), Some(&Value::Null));

    // Patching missing doc returns false; unknown field/collection and empty IDs error cleanly.
    assert!(
        !db.patch(
            &Id::raw("users", "missing"),
            Fields::new().set("score", 1i64)
        )
        .unwrap()
    );
    assert!(matches!(
        db.patch(&id, Fields::new().set("ghost", 1i64)),
        Err(LoamError::UnknownSchemaItem(_))
    ));
    assert!(matches!(
        db.create_raw("unknown", &Fields::new()),
        Err(LoamError::UnknownSchemaItem(_))
    ));
    assert!(matches!(
        db.put(
            &Id::raw("users", ""),
            &Fields::new().set("name", "X").set("score", 1i64)
        ),
        Err(LoamError::InvalidSchema(_))
    ));
    assert!(matches!(
        db.sql_exec(
            "INSERT INTO users (_id, name, score) VALUES ('bad', 'X', 'not-int')",
            []
        ),
        Err(LoamError::Sqlite(_))
    ));

    assert!(db.delete(&id).expect("first delete"));
    assert!(!db.delete(&id).expect("second delete"));
}
