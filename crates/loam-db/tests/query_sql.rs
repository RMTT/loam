use std::collections::BTreeMap;

use loam_core::{DocOp, FieldType, Fields, Id, NodeId, Value};
use loam_db::rusqlite::{named_params, params};
use loam_db::{CollectionSchema, FieldDef, LoamDb, LoamError, Reader, Writer};
use tempfile::tempdir;

fn tasks_schema() -> CollectionSchema {
    CollectionSchema::new("tasks")
        .field(FieldDef::new("project", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("votes", FieldType::Integer, false))
        .field(FieldDef::new("done", FieldType::Integer, false))
}

fn drafts_schema() -> CollectionSchema {
    CollectionSchema::new("drafts")
        .with_replicated(false)
        .field(FieldDef::new("note", FieldType::Text, false))
}

fn seed_tasks(db: &mut LoamDb) {
    db.register_collection(&tasks_schema()).expect("tasks");
    db.register_collection(&drafts_schema()).expect("drafts");
    db.tx(|tx| {
        for (id, project, title, votes, done) in [
            ("t1", "p1", "Alpha", 10i64, 0i64),
            ("t2", "p1", "what?1", 30, 0),
            ("t3", "p1", "Gamma", 20, 1),
            ("t4", "p2", "Delta", 40, 0),
        ] {
            tx.put(
                &Id::raw("tasks", id),
                &Fields::new()
                    .set("project", project)
                    .set("title", title)
                    .set("votes", votes)
                    .set("done", done),
            )?;
        }
        tx.put(&Id::raw("drafts", "t1"), &Fields::new().set("note", "wip"))?;
        Ok(())
    })
    .expect("seed");
}

#[test]
fn fluent_query_filter_order_pagination_first_count_and_validation() {
    fn count_open<R: Reader>(store: &R, project: &str) -> Result<usize, LoamError> {
        store
            .query_raw("tasks")
            .filter("project = ?1", params![project])
            .filter("done = ?1", params![0i64])
            .count()
    }

    let dir = tempdir().expect("tempdir");
    let mut db = LoamDb::open(dir.path().join("query.db"), NodeId([1u8; 32])).expect("open");
    seed_tasks(&mut db);
    let reader = db.open_reader().expect("reader");

    // Symmetric count across LoamDb and WAL LoamReader.
    assert_eq!(count_open(&db, "p1").unwrap(), 2);
    assert_eq!(count_open(&reader, "p1").unwrap(), 2);

    // Chained `?1` renumbering skips string literals (`'what?1'`), trailing `--` comments stay safe,
    // and offset-without-limit / limit(0) / named_params! all behave consistently.
    let matched = reader
        .query_raw("tasks")
        .filter(
            "title = 'what?1' OR project = ?1 -- filter comment",
            params!["p1"],
        )
        .filter("votes >= ?1", params![10i64])
        .order_by("votes DESC -- order comment")
        .order_by("_id ASC")
        .offset(1)
        .fetch()
        .expect("fetch offset");
    let ids: Vec<&str> = matched.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, vec!["t3", "t1"]);

    let named = db
        .query_raw("tasks")
        .filter(
            "project = :p AND votes > :min",
            named_params! { ":p": "p1", ":min": 15i64 },
        )
        .order_by("votes DESC")
        .first()
        .expect("first named")
        .expect("some");
    assert_eq!(named.id.as_str(), "t2");

    assert!(
        db.query_raw("tasks")
            .limit(0)
            .first()
            .expect("limit 0")
            .is_none()
    );

    // LoamTx queries observe uncommitted writes.
    db.tx(|tx| {
        tx.put(
            &Id::raw("tasks", "t5"),
            &Fields::new()
                .set("project", "p1")
                .set("title", "Uncommitted")
                .set("votes", 5i64)
                .set("done", 0i64),
        )?;
        assert_eq!(count_open(tx, "p1")?, 3);
        Ok(())
    })
    .expect("tx query");

    // Invalid builder clauses & unregistered collections return typed errors.
    assert!(matches!(
        db.query_raw("missing").fetch(),
        Err(LoamError::UnknownSchemaItem(_))
    ));
    assert!(matches!(
        db.query_raw("tasks").filter("   ", []).fetch(),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        db.query_raw("tasks").order_by("   ").fetch(),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        db.query_raw("tasks")
            .filter("project = :p", named_params! { ":p": "p1" })
            .filter("title = :p", named_params! { ":p": "Alpha" })
            .fetch(),
        Err(LoamError::InvalidQuery(_))
    ));
}

#[test]
fn readonly_sql_queries_joins_and_guard_safety_across_db_tx_and_reader() {
    let dir = tempdir().expect("tempdir");
    let mut db = LoamDb::open(dir.path().join("sql_read.db"), NodeId([2u8; 32])).expect("open");
    seed_tasks(&mut db);
    let reader = db.open_reader().expect("reader");

    // Replicated + local-only JOIN and `<col>_meta` views work symmetrically across Db, Tx, Reader.
    let join_sql = "SELECT t.title || ':' || d.note FROM tasks t JOIN drafts d ON d._id = t._id WHERE t._id = ?1";
    assert_eq!(
        db.sql_query_one(join_sql, params!["t1"], |r| r.get::<_, String>(0))
            .unwrap()
            .as_deref(),
        Some("Alpha:wip")
    );
    assert_eq!(
        reader
            .sql_query_one(join_sql, params!["t1"], |r| r.get::<_, String>(0))
            .unwrap()
            .as_deref(),
        Some("Alpha:wip")
    );

    // Mutations, DDL, PRAGMA, and multi-stmt SQL are rejected without poisoning transactions.
    for bad_read in [
        "UPDATE tasks SET votes = 999 WHERE _id = 't1'",
        "CREATE TABLE evil (x INT)",
        "PRAGMA query_only = OFF",
        "; SELECT 1",
    ] {
        assert!(db.sql_query(bad_read, [], |_| Ok(())).is_err());
        assert!(reader.sql_query(bad_read, [], |_| Ok(())).is_err());
    }

    db.tx(|tx| {
        assert!(tx.sql_query("DELETE FROM tasks", [], |_| Ok(())).is_err());
        let cnt: i64 = tx
            .sql_query_one("SELECT COUNT(*) FROM tasks_meta", [], |r| r.get(0))?
            .unwrap();
        assert_eq!(cnt, 4);
        Ok(())
    })
    .expect("tx survives rejected readonly sql");

    // Panicking inside a `sql_query` callback restores `query_only = OFF` for subsequent writes.
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.sql_query(
            "SELECT _id FROM tasks",
            [],
            |_| -> loam_db::rusqlite::Result<()> {
                panic!("callback panic");
            },
        );
    }));
    assert!(panicked.is_err());
    db.patch(&Id::raw("tasks", "t1"), Fields::new().set("votes", 11i64))
        .expect("writes still work after sql_query panic");
}

#[test]
fn writer_sql_exec_captures_bulk_changes_and_rejects_returning_and_tx_control() {
    fn boost_open<W: Writer>(store: &mut W, project: &str) -> Result<usize, LoamError> {
        store.sql_exec(
            "UPDATE tasks SET votes = votes + 5 WHERE project = ?1 AND done = 0",
            params![project],
        )
    }

    let mut db = LoamDb::open_in_memory(NodeId([3u8; 32])).expect("open");
    seed_tasks(&mut db);
    let initial_blocks = db.sync().export_since(&[]).expect("export").len();

    // Bulk UPDATE via Writer::sql_exec captures per-row diffs in one EventBlock.
    let changed = boost_open(&mut db, "p1").expect("boost");
    assert_eq!(changed, 2);
    let blocks = db.sync().export_since(&[]).expect("export");
    assert_eq!(blocks.len(), initial_blocks + 1);
    assert_eq!(
        blocks.last().unwrap().mutations,
        BTreeMap::from([
            (
                Id::raw("tasks", "t1"),
                DocOp::Upsert(BTreeMap::from([("votes".to_owned(), Value::Integer(15))])),
            ),
            (
                Id::raw("tasks", "t2"),
                DocOp::Upsert(BTreeMap::from([("votes".to_owned(), Value::Integer(35))])),
            ),
        ])
    );

    // Local-only bulk UPDATE emits no EventBlock; UPDATE ... RETURNING is rejected before stepping.
    db.sql_exec("UPDATE drafts SET note = 'updated'", [])
        .expect("local exec");
    assert_eq!(
        db.sync().export_since(&[]).expect("export").len(),
        initial_blocks + 1
    );

    db.tx(|tx| {
        assert!(matches!(
            tx.sql_exec(
                "UPDATE tasks SET votes = 999 WHERE _id = 't1' RETURNING _id",
                []
            ),
            Err(LoamError::InvalidQuery(_))
        ));
        assert!(matches!(
            tx.sql_exec("ROLLBACK", []),
            Err(LoamError::Aborted(_))
        ));
        Ok(())
    })
    .expect("tx");
    assert_eq!(
        db.get(&Id::raw("tasks", "t1"))
            .unwrap()
            .unwrap()
            .get("votes"),
        Some(&Value::Integer(15)),
        "rejected RETURNING statement must not mutate Present Table"
    );
}

#[test]
fn sql_exec_guards_clauses_authorizer_empty_id_and_duplicate_named_params() {
    let mut db = LoamDb::open_in_memory(NodeId([0x04; 32])).expect("open");
    seed_tasks(&mut db);

    for bad_sql in [
        "INSERT OR ROLLBACK INTO tasks (_id, project, title, votes, done) VALUES ('bad', 'p', 't', 1, 0)",
        "UPDATE OR FAIL tasks SET votes = 9 WHERE _id = 't1'",
        "PRAGMA writable_schema = ON",
        "ATTACH DATABASE ':memory:' AS aux",
        "VACUUM",
        "CREATE TABLE evil (x INT)",
        "DROP TABLE tasks",
        "UPDATE '_loam_authority' SET value = 'pwnd'",
        "INSERT INTO '_loam_authority' (key, version, deleted, value) VALUES ('k', 1, 0, '1')",
    ] {
        assert!(
            matches!(db.sql_exec(bad_sql, []), Err(LoamError::InvalidQuery(_))),
            "expected InvalidQuery for `{bad_sql}`"
        );
    }

    // Empty `_id` rejected by hook & CHECK constraint.
    assert!(
        db.sql_exec(
            "INSERT INTO tasks (_id, project, title, votes, done) VALUES ('', 'p', 'empty', 1, 0)",
            [],
        )
        .is_err()
    );

    // Duplicate named parameter on the very first `.filter(...)` call is rejected cleanly.
    let dup_err = db
        .query_raw("tasks")
        .filter(
            "project = :p OR title = :p",
            named_params! { ":p": "alpha", ":p": "beta" },
        )
        .fetch()
        .expect_err("duplicate named params on first filter must fail");
    assert!(matches!(dup_err, LoamError::InvalidQuery(_)));
}
