use std::collections::BTreeMap;
use std::sync::Arc;

use loam::{
    CollectionSchema, Doc, DocOp, FieldDef, FieldType, Fields, Id, LoamConfig, LoamDb, LoamError,
    ManualClock, NodeId, Reader, Value, Writer, collection, named_params, params,
};

#[collection("projects")]
#[derive(Debug, Clone, PartialEq)]
struct Project {
    #[loam(index)]
    code: String,
    name: String,
}

#[collection("tasks", index("idx_tasks_proj_votes", "project_id", "votes"))]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    project_id: Id<Project>,
    title: String,
    votes: i64,
    done: bool,
    tag: Option<String>,
}

#[collection("ui_drafts", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct UiDraft {
    draft_note: String,
}

fn count_open_tasks<R: Reader>(store: &R, project_id: &Id<Project>) -> Result<usize, LoamError> {
    store
        .query::<Task>()
        .filter("project_id = ?1", params![project_id.as_str()])
        .filter("done = ?1", params![false])
        .count()
}

#[test]
fn fluent_typed_and_dynamic_query_filter_order_pagination_first_and_count() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("slice_05_query.sqlite");
    let clock = Arc::new(ManualClock::new(1_700_500_000_000));

    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([1u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .unwrap();
    db.register::<Project>().unwrap();
    db.register::<Task>().unwrap();
    db.register_collection(
        &CollectionSchema::new("metrics")
            .field(FieldDef::new("label", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false))
            .field(FieldDef::new("note", FieldType::Text, true)),
    )
    .unwrap();

    let proj_a = db
        .create(&Project {
            code: "ALPHA".to_string(),
            name: "Alpha".to_string(),
        })
        .unwrap();
    let proj_b = db
        .create(&Project {
            code: "BETA".to_string(),
            name: "Beta".to_string(),
        })
        .unwrap();

    let fixtures = [
        (&proj_a, "A-low", 10, false, Some("core")),
        (&proj_a, "A-mid", 25, false, Some("sql")),
        (&proj_a, "A-high", 50, false, Some("core")),
        (&proj_a, "A-done", 90, true, None),
        (&proj_b, "B-only", 40, false, Some("core")),
    ];
    for (pid, title, votes, done, tag) in fixtures {
        db.create(&Task {
            project_id: pid.clone(),
            title: title.to_string(),
            votes,
            done,
            tag: tag.map(str::to_string),
        })
        .unwrap();
    }

    // Unfiltered count and fetch.
    assert_eq!(db.query::<Task>().count().unwrap(), 5);
    assert_eq!(db.query::<Task>().fetch().unwrap().len(), 5);

    // Parameterized filter + ordering + pagination (limit + offset).
    let page = db
        .query::<Task>()
        .filter(
            "project_id = ?1 AND done = ?2",
            params![proj_a.as_str(), false],
        )
        .order_by("votes DESC")
        .limit(2)
        .offset(1)
        .fetch()
        .unwrap();
    let titles: Vec<&str> = page.iter().map(|d| d.title.as_str()).collect();
    assert_eq!(titles, vec!["A-mid", "A-low"]);

    // Offset without limit works cleanly (SQLite requires LIMIT -1 OFFSET N).
    let skipped = db
        .query::<Task>()
        .filter("project_id = ?1", params![proj_a.as_str()])
        .order_by("votes ASC")
        .offset(2)
        .fetch()
        .unwrap();
    let skipped_titles: Vec<&str> = skipped.iter().map(|d| d.title.as_str()).collect();
    assert_eq!(skipped_titles, vec!["A-high", "A-done"]);

    // Chained .filter() calls renumber ?1 placeholders cleanly and work across statements.
    let mut builder = db.query::<Task>().order_by("votes DESC");
    {
        let min_votes = 20i64;
        builder = builder
            .filter("project_id = ?1", params![proj_a.as_str()])
            .filter("votes >= ?1 AND done = ?2", params![min_votes, false]);
    }
    let chained = builder.fetch().unwrap();
    let chained_titles: Vec<&str> = chained.iter().map(|d| d.title.as_str()).collect();
    assert_eq!(chained_titles, vec!["A-high", "A-mid"]);

    // Named parameters work in .filter().
    let named = db
        .query::<Task>()
        .filter(
            "project_id = :pid AND votes >= :min",
            named_params! { ":pid": proj_a.as_str(), ":min": 50i64 },
        )
        .order_by("votes ASC")
        .fetch()
        .unwrap();
    let named_titles: Vec<&str> = named.iter().map(|d| d.title.as_str()).collect();
    assert_eq!(named_titles, vec!["A-high", "A-done"]);

    // Empty params array `[]` works for parameterless filters.
    assert_eq!(
        db.query::<Task>().filter("done = 1", []).count().unwrap(),
        1
    );

    // .first() respects ordering and offset, returns None on empty match or limit(0).
    let top_open = db
        .query::<Task>()
        .filter("done = ?1", params![false])
        .order_by("votes DESC")
        .first()
        .unwrap()
        .expect("top open task exists");
    assert_eq!(top_open.title, "A-high");

    let second_open = db
        .query::<Task>()
        .filter("done = ?1", params![false])
        .order_by("votes DESC")
        .offset(1)
        .first()
        .unwrap()
        .expect("second open task exists");
    assert_eq!(second_open.title, "B-only");

    assert!(
        db.query::<Task>()
            .filter("votes > ?1", params![1000i64])
            .first()
            .unwrap()
            .is_none()
    );
    assert!(
        db.query::<Task>()
            .order_by("votes DESC")
            .limit(0)
            .first()
            .unwrap()
            .is_none()
    );

    // .count() counts total matching rows ignoring pagination.
    assert_eq!(
        db.query::<Task>()
            .filter("project_id = ?1", params![proj_a.as_str()])
            .order_by("votes DESC")
            .limit(1)
            .offset(1)
            .count()
            .unwrap(),
        4
    );

    // Dynamic query_raw(name) returns Doc (= Doc<Fields>) with full builder parity.
    for (id, label, score, note) in [
        ("m1", "latency", 120i64, Some("p99")),
        ("m2", "throughput", 500i64, None),
        ("m3", "memory", 250i64, Some("rss")),
    ] {
        let mut f = Fields::new().set("label", label).set("score", score);
        if let Some(n) = note {
            f.insert_value("note", n);
        }
        db.put(&Id::raw("metrics", id), &f).unwrap();
    }

    let raw_page: Vec<Doc> = db
        .query_raw("metrics")
        .filter("score >= ?1", [200i64])
        .order_by("score DESC")
        .limit(1)
        .offset(1)
        .fetch()
        .unwrap();
    assert_eq!(raw_page.len(), 1);
    assert_eq!(raw_page[0].id, Id::raw("metrics", "m3"));
    assert_eq!(
        raw_page[0].get("label"),
        Some(&Value::Text("memory".to_string()))
    );
    assert_eq!(
        raw_page[0].get("note"),
        Some(&Value::Text("rss".to_string()))
    );
    assert_eq!(
        db.query_raw("metrics")
            .filter("score >= ?1", [200i64])
            .count()
            .unwrap(),
        2
    );
    let top_metric: Doc = db
        .query_raw("metrics")
        .order_by("score DESC")
        .first()
        .unwrap()
        .expect("top metric");
    assert_eq!(top_metric.id, Id::raw("metrics", "m2"));
    assert_eq!(top_metric.get("note"), Some(&Value::Null));

    // Works identically on LoamTx, concurrent WAL LoamReader, and generic &impl Reader!
    assert_eq!(count_open_tasks(&db, &proj_a).unwrap(), 3);

    let reader = db.open_reader().unwrap();
    assert_eq!(count_open_tasks(&reader, &proj_a).unwrap(), 3);
    assert_eq!(
        reader
            .query_raw("metrics")
            .filter("label = ?1", ["latency"])
            .first()
            .unwrap()
            .unwrap()
            .id,
        Id::raw("metrics", "m1")
    );

    db.tx(|tx| {
        tx.create(&Task {
            project_id: proj_a.clone(),
            title: "A-in-tx".to_string(),
            votes: 75,
            done: false,
            tag: None,
        })?;
        // Uncommitted write visible to tx.query() and generic &impl Reader on tx.
        assert_eq!(count_open_tasks(tx, &proj_a)?, 4);
        assert_eq!(
            tx.query::<Task>()
                .filter("done = ?1", params![false])
                .order_by("votes DESC")
                .first()?
                .unwrap()
                .title,
            "A-in-tx"
        );
        Ok(())
    })
    .unwrap();

    // Unregistered collection errors cleanly.
    assert!(matches!(
        db.query_raw("no_such_collection").fetch(),
        Err(LoamError::UnknownSchemaItem(_))
    ));
    assert!(matches!(
        db.query_raw("no_such_collection").count(),
        Err(LoamError::UnknownSchemaItem(_))
    ));
}

fn joined_task_summary<R: Reader>(
    store: &R,
    project_code: &str,
) -> Result<Vec<(String, String, i64)>, LoamError> {
    store.sql_query(
        "SELECT p.code, t.title, t.votes
         FROM tasks t
         JOIN projects p ON p._id = t.project_id
         WHERE p.code = ?1
         ORDER BY t.votes DESC",
        params![project_code],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
}

#[test]
fn symmetric_readonly_sql_query_and_sql_query_one_across_db_tx_and_reader() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("slice_05_sql_query.sqlite");
    let clock = Arc::new(ManualClock::new(1_700_600_000_000));

    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([2u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .unwrap();
    db.register::<Project>().unwrap();
    db.register::<Task>().unwrap();
    db.register::<UiDraft>().unwrap();

    let proj_id = db
        .create(&Project {
            code: "LOAM".to_string(),
            name: "Loam DB".to_string(),
        })
        .unwrap();
    let t1_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "Query builder".to_string(),
            votes: 12,
            done: false,
            tag: Some("what?1".to_string()),
        })
        .unwrap();
    let t2_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "SQL escape hatch".to_string(),
            votes: 28,
            done: true,
            tag: None,
        })
        .unwrap();
    db.put(
        &UiDraft::id(t1_id.as_str()),
        &UiDraft {
            draft_note: "local-wip".to_string(),
        },
    )
    .unwrap();

    // Verify placeholder shifting skips single-quoted string literals like 'what?1'.
    let literal_match = db
        .query::<Task>()
        .filter("project_id = ?1", params![proj_id.as_str()])
        .filter("tag = 'what?1' AND votes >= ?1", params![10i64])
        .fetch()
        .unwrap();
    assert_eq!(literal_match.len(), 1);
    assert_eq!(literal_match[0].id, t1_id);

    // Invalid query builder arguments return InvalidQuery cleanly.
    assert!(matches!(
        db.query::<Task>().filter("   ", []).fetch(),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        db.query::<Task>().order_by(" ").fetch(),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        db.query::<Task>()
            .filter("votes >= ?1", params![1i64])
            .filter("done = :d", named_params! { ":d": false })
            .fetch(),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        db.query::<Task>()
            .filter("votes >= :v", named_params! { ":v": 1i64 })
            .filter("votes <= :v", named_params! { ":v": 100i64 })
            .fetch(),
        Err(LoamError::InvalidQuery(_))
    ));

    // Cross-Collection JOINs + aggregations + <collection>_meta view on LoamDb.
    let expected_join = vec![
        ("LOAM".to_string(), "SQL escape hatch".to_string(), 28),
        ("LOAM".to_string(), "Query builder".to_string(), 12),
    ];
    assert_eq!(joined_task_summary(&db, "LOAM").unwrap(), expected_join);

    let total_votes: Option<i64> = db
        .sql_query_one(
            "SELECT SUM(votes) FROM tasks WHERE project_id = ?1",
            params![proj_id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total_votes, Some(40));

    let missing_row: Option<String> = db
        .sql_query_one(
            "SELECT title FROM tasks WHERE _id = ?1",
            params!["missing"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(missing_row, None);

    // Replicated + local-only JOIN + <collection>_meta view.
    let meta_joined: Option<(String, String, i64)> = db
        .sql_query_one(
            "SELECT t.title, d.draft_note, m.is_stable
             FROM tasks t
             JOIN ui_drafts d ON d._id = t._id
             JOIN tasks_meta m ON m._id = t._id
             WHERE t._id = ?1",
            params![t1_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        meta_joined,
        Some(("Query builder".to_string(), "local-wip".to_string(), 0))
    );

    // Identical queries work on concurrent WAL LoamReader.
    let reader = db.open_reader().unwrap();
    assert_eq!(joined_task_summary(&reader, "LOAM").unwrap(), expected_join);
    let reader_meta: Option<(Vec<u8>, i64)> = reader
        .sql_query_one(
            "SELECT updated_by, is_stable FROM tasks_meta WHERE _id = ?1",
            params![t2_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(reader_meta, Some((vec![2u8; 32], 0)));

    // Identical queries work inside LoamTx and observe uncommitted writes.
    db.tx(|tx| {
        tx.create(&Task {
            project_id: proj_id.clone(),
            title: "In-tx task".to_string(),
            votes: 100,
            done: false,
            tag: None,
        })?;
        let in_tx = joined_task_summary(tx, "LOAM")?;
        assert_eq!(in_tx.len(), 3);
        assert_eq!(in_tx[0].1, "In-tx task");

        // Reject mutating & transaction-control SQL inside tx.sql_query / tx.sql_query_one!
        assert!(matches!(
            tx.sql_query("DELETE FROM tasks", [], |r| r.get::<_, i64>(0)),
            Err(LoamError::ReadOnly(_))
        ));
        assert!(matches!(
            tx.sql_query_one("UPDATE tasks SET votes = 0 RETURNING _id", [], |r| r
                .get::<_, String>(0),),
            Err(LoamError::ReadOnly(_))
        ));
        assert!(matches!(
            tx.sql_query("ROLLBACK", [], |r| r.get::<_, i64>(0)),
            Err(LoamError::ReadOnly(_))
        ));
        assert!(
            tx.sql_query("SELECT 1; DELETE FROM tasks", [], |r| r.get::<_, i64>(0))
                .is_err()
        );
        // Subsequent writes inside the same tx still work after rejected sql_query!
        tx.patch(&t1_id, Fields::new().set("votes", 15))?;
        Ok(())
    })
    .unwrap();
    assert_eq!(db.get(&t1_id).unwrap().unwrap().votes, 15);

    // Read-only rejection on both LoamDb and LoamReader for mutations, DDL, PRAGMA, tx-control, multi-stmt.
    let forbidden_sqls = [
        "DELETE FROM tasks",
        "UPDATE tasks SET votes = 0",
        "INSERT INTO projects (_id, code, name) VALUES ('x', 'X', 'X') RETURNING _id",
        "CREATE TABLE rogue (id INT)",
        "PRAGMA query_only = OFF",
        "BEGIN IMMEDIATE",
        "/* c */ ROLLBACK",
        "; COMMIT",
    ];
    for bad_sql in forbidden_sqls {
        assert!(
            matches!(
                db.sql_query(bad_sql, [], |r| r.get::<_, i64>(0)),
                Err(LoamError::ReadOnly(_))
            ),
            "LoamDb::sql_query must reject: {bad_sql}"
        );
        assert!(
            matches!(
                db.sql_query_one(bad_sql, [], |r| r.get::<_, i64>(0)),
                Err(LoamError::ReadOnly(_))
            ),
            "LoamDb::sql_query_one must reject: {bad_sql}"
        );
        assert!(
            matches!(
                reader.sql_query(bad_sql, [], |r| r.get::<_, i64>(0)),
                Err(LoamError::ReadOnly(_))
            ),
            "LoamReader::sql_query must reject: {bad_sql}"
        );
        assert!(
            matches!(
                reader.sql_query_one(bad_sql, [], |r| r.get::<_, i64>(0)),
                Err(LoamError::ReadOnly(_))
            ),
            "LoamReader::sql_query_one must reject: {bad_sql}"
        );
    }
    assert!(
        db.sql_query("SELECT 1; DELETE FROM tasks", [], |r| r.get::<_, i64>(0))
            .is_err()
    );
    assert!(
        reader
            .sql_query_one("SELECT 1; DELETE FROM tasks", [], |r| r.get::<_, i64>(0))
            .is_err()
    );
    assert_eq!(db.query::<Task>().count().unwrap(), 3);

    // Re-entrant sql_query_one inside sql_query callback on LoamDb works and restores query_only = OFF.
    let nested_counts: Vec<(String, usize)> = db
        .sql_query("SELECT _id, code FROM projects", [], |row| {
            let pid: String = row.get(0)?;
            let code: String = row.get(1)?;
            let cnt: i64 = db
                .sql_query_one(
                    "SELECT COUNT(*) FROM tasks WHERE project_id = ?1",
                    params![pid],
                    |r| r.get(0),
                )
                .unwrap()
                .unwrap_or(0);
            Ok((code, usize::try_from(cnt).unwrap()))
        })
        .unwrap();
    assert_eq!(nested_counts, vec![("LOAM".to_string(), 3)]);

    // Panic inside sql_query callback restores query_only = OFF so subsequent writes succeed!
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.sql_query(
            "SELECT _id FROM tasks",
            [],
            |_row| -> rusqlite::Result<()> {
                panic!("simulated sql_query callback panic");
            },
        );
    }));
    assert!(panicked.is_err());
    db.patch(&t1_id, Fields::new().set("votes", 16)).unwrap();
    assert_eq!(db.get(&t1_id).unwrap().unwrap().votes, 16);
}

fn boost_open_task_votes<W: Writer>(
    store: &mut W,
    project_id: &Id<Project>,
    delta: i64,
) -> Result<usize, LoamError> {
    store.sql_exec(
        "UPDATE tasks SET votes = votes + ?1 WHERE project_id = ?2 AND done = 0",
        params![delta, project_id.as_str()],
    )
}

#[test]
fn symmetric_writer_sql_exec_bulk_c_hook_capture_and_tx_control_rejection() {
    let clock = Arc::new(ManualClock::new(1_700_700_000_000));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([3u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .unwrap();
    db.register::<Project>().unwrap();
    db.register::<Task>().unwrap();
    db.register::<UiDraft>().unwrap();

    let proj_id = db
        .create(&Project {
            code: "BULK".to_string(),
            name: "Bulk Ops".to_string(),
        })
        .unwrap();
    let t1_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "One".to_string(),
            votes: 1,
            done: false,
            tag: None,
        })
        .unwrap();
    let t2_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "Two".to_string(),
            votes: 2,
            done: false,
            tag: None,
        })
        .unwrap();
    let t3_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "Already Done".to_string(),
            votes: 5,
            done: true,
            tag: None,
        })
        .unwrap();
    db.put(
        &UiDraft::id("d1"),
        &UiDraft {
            draft_note: "draft-1".to_string(),
        },
    )
    .unwrap();
    let blocks_before_bulk = db.export_blocks().unwrap().len();
    assert_eq!(blocks_before_bulk, 4);

    // Generic Writer::sql_exec on LoamDb captures bulk UPDATE via C preupdate_hook in 1 EventBlock!
    let affected = boost_open_task_votes(&mut db, &proj_id, 10).unwrap();
    assert_eq!(affected, 2);

    let blocks = db.export_blocks().unwrap();
    assert_eq!(blocks.len(), blocks_before_bulk + 1);
    let bulk_block = blocks.last().unwrap();
    assert_eq!(bulk_block.mutations.len(), 2);
    assert_eq!(
        bulk_block.mutations.get(&t1_id.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([(
            "votes".to_string(),
            Value::Integer(11),
        )])))
    );
    assert_eq!(
        bulk_block.mutations.get(&t2_id.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([(
            "votes".to_string(),
            Value::Integer(12),
        )])))
    );
    assert!(!bulk_block.mutations.contains_key(&t3_id.untyped()));

    // Bulk sql_exec on local-only collection (`replicated = false`) emits zero EventBlocks.
    let local_updated = db
        .sql_exec(
            "UPDATE ui_drafts SET draft_note = ?1 WHERE _id = ?2",
            params!["draft-1-edited", "d1"],
        )
        .unwrap();
    assert_eq!(local_updated, 1);
    assert_eq!(db.export_blocks().unwrap().len(), blocks_before_bulk + 1);

    // Bulk sql_exec inside db.tx coalesces with typed CRUD and respects savepoint rollback!
    db.tx(|tx| {
        assert_eq!(boost_open_task_votes(tx, &proj_id, 5)?, 2);
        tx.patch(&t1_id, Fields::new().set("done", true))?;

        let sp_res: Result<(), LoamError> = tx.savepoint(|sp| {
            sp.sql_exec("DELETE FROM tasks WHERE _id = ?1", params![t2_id.as_str()])?;
            Err(LoamError::Aborted("undo delete".to_string()))
        });
        assert!(sp_res.is_err());
        Ok(())
    })
    .unwrap();

    assert_eq!(db.get(&t1_id).unwrap().unwrap().votes, 16);
    assert!(db.get(&t1_id).unwrap().unwrap().done);
    assert_eq!(db.get(&t2_id).unwrap().unwrap().votes, 17);

    // Bulk DELETE via LoamDb::sql_exec records DeleteDoc for each removed row in one EventBlock.
    let deleted = db
        .sql_exec("DELETE FROM tasks WHERE done = ?1", params![true])
        .unwrap();
    assert_eq!(deleted, 2);
    let del_block = db.export_blocks().unwrap().pop().unwrap();
    assert_eq!(
        del_block.mutations,
        BTreeMap::from([
            (t1_id.untyped(), DocOp::DeleteDoc),
            (t3_id.untyped(), DocOp::DeleteDoc),
        ])
    );
    assert_eq!(db.query::<Task>().count().unwrap(), 1);

    // Raw transaction-control SQL is rejected on BOTH LoamDb::sql_exec and LoamTx::sql_exec.
    let tx_control_sqls = [
        "BEGIN",
        "BEGIN IMMEDIATE",
        "COMMIT",
        "END",
        "ROLLBACK",
        "SAVEPOINT sp1",
        "RELEASE sp1",
        "/* comment */ ROLLBACK",
        "-- line comment\nCOMMIT",
        "; BEGIN",
    ];
    for bad_sql in tx_control_sqls {
        assert!(
            matches!(db.sql_exec(bad_sql, []), Err(LoamError::Aborted(_))),
            "LoamDb::sql_exec must reject tx-control SQL: {bad_sql}"
        );
    }
    assert!(
        db.sql_exec("UPDATE tasks SET votes = 0; COMMIT;", [])
            .is_err(),
        "LoamDb::sql_exec must reject multi-statement SQL"
    );
    db.tx(|tx| {
        for bad_sql in tx_control_sqls {
            assert!(
                matches!(tx.sql_exec(bad_sql, []), Err(LoamError::Aborted(_))),
                "LoamTx::sql_exec must reject tx-control SQL: {bad_sql}"
            );
        }
        assert!(
            tx.sql_exec("UPDATE tasks SET votes = 0; COMMIT;", [])
                .is_err(),
            "LoamTx::sql_exec must reject multi-statement SQL"
        );
        Ok(())
    })
    .unwrap();
    // Remaining task t2 must be completely untouched by rejected statements.
    assert_eq!(db.get(&t2_id).unwrap().unwrap().votes, 17);
}

#[test]
fn review_regressions_trailing_line_comments_leading_semicolons_and_returning_in_sql_exec() {
    let mut db = LoamDb::open_in_memory(NodeId([4u8; 32])).unwrap();
    db.register::<Project>().unwrap();
    db.register::<Task>().unwrap();

    let proj_id = db
        .create(&Project {
            code: "EDGE".to_string(),
            name: "Edge Cases".to_string(),
        })
        .unwrap();
    let t1_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "First".to_string(),
            votes: 10,
            done: false,
            tag: None,
        })
        .unwrap();
    let t2_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "Second".to_string(),
            votes: 20,
            done: false,
            tag: None,
        })
        .unwrap();

    // 1. Trailing `--` comments inside .filter() and .order_by() must NOT comment out `)` or LIMIT/OFFSET.
    let first_with_comments = db
        .query::<Task>()
        .filter("votes >= ?1 -- keep high votes", params![10i64])
        .order_by("votes DESC -- highest first")
        .first()
        .unwrap()
        .expect("first task exists");
    assert_eq!(first_with_comments.id, t2_id);

    let limited_with_comment = db
        .query::<Task>()
        .order_by("votes ASC -- lowest first")
        .limit(1)
        .fetch()
        .unwrap();
    assert_eq!(limited_with_comment.len(), 1);
    assert_eq!(limited_with_comment[0].id, t1_id);

    // Chained .order_by() calls with a trailing `--` comment must still honor the second clause!
    let t3_id = db
        .create(&Task {
            project_id: proj_id.clone(),
            title: "Alpha-tie".to_string(),
            votes: 20,
            done: false,
            tag: None,
        })
        .unwrap();
    let chained_order = db
        .query::<Task>()
        .order_by("votes DESC -- primary sort")
        .order_by("title ASC")
        .fetch()
        .unwrap();
    let chained_ids: Vec<&Id<Task>> = chained_order.iter().map(|d| &d.id).collect();
    assert_eq!(chained_ids, vec![&t3_id, &t2_id, &t1_id]);
    assert!(db.delete(&t3_id).unwrap());

    // 2. Leading `;` must be rejected with InvalidQuery (never silently no-op).
    assert!(matches!(
        db.sql_query("; SELECT 1", [], |r| r.get::<_, i64>(0)),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        db.sql_query_one("; SELECT 1", [], |r| r.get::<_, i64>(0)),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        db.sql_exec("; UPDATE tasks SET votes = 999", []),
        Err(LoamError::InvalidQuery(_))
    ));

    // Single trailing `;` remains valid.
    assert_eq!(
        db.sql_query_one("SELECT COUNT(*) FROM tasks;", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        Some(2)
    );

    // 3. `UPDATE ... RETURNING` in `sql_exec` is rejected BEFORE stepping so catching it
    // inside `db.tx` never mutates Present Table rows without an EventBlock!
    let blocks_before = db.export_blocks().unwrap().len();
    assert!(matches!(
        db.sql_exec("UPDATE tasks SET votes = 777 RETURNING _id", []),
        Err(LoamError::InvalidQuery(_))
    ));
    assert_eq!(db.get(&t1_id).unwrap().unwrap().votes, 10);
    assert_eq!(db.export_blocks().unwrap().len(), blocks_before);

    db.tx(|tx| {
        let returning_err = tx.sql_exec(
            "UPDATE tasks SET votes = 888 WHERE _id = ?1 RETURNING _id",
            params![t1_id.as_str()],
        );
        assert!(matches!(returning_err, Err(LoamError::InvalidQuery(_))));
        Ok(())
    })
    .unwrap();
    assert_eq!(db.get(&t1_id).unwrap().unwrap().votes, 10);
    assert_eq!(db.export_blocks().unwrap().len(), blocks_before);
}
