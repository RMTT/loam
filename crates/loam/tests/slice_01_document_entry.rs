use std::collections::BTreeMap;
use std::sync::Arc;

use loam::{Doc, DocOp, Id, LoamConfig, LoamDb, ManualClock, NodeId, Value, collection, params};

#[collection("projects")]
#[derive(Debug, Clone, PartialEq)]
struct Project {
    #[loam(index)]
    code: String,
    name: String,
    budget: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
#[collection("tasks", index("idx_tasks_proj_done", "project_id", "done"))]
struct Task {
    project_id: Id<Project>,
    title: String,
    votes: i64,
    priority: i32,
    done: bool,
    attachment: Vec<u8>,
    notes: Option<String>,
}

#[collection("ui_drafts", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct UiDraft {
    draft_title: String,
}

#[test]
fn document_main_entry_crud_uuidv7_and_c_hook_field_diffing() {
    let clock = Arc::new(ManualClock::new(1_700_000_500_000));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([5u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .unwrap();

    db.register::<Project>().unwrap();
    db.register::<Task>().unwrap();

    // Loam-managed `_id` at column 0 and inline `_loam_*` CRDT metadata at 1..=4, followed by domain fields.
    let proj_cols: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('projects') ORDER BY cid ASC",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        proj_cols,
        vec![
            "_id",
            "_loam_hlc",
            "_loam_peer",
            "_loam_flags",
            "_loam_deltas",
            "code",
            "name",
            "budget"
        ]
    );

    // Direct create generates RFC 9562 UUIDv7 Id<Project> without mutating the domain struct.
    let project = Project {
        code: "LOAM".to_string(),
        name: "Loam Document Engine".to_string(),
        budget: Some(42_500.5),
    };
    let proj_id = db.create(&project).unwrap();
    assert_eq!(proj_id.as_str().len(), 36);
    assert_eq!(db.export_blocks().unwrap().len(), 1);

    // Multi-document transaction creating two tasks (auto UUIDv7 and explicit Id).
    let t2_id = Task::id("task-explicit");
    let t1_id = db
        .tx(|tx| {
            let t1 = Task {
                project_id: proj_id.clone(),
                title: "Build Document collection macro".to_string(),
                votes: 10,
                priority: 1,
                done: false,
                attachment: vec![0xCA, 0xFE],
                notes: None,
            };
            let t1_id = tx.create(&t1)?;

            let t2 = Task {
                project_id: proj_id.clone(),
                title: "Write Document tests".to_string(),
                votes: 3,
                priority: 2,
                done: true,
                attachment: Vec::new(),
                notes: Some("verified".to_string()),
            };
            tx.put(&t2_id, &t2)?;
            assert_eq!(
                tx.get(&proj_id)?,
                Some(Doc::new(proj_id.clone(), project.clone()))
            );
            Ok(t1_id)
        })
        .unwrap();
    let blocks = db.export_blocks().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1].mutations.len(), 2);

    // Mutate ONE field of `Doc<Task>` via DerefMut and call `put`:
    // C preupdate_hook diffs old vs new and records ONLY `votes` in the EventBlock!
    let mut fetched = db.get(&t1_id).unwrap().expect("t1 exists");
    assert_eq!(fetched.id, t1_id);
    fetched.votes = 99;
    db.put(&fetched.id, &fetched).unwrap();

    let blocks = db.export_blocks().unwrap();
    assert_eq!(blocks.len(), 3);
    assert_eq!(
        blocks[2].mutations,
        BTreeMap::from([(
            t1_id.untyped(),
            DocOp::Upsert(BTreeMap::from([("votes".to_string(), Value::Integer(99))])),
        )])
    );

    // Calling put again without changing any field emits no new EventBlock.
    db.put(&fetched.id, &fetched).unwrap();
    assert_eq!(db.export_blocks().unwrap().len(), 3);

    // Typed queries and CRDT metadata lookup.
    let high_vote_tasks = db
        .query::<Task>()
        .filter(
            "project_id = ?1 AND votes >= ?2",
            params![proj_id.as_str(), 50i64],
        )
        .fetch()
        .unwrap();
    assert_eq!(high_vote_tasks, vec![fetched]);

    let meta = db.meta(&t1_id).unwrap().expect("meta exists");
    assert!(meta.is_live);
    assert!(!meta.is_stable);
    assert_eq!(meta.updated_by, NodeId([5u8; 32]));

    // Typed deletion.
    assert!(db.delete(&t2_id).unwrap());
    let blocks = db.export_blocks().unwrap();
    assert_eq!(blocks.len(), 4);
    assert_eq!(
        blocks[3].mutations.get(&t2_id.untyped()),
        Some(&DocOp::DeleteDoc)
    );
    assert!(db.get(&t2_id).unwrap().is_none());
    assert_eq!(db.query::<Task>().fetch().unwrap().len(), 1);
}

#[test]
fn delete_reinsert_noop_panic_safe_read_guard_and_sorted_parents_validation() {
    let mut db = LoamDb::open_in_memory(NodeId([8u8; 32])).unwrap();
    db.register::<Project>().unwrap();

    let p1 = Project::id("p1");
    let mut proj = Project {
        code: "C1".to_string(),
        name: "Initial".to_string(),
        budget: Some(10.0),
    };
    db.put(&p1, &proj).unwrap();
    let mut valid_block = db.export_blocks().unwrap().pop().unwrap();

    // Deleting and re-inserting identical values inside one tx coalesces to a no-op (no new block).
    db.tx(|tx| {
        tx.delete(&p1)?;
        tx.put(&p1, &proj)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(db.export_blocks().unwrap().len(), 1);

    // Panic inside sql_query restores query_only = false so subsequent writes succeed.
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.sql_query(
            "SELECT _id FROM projects",
            [],
            |_row| -> loam::rusqlite::Result<()> {
                panic!("simulated reader panic");
            },
        );
    }));
    assert!(panic_res.is_err());

    proj.name = "After Panic".to_string();
    db.put(&p1, &proj).unwrap();
    assert_eq!(db.export_blocks().unwrap().len(), 2);

    // EventBlock::verify rejects unsorted or duplicate parents.
    valid_block.parents = vec![loam::Cid([9u8; 32]), loam::Cid([1u8; 32])];
    assert!(valid_block.verify().is_err());
}

#[test]
fn empty_id_rejection_tx_panic_safety_strict_types_and_typed_wal_reader() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("doc_wal.sqlite");

    let mut db = LoamDb::open(&db_path, NodeId([4u8; 32])).unwrap();
    db.register::<Project>().unwrap();

    let proj_dup = Project::id("proj-dup");
    let mut p1 = Project {
        code: "P1".to_string(),
        name: "Original".to_string(),
        budget: Some(100.0),
    };
    db.put(&proj_dup, &p1).unwrap();

    // Empty explicit IDs are rejected by put.
    assert!(db.put(&Project::id(""), &p1).is_err());

    // put with an existing ID is an idempotent upsert.
    let updated_p1 = Project {
        code: "P1".to_string(),
        name: "Upserted".to_string(),
        budget: Some(150.0),
    };
    db.put(&proj_dup, &updated_p1).unwrap();
    assert_eq!(
        db.get(&proj_dup).unwrap(),
        Some(Doc::new(proj_dup.clone(), updated_p1))
    );

    // STRICT Present Table rejects wrong storage class (TEXT in REAL column) during raw SQL write.
    let bad_type = db.tx(|tx| {
        tx.sql_exec(
            "INSERT INTO projects (_id, code, name, budget) VALUES ('p_bad', 'C', 'N', 'nan_str')",
            [],
        )?;
        Ok(())
    });
    assert!(bad_type.is_err());

    // Panic inside db.tx rolls back active SQLite transaction and resets hook state.
    let ghost_id = Project::id("ghost");
    let tx_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.tx(|tx| -> Result<(), loam::LoamError> {
            let ghost = Project {
                code: "G".to_string(),
                name: "Ghost".to_string(),
                budget: None,
            };
            tx.put(&ghost_id, &ghost)?;
            panic!("simulated tx panic");
        });
    }));
    assert!(tx_panic.is_err());
    assert!(db.get(&ghost_id).unwrap().is_none());

    // Subsequent transaction succeeds cleanly after panic recovery.
    p1.name = "Updated Cleanly".to_string();
    let blocks_before = db.export_blocks().unwrap().len();
    db.put(&proj_dup, &p1).unwrap();
    assert_eq!(db.export_blocks().unwrap().len(), blocks_before + 1);

    // Concurrent WAL LoamReader supports direct get / query / meta with zero trait imports!
    let reader = db.open_reader().unwrap();
    assert_eq!(
        reader.get(&proj_dup).unwrap(),
        Some(Doc::new(proj_dup.clone(), p1))
    );
    assert_eq!(reader.query::<Project>().fetch().unwrap().len(), 1);
    assert!(reader.meta(&proj_dup).unwrap().is_some());
}

#[test]
fn non_replicated_local_collection_skips_event_blocks_and_joins_with_replicated() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("mixed_collections.sqlite");

    let mut db = LoamDb::open(&db_path, NodeId([6u8; 32])).unwrap();
    db.register::<Project>().unwrap();
    db.register::<Task>().unwrap();
    db.register::<UiDraft>().unwrap();

    // Purely local collection writes commit to SQLite without emitting EventBlocks.
    let draft_id = UiDraft::id("t-local");
    let mut draft = UiDraft {
        draft_title: "Unsynced WIP".to_string(),
    };
    db.put(&draft_id, &draft).unwrap();
    assert!(db.export_blocks().unwrap().is_empty());
    assert!(db.materialized_frontier().is_empty());
    assert!(db.meta(&draft_id).unwrap().is_none());
    assert_eq!(
        db.get(&draft_id).unwrap(),
        Some(Doc::new(draft_id.clone(), draft.clone()))
    );

    // Mixed transaction: updates replicated Task AND local UiDraft atomically,
    // emitting ONLY the replicated Task in the EventBlock!
    let task_id = Task::id("t-local");
    db.tx(|tx| {
        let task = Task {
            project_id: Project::id("p1"),
            title: "Published Title".to_string(),
            votes: 1,
            priority: 1,
            done: false,
            attachment: Vec::new(),
            notes: None,
        };
        tx.put(&task_id, &task)?;
        draft.draft_title = "Edited Locally".to_string();
        tx.put(&draft_id, &draft)?;
        Ok(())
    })
    .unwrap();

    let blocks = db.export_blocks().unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].mutations.len(), 1);
    assert!(blocks[0].mutations.contains_key(&task_id.untyped()));
    assert!(!blocks[0].mutations.contains_key(&draft_id.untyped()));

    // Cross-collection SQL JOIN between replicated `tasks` and local-only `ui_drafts` works!
    let reader = db.open_reader().unwrap();
    let joined: String = reader
        .sql_query_one(
            "SELECT t.title || ' / ' || d.draft_title
             FROM tasks t
             JOIN ui_drafts d ON d._id = t._id",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .expect("joined row exists");
    assert_eq!(joined, "Published Title / Edited Locally");

    // Rolled-back mixed transaction rolls back BOTH replicated and local collections.
    let err_res: Result<(), loam::LoamError> = db.tx(|tx| {
        tx.delete(&task_id)?;
        tx.delete(&draft_id)?;
        Err(loam::LoamError::Aborted("cancel both".to_string()))
    });
    assert!(err_res.is_err());
    assert!(db.get(&task_id).unwrap().is_some());
    assert!(db.get(&draft_id).unwrap().is_some());
}
