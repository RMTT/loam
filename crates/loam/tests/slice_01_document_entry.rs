use std::collections::BTreeMap;
use std::sync::Arc;

use loam::{
    Doc, DocKey, DocOp, LoamConfig, LoamDb, ManualClock, NodeId, Value, collection, params,
};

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
    project_id: String,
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

    // Loam-managed `_id` at column 0 followed by declared domain fields on SELECT *.
    let proj_cols: Vec<String> = db
        .with_read_conn(|conn| {
            let stmt = conn.prepare("SELECT * FROM projects")?;
            Ok(stmt.column_names().into_iter().map(str::to_owned).collect())
        })
        .unwrap();
    assert_eq!(proj_cols, vec!["_id", "code", "name", "budget"]);

    // Top-level insert generates RFC 9562 UUIDv7 without mutating the domain struct.
    let project = Project {
        code: "LOAM".to_string(),
        name: "Loam Document Engine".to_string(),
        budget: Some(42_500.5),
    };
    let (proj_id, proj_block) = db.insert(&project).unwrap();
    assert_eq!(proj_id.len(), 36);
    assert!(proj_block.is_some());

    // Multi-document transaction inserting two tasks (auto UUIDv7 and explicit ID).
    let mut t1_id = String::new();
    let t2_id = "task-explicit".to_string();
    let (_, tx_block) = db
        .transaction(|tx| {
            let t1 = Task {
                project_id: proj_id.clone(),
                title: "Build Document collection macro".to_string(),
                votes: 10,
                priority: 1,
                done: false,
                attachment: vec![0xCA, 0xFE],
                notes: None,
            };
            t1_id = tx.insert(&t1)?;

            let t2 = Task {
                project_id: proj_id.clone(),
                title: "Write Document tests".to_string(),
                votes: 3,
                priority: 2,
                done: true,
                attachment: Vec::new(),
                notes: Some("verified".to_string()),
            };
            tx.insert_with_id(&t2_id, &t2)?;
            assert_eq!(
                tx.get::<Project>(&proj_id)?,
                Some(Doc::new(&proj_id, project.clone()))
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(tx_block.unwrap().mutations.len(), 2);

    // Mutate ONE field of `Doc<Task>` via DerefMut and call `put`:
    // C preupdate_hook diffs old vs new and records ONLY `votes` in the EventBlock!
    let mut fetched = db.get::<Task>(&t1_id).unwrap().expect("t1 exists");
    assert_eq!(fetched.id, t1_id);
    fetched.votes = 99;
    let edit_block = db
        .put(&fetched.id, &fetched.data)
        .unwrap()
        .expect("votes changed");
    assert_eq!(
        edit_block.mutations,
        BTreeMap::from([(
            DocKey::new("tasks", &t1_id),
            DocOp::Upsert(BTreeMap::from([("votes".to_string(), Value::Integer(99))])),
        )])
    );

    // Calling put again without changing any field produces None (no-op EventBlock elided).
    assert!(db.put(&fetched.id, &fetched.data).unwrap().is_none());

    // Typed queries and CRDT metadata lookup.
    let high_vote_tasks = db
        .query_with_params::<Task, _>(
            Some("project_id = ?1 AND votes >= ?2"),
            params![&proj_id, 50i64],
        )
        .unwrap();
    assert_eq!(high_vote_tasks, vec![fetched]);

    let meta = db.get_meta::<Task>(&t1_id).unwrap().expect("meta exists");
    assert!(meta.is_live);
    assert!(!meta.is_stable);
    assert_eq!(meta.updated_by, NodeId([5u8; 32]));

    // Typed deletion.
    let (deleted_docs, del_block) = db.delete::<Task>(&t2_id).unwrap();
    assert_eq!(deleted_docs, 1);
    assert_eq!(
        del_block
            .unwrap()
            .mutations
            .get(&DocKey::new("tasks", &t2_id)),
        Some(&DocOp::DeleteDoc)
    );
    assert!(db.get::<Task>(&t2_id).unwrap().is_none());
    assert_eq!(db.query::<Task>(None).unwrap().len(), 1);
}

#[test]
fn delete_reinsert_noop_panic_safe_read_guard_and_sorted_parents_validation() {
    let mut db = LoamDb::open_in_memory(NodeId([8u8; 32])).unwrap();
    db.register::<Project>().unwrap();

    let mut proj = Project {
        code: "C1".to_string(),
        name: "Initial".to_string(),
        budget: Some(10.0),
    };
    let b1 = db.insert_with_id("p1", &proj).unwrap();
    let mut valid_block = b1.unwrap();

    // Deleting and re-inserting identical values inside one tx coalesces to a no-op (None).
    let (_, noop_block) = db
        .transaction(|tx| {
            tx.delete::<Project>("p1")?;
            tx.put("p1", &proj)?;
            Ok(())
        })
        .unwrap();
    assert_eq!(noop_block, None);

    // Panic inside with_read_conn restores query_only = false so subsequent writes succeed.
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.with_read_conn(|_conn| -> Result<(), loam::LoamError> {
            panic!("simulated reader panic");
        });
    }));
    assert!(panic_res.is_err());

    proj.name = "After Panic".to_string();
    assert!(db.put("p1", &proj).unwrap().is_some());

    // EventBlock::verify rejects unsorted or duplicate parents.
    valid_block.parents = vec![loam::Cid([9u8; 32]), loam::Cid([1u8; 32])];
    assert!(valid_block.verify().is_err());
}

#[test]
fn insert_duplicate_conflict_tx_panic_safety_strict_types_and_typed_wal_reader() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("doc_wal.sqlite");

    let mut db = LoamDb::open(&db_path, NodeId([4u8; 32])).unwrap();
    db.register::<Project>().unwrap();

    let mut p1 = Project {
        code: "P1".to_string(),
        name: "Original".to_string(),
        budget: Some(100.0),
    };
    db.insert_with_id("proj-dup", &p1).unwrap();

    // Empty explicit IDs are rejected by both insert_with_id and put.
    assert!(db.insert_with_id("", &p1).is_err());
    assert!(db.put("", &p1).is_err());

    // insert_with_id with duplicate explicit ID must fail with PK constraint, not overwrite.
    let dup = Project {
        code: "P2".to_string(),
        name: "Overwrite Attempt".to_string(),
        budget: None,
    };
    assert!(db.insert_with_id("proj-dup", &dup).is_err());
    assert_eq!(
        db.get::<Project>("proj-dup").unwrap(),
        Some(Doc::new("proj-dup", p1.clone()))
    );

    // STRICT Present Table rejects wrong storage class (TEXT in REAL column) during raw SQL write.
    let bad_type = db.transaction(|tx| {
        tx.execute(
            "INSERT INTO projects (_id, code, name, budget) VALUES ('p_bad', 'C', 'N', 'nan_str')",
            [],
        )?;
        Ok(())
    });
    assert!(bad_type.is_err());

    // Panic inside db.transaction rolls back active SQLite transaction and resets hook state.
    let tx_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.transaction(|tx| -> Result<(), loam::LoamError> {
            let ghost = Project {
                code: "G".to_string(),
                name: "Ghost".to_string(),
                budget: None,
            };
            tx.insert_with_id("ghost", &ghost)?;
            panic!("simulated tx panic");
        });
    }));
    assert!(tx_panic.is_err());
    assert!(db.get::<Project>("ghost").unwrap().is_none());

    // Subsequent transaction succeeds cleanly after panic recovery.
    p1.name = "Updated Cleanly".to_string();
    assert!(db.put("proj-dup", &p1).unwrap().is_some());

    // Concurrent WAL LoamReader supports typed get / query / get_meta!
    let reader = db.open_reader().unwrap();
    assert_eq!(
        reader.get::<Project>("proj-dup").unwrap(),
        Some(Doc::new("proj-dup", p1))
    );
    assert_eq!(reader.query::<Project>(None).unwrap().len(), 1);
    assert!(reader.get_meta::<Project>("proj-dup").unwrap().is_some());
}

#[test]
fn non_replicated_local_collection_skips_event_blocks_and_joins_with_replicated() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("mixed_collections.sqlite");

    let mut db = LoamDb::open(&db_path, NodeId([6u8; 32])).unwrap();
    db.register::<Task>().unwrap();
    db.register::<UiDraft>().unwrap();

    // Purely local collection writes commit to SQLite without emitting EventBlocks.
    let mut draft = UiDraft {
        draft_title: "Unsynced WIP".to_string(),
    };
    let draft_block = db.insert_with_id("t-local", &draft).unwrap();
    assert!(draft_block.is_none());
    assert!(db.export_blocks().unwrap().is_empty());
    assert!(db.materialized_frontier().is_empty());
    assert!(db.get_meta::<UiDraft>("t-local").unwrap().is_none());
    assert_eq!(
        db.get::<UiDraft>("t-local").unwrap(),
        Some(Doc::new("t-local", draft.clone()))
    );

    // Mixed transaction: updates replicated Task AND local UiDraft atomically,
    // emitting ONLY the replicated Task in the EventBlock!
    let (_, mixed_block) = db
        .transaction(|tx| {
            let task = Task {
                project_id: "p1".to_string(),
                title: "Published Title".to_string(),
                votes: 1,
                priority: 1,
                done: false,
                attachment: Vec::new(),
                notes: None,
            };
            tx.insert_with_id("t-local", &task)?;
            draft.draft_title = "Edited Locally".to_string();
            tx.put("t-local", &draft)?;
            Ok(())
        })
        .unwrap();

    let mixed_block = mixed_block.expect("replicated Task mutated");
    assert_eq!(mixed_block.mutations.len(), 1);
    assert!(
        mixed_block
            .mutations
            .contains_key(&DocKey::new("tasks", "t-local"))
    );
    assert!(
        !mixed_block
            .mutations
            .contains_key(&DocKey::new("ui_drafts", "t-local"))
    );

    // Cross-collection SQL JOIN between replicated `tasks` and local-only `ui_drafts` works!
    let reader = db.open_reader().unwrap();
    let joined: String = reader
        .query_row(
            "SELECT t.title || ' / ' || d.draft_title
             FROM tasks t
             JOIN ui_drafts d ON d._id = t._id",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(joined, "Published Title / Edited Locally");

    // Rolled-back mixed transaction rolls back BOTH replicated and local collections.
    let err_res: Result<((), Option<_>), loam::LoamError> = db.transaction(|tx| {
        tx.delete::<Task>("t-local")?;
        tx.delete::<UiDraft>("t-local")?;
        Err(loam::LoamError::Aborted("cancel both".to_string()))
    });
    assert!(err_res.is_err());
    assert!(db.get::<Task>("t-local").unwrap().is_some());
    assert!(db.get::<UiDraft>("t-local").unwrap().is_some());
}
