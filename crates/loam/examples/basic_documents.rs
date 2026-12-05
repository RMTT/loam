use loam::{Fields, Id, LoamDb, LoamError, NodeId, collection, params};

#[collection("projects")]
#[derive(Debug, Clone, PartialEq)]
struct Project {
    #[loam(index)]
    code: String,
    name: String,
    budget: Option<f64>,
}

#[collection("tasks", index("idx_tasks_project_done", "project_id", "done"))]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    project_id: Id<Project>,
    title: String,
    votes: i64,
    done: bool,
    attachment: Vec<u8>,
}

#[collection("ui_drafts", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct UiDraft {
    draft_note: String,
}

fn main() -> Result<(), LoamError> {
    let tmp_dir = tempfile::tempdir().expect("create temp dir");
    let db_path = tmp_dir.path().join("workspace.sqlite");

    // Open a file-backed WAL replica and register both replicated and local Collections.
    let mut db = LoamDb::open(&db_path, NodeId([1u8; 32]))?;
    db.register::<Project>()?;
    db.register::<Task>()?;
    db.register::<UiDraft>()?;

    // Replicated Collection (`replicated = true` default): returns typed Id<Project>.
    let project = Project {
        code: "LOAM".to_string(),
        name: "Pipelined Merkle-CRDT Engine".to_string(),
        budget: Some(125_000.0),
    };
    let project_id = db.create(&project)?;
    println!("Created Project Document _id={project_id}");

    // Atomic transaction mixing replicated Tasks AND local-only UiDraft ->
    // returns Id<Task> directly while EventBlock records ONLY replicated Task mutations!
    let task_id = db.tx(|tx| {
        let t1 = Task {
            project_id: project_id.clone(),
            title: "Model Collections of CRDT Documents".to_string(),
            votes: 5,
            done: false,
            attachment: b"spec-v1".to_vec(),
        };
        let t1_id = tx.create(&t1)?;

        let draft = UiDraft {
            draft_note: "Local scratchpad note (not replicated)".to_string(),
        };
        tx.put(&UiDraft::id(t1_id.as_str()), &draft)?;

        Ok(t1_id)
    })?;
    let batch_block = db.export_blocks()?.pop().expect("replicated task created");
    println!(
        "Tx 2 EventBlock CID={} (replicated_mutations={} — local UiDraft excluded)",
        batch_block.cid,
        batch_block.mutations.len(),
    );

    // Atomic read-modify-write via `update`:
    // C preupdate_hook diffs old vs. new and records ONLY `done` & `votes`.
    let updated_task = db
        .update(&task_id, |task| {
            task.votes += 3;
            task.done = true;
        })?
        .expect("task exists");
    println!(
        "Updated task votes={} done={}",
        updated_task.votes, updated_task.done
    );

    // Read-free field-level patch with fluent Fields builder:
    db.patch(&task_id, Fields::new().set("votes", 12))?;

    // Purely local-only edit (`replicated = false`) commits to SQLite with no new EventBlock.
    let blocks_before_local = db.export_blocks()?.len();
    db.update(&UiDraft::id(task_id.as_str()), |draft| {
        draft.draft_note = "Updated local note".to_string();
    })?;
    assert_eq!(db.export_blocks()?.len(), blocks_before_local);

    // Concurrent WAL LoamReader: direct typed get AND cross-collection SQL JOIN!
    let reader = db.open_reader()?;
    assert_eq!(reader.get(&task_id)?.map(|d| d.data.votes), Some(12));
    let joined: String = reader
        .sql_query_one(
            "SELECT t.title || ' [' || d.draft_note || ']'
             FROM tasks t
             JOIN ui_drafts d ON d._id = t._id
             WHERE t.project_id = ?1",
            params![project_id.as_str()],
            |row| row.get(0),
        )?
        .expect("joined row exists");
    println!("WAL Reader cross-collection JOIN: {joined}");

    Ok(())
}
