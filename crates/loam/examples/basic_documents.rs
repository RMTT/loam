use loam::{LoamDb, LoamError, NodeId, collection, params};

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
    project_id: String,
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

    // Replicated Collection (`replicated = true` default): generates UUIDv7 `_id` + EventBlock.
    let project = Project {
        code: "LOAM".to_string(),
        name: "Pipelined Merkle-CRDV Engine".to_string(),
        budget: Some(125_000.0),
    };
    let (project_id, insert_block) = db.insert(&project)?;
    println!("Inserted Project Document _id={project_id}");
    println!("Tx 1 EventBlock CID={}", insert_block.unwrap().cid);

    // Atomic transaction mixing replicated Tasks AND local-only UiDraft ->
    // EventBlock records ONLY replicated Task mutations!
    let (task_id, batch_block) = db.transaction(|tx| {
        let t1 = Task {
            project_id: project_id.clone(),
            title: "Model Collections of CRDT Documents".to_string(),
            votes: 5,
            done: false,
            attachment: b"spec-v1".to_vec(),
        };
        let t1_id = tx.insert(&t1)?;

        let draft = UiDraft {
            draft_note: "Local scratchpad note (not replicated)".to_string(),
        };
        tx.insert_with_id(&t1_id, &draft)?;

        Ok(t1_id)
    })?;
    let batch_block = batch_block.unwrap();
    println!(
        "Tx 2 EventBlock CID={} (replicated_mutations={} — local UiDraft excluded)",
        batch_block.cid,
        batch_block.mutations.len(),
    );

    // Mutate fields on a fetched Doc<Task> and call `put`:
    // C preupdate_hook diffs old vs. new and records ONLY `done` & `votes`.
    let mut task = db.get::<Task>(&task_id)?.expect("task exists");
    task.votes += 3;
    task.done = true;
    let patch_block = db.put(&task.id, &task.data)?.expect("fields changed");
    println!(
        "Tx 3 surgical field diff={:?}",
        patch_block.mutations.values().collect::<Vec<_>>(),
    );

    // Purely local-only edit (`replicated = false`) commits to SQLite with None EventBlock.
    let mut draft = db.get::<UiDraft>(&task_id)?.expect("draft exists");
    draft.draft_note = "Updated local note".to_string();
    assert!(db.put(&draft.id, &draft.data)?.is_none());

    // Concurrent WAL LoamReader: SQL JOIN across replicated `tasks` and local `ui_drafts`!
    let reader = db.open_reader()?;
    let joined: String = reader.query_row(
        "SELECT t.title || ' [' || d.draft_note || ']'
         FROM tasks t
         JOIN ui_drafts d ON d._id = t._id
         WHERE t.project_id = ?1",
        params![&project_id],
        |row| row.get(0),
    )?;
    println!("WAL Reader cross-collection JOIN: {joined}");

    Ok(())
}
