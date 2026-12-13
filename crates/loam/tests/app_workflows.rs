use std::sync::Arc;

use loam::{
    Doc, DocOp, Fields, Id, LoamConfig, LoamDb, LoamError, LoamMap, ManualClock, MapKey, MapOp,
    NodeId, Reader, Value, Writer, collection, params,
};
use tempfile::tempdir;

#[collection("projects")]
#[derive(Debug, Clone, PartialEq)]
struct Project {
    #[loam(index)]
    code: String,
    name: String,
}

#[collection("tasks", index("idx_tasks_project_done", "project_id", "done"))]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    project_id: Id<Project>,
    parent_task: Option<Id<Task>>,
    title: String,
    done: bool,
}

#[collection("ui_drafts", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct UiDraft {
    note: String,
}

#[collection("tags")]
#[derive(Debug, Clone, PartialEq)]
struct Tag {
    label: String,
}

#[collection("profiles")]
#[derive(Debug, Clone, PartialEq)]
struct Profile {
    name: String,
    labels: LoamMap<i64, String>,
    flags: LoamMap<Id<Tag>, bool>,
    blobs: LoamMap<Vec<u8>, LoamMap<i64, Vec<u8>>>,
    extra: Option<LoamMap<String, i64>>,
    raw: LoamMap,
}

fn fetch_open_tasks<R: Reader>(
    store: &R,
    project_id: &Id<Project>,
) -> Result<Vec<Doc<Task>>, LoamError> {
    store
        .query::<Task>()
        .filter("project_id = ?1", params![project_id.as_str()])
        .filter("done = ?1", params![false])
        .order_by("title ASC")
        .fetch()
}

fn create_task<W: Writer>(
    store: &mut W,
    project_id: &Id<Project>,
    parent_task: Option<Id<Task>>,
    title: &str,
) -> Result<Id<Task>, LoamError> {
    store.create(&Task {
        project_id: project_id.clone(),
        parent_task,
        title: title.to_owned(),
        done: false,
    })
}

#[test]
fn typed_project_tracker_crud_refs_transactions_queries_and_wal_reader() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("tracker.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([1u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register::<Project>().expect("register Project");
    db.register::<Task>().expect("register Task");
    db.register::<UiDraft>().expect("register UiDraft");

    // 1. Create a replicated Project via UUIDv7 ID.
    let proj_id = db
        .create(&Project {
            code: "LOAM".into(),
            name: "Loam Engine".into(),
        })
        .expect("create project");
    assert_eq!(proj_id.as_str().len(), 36);

    // 2. Mix replicated Tasks (with typed Id<Project> & Option<Id<Task>> refs) and local-only
    //    UiDraft in one atomic transaction.
    clock.advance_ms(10);
    let (t1, t2) = db
        .tx(|tx| {
            let root = create_task(tx, &proj_id, None, "Build Present Tables")?;
            let sub = create_task(tx, &proj_id, Some(root.clone()), "Add WAL Reader")?;
            tx.put(
                &UiDraft::id(root.as_str()),
                &UiDraft {
                    note: "local scratch".into(),
                },
            )?;
            Ok((root, sub))
        })
        .expect("mixed tx");

    let blocks = db.sync().export_since(&[]).expect("export");
    assert_eq!(blocks.len(), 2, "local UiDraft emits no EventBlock");
    assert_eq!(blocks[1].mutations.len(), 2);

    // 3. Surgical patch & typed update + no-op elision.
    clock.advance_ms(10);
    db.patch(&t1, Fields::new().set("done", true))
        .expect("patch");
    clock.advance_ms(10);
    db.update(&t2, |task| task.title = "Verify WAL Reader".into())
        .expect("update");
    let blocks_before_noop = db.sync().export_since(&[]).unwrap().len();
    db.update(&t2, |_| {}).expect("noop update");
    assert_eq!(
        db.sync().export_since(&[]).unwrap().len(),
        blocks_before_noop
    );

    // Typed Id<T> with wrong collection is rejected.
    assert!(matches!(
        db.get(&Id::<Project>::from_parts("tasks", t1.as_str())),
        Err(LoamError::InvalidSchema(_))
    ));

    // 4. Concurrent WAL LoamReader observes typed queries, metadata, and replicated+local SQL JOIN.
    let reader = db.open_reader().expect("open reader");
    let open = fetch_open_tasks(&reader, &proj_id).expect("reader query");
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].id, t2);
    assert_eq!(open[0].parent_task, Some(t1.clone()));
    assert!(reader.meta(&t1).unwrap().unwrap().is_live);
    assert!(reader.meta(&UiDraft::id(t1.as_str())).unwrap().is_none());

    let joined: Option<String> = reader
        .sql_query_one(
            "SELECT t.title || ' [' || d.note || ']'
             FROM tasks t JOIN ui_drafts d ON d._id = t._id
             WHERE t._id = ?1",
            params![t1.as_str()],
            |r| r.get(0),
        )
        .expect("join");
    assert_eq!(
        joined.as_deref(),
        Some("Build Present Tables [local scratch]")
    );

    // 5. Delete and reopen from disk cleanly.
    assert!(db.delete(&t2).expect("delete t2"));
    assert!(!db.delete(&t2).expect("second delete"));
    drop(reader);
    drop(db);

    let reopened = LoamDb::open(&db_path, NodeId([1u8; 32])).expect("reopen");
    assert!(reopened.get(&t1).expect("get t1").unwrap().done);
    assert!(reopened.get(&t2).expect("get t2").is_none());
    assert_eq!(
        reopened
            .get(&UiDraft::id(t1.as_str()))
            .unwrap()
            .unwrap()
            .note,
        "local scratch"
    );
}

#[test]
fn typed_loam_map_and_dynamic_interop_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("maps.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([2u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open");
    db.register::<Tag>().expect("Tag");
    db.register::<Profile>().expect("Profile");

    let tag_rust = Tag::id("rust");
    let tag_sql = Tag::id("sql");

    let mut labels = LoamMap::new();
    labels.insert(1_i64, "primary".to_owned());
    let mut flags = LoamMap::new();
    flags.insert(tag_rust.clone(), true);
    let mut inner_blob = LoamMap::new();
    inner_blob.insert(7_i64, vec![0xAA, 0xBB]);
    let mut blobs = LoamMap::new();
    blobs.insert(b"k1".to_vec(), inner_blob);
    let mut raw = LoamMap::new();
    raw.insert(MapKey::from("mode"), Value::from("compact"));

    let profile_id = Profile::id("ada");
    db.put(
        &profile_id,
        &Profile {
            name: "Ada".into(),
            labels,
            flags,
            blobs,
            extra: Some(LoamMap::from_iter([("retries".to_owned(), 3_i64)])),
            raw,
        },
    )
    .expect("put profile");

    // Typed update emits minimal recursive MapDelta ops without touching unchanged keys.
    clock.advance_ms(10);
    db.update(&profile_id, |p| {
        p.labels.insert(2_i64, "secondary".to_owned());
        p.flags.remove(&tag_rust);
        p.flags.insert(tag_sql.clone(), true);
        p.blobs
            .get_mut(&b"k1".to_vec())
            .unwrap()
            .insert(8_i64, vec![0xCC]);
    })
    .expect("typed map update");

    let last = db.sync().export_since(&[]).unwrap().pop().unwrap();
    let DocOp::Patch { fields, maps } = last
        .mutations
        .get(&profile_id.clone().into_untyped())
        .unwrap()
    else {
        panic!("expected DocOp::Patch");
    };
    assert!(fields.is_empty());
    assert!(matches!(
        maps["flags"].ops.get(&MapKey::from("rust")),
        Some(MapOp::Remove)
    ));
    assert!(matches!(
        maps["blobs"].ops.get(&MapKey::from(b"k1".as_slice())),
        Some(MapOp::Patch(_))
    ));

    // Dynamic untyped interop reads and patches the same Document.
    let raw_id = Id::raw("profiles", "ada");
    let mut next_extra = LoamMap::new();
    next_extra.insert(MapKey::from("retries"), Value::from(5_i64));
    db.patch(&raw_id, Fields::new().set("extra", next_extra))
        .expect("dynamic patch");

    // Concurrent WAL reader, dormant delete + revival, and disk reopen.
    let reader = db.open_reader().expect("reader");
    let read_p = reader.get(&profile_id).unwrap().unwrap();
    assert_eq!(read_p.extra.as_ref().unwrap().get("retries"), Some(&5_i64));
    assert_eq!(read_p.flags.get(&tag_sql), Some(&true));

    clock.advance_ms(10);
    assert!(db.delete(&profile_id).unwrap());
    clock.advance_ms(10);
    db.put(
        &profile_id,
        &Profile {
            name: "Ada".into(),
            labels: LoamMap::new(),
            flags: LoamMap::new(),
            blobs: LoamMap::new(),
            extra: None,
            raw: LoamMap::new(),
        },
    )
    .expect("revive empty maps");
    drop(reader);
    drop(db);

    let reopened = LoamDb::open(&db_path, NodeId([2u8; 32])).expect("reopen");
    let reloaded = reopened.get(&profile_id).unwrap().unwrap();
    assert!(reloaded.labels.is_empty());
    assert!(reloaded.extra.is_none());
}
