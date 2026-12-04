use std::collections::BTreeMap;
use std::sync::Arc;

use loam::{
    CollectionSchema, Doc, DocOp, FieldDef, FieldType, Fields, Id, LoamConfig, LoamDb, LoamError,
    ManualClock, NodeId, Reader, Value, Writer, collection,
};

#[collection("projects")]
#[derive(Debug, Clone, PartialEq)]
struct Project {
    #[loam(index)]
    code: String,
    name: String,
}

#[collection("todos")]
#[derive(Debug, Clone, PartialEq)]
struct Todo {
    project_id: Id<Project>,
    parent_todo: Option<Id<Todo>>,
    #[loam(index)]
    title: String,
    votes: i64,
    done: bool,
    notes: Option<String>,
}

#[collection("ui_prefs", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct UiPref {
    theme: String,
}

fn fetch_todo<R: Reader>(store: &R, id: &Id<Todo>) -> Result<Option<Doc<Todo>>, LoamError> {
    store.get(id)
}

fn create_todo<W: Writer>(
    store: &mut W,
    project_id: &Id<Project>,
    title: &str,
) -> Result<Id<Todo>, LoamError> {
    store.create(&Todo {
        project_id: project_id.clone(),
        parent_todo: None,
        title: title.to_string(),
        votes: 0,
        done: false,
        notes: None,
    })
}

#[test]
fn key_addressed_id_crud_typed_refs_direct_tx_and_generic_traits() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("slice_02_direct.sqlite");
    let clock = Arc::new(ManualClock::new(1_700_100_000_000));

    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(NodeId([1u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .unwrap();
    db.register::<Project>().unwrap();
    db.register::<Todo>().unwrap();
    db.register::<UiPref>().unwrap();

    // Direct inherent create returns typed Id<Project> with zero turbofish or handle ceremony.
    let proj_id: Id<Project> = db
        .create(&Project {
            code: "LOAM".to_string(),
            name: "Loam Core".to_string(),
        })
        .unwrap();
    assert_eq!(proj_id.collection(), "projects");
    assert_eq!(proj_id.as_str().len(), 36);

    // Generic Writer helper works directly on &mut LoamDb; Todo stores typed Id<Project> field!
    let id1 = create_todo(&mut db, &proj_id, "Ship key-addressed Id").unwrap();
    assert_eq!(id1.collection(), "todos");
    assert_eq!(id1.as_str().len(), 36);

    // Generic Reader helper works on &LoamDb, returning Doc<Todo> with typed Id<Project> decoded.
    let fetched = fetch_todo(&db, &id1).unwrap().expect("todo exists");
    assert_eq!(fetched.id, id1);
    assert_eq!(fetched.project_id, proj_id);
    assert_eq!(fetched.parent_todo, None);
    assert_eq!(fetched.title, "Ship key-addressed Id");
    assert!(db.meta(&id1).unwrap().is_some());

    // Idempotent put at explicit typed Id via UiPref::id(...) (zero trait imports needed).
    let pref_id = UiPref::id("appearance");
    let pref_v1 = UiPref {
        theme: "light".to_string(),
    };
    db.put(&pref_id, &pref_v1).unwrap();
    assert_eq!(
        db.get(&pref_id).unwrap(),
        Some(Doc::new(pref_id.clone(), pref_v1))
    );
    let pref_v2 = UiPref {
        theme: "dark".to_string(),
    };
    db.put(&pref_id, &pref_v2).unwrap();
    assert_eq!(
        db.get(&pref_id).unwrap(),
        Some(Doc::new(pref_id.clone(), pref_v2))
    );
    // Local-only collection emitted no EventBlock (only Project + Todo = 2 blocks).
    assert_eq!(db.export_blocks().unwrap().len(), 2);

    // db.tx returns plain R directly (no Commit wrapper) and supports Option<Id<Todo>> refs!
    let id2: Id<Todo> = db
        .tx(|tx| {
            let child_id = tx.create(&Todo {
                project_id: proj_id.clone(),
                parent_todo: Some(id1.clone()),
                title: "Child task".to_string(),
                votes: 2,
                done: false,
                notes: None,
            })?;
            let seen = fetch_todo(tx, &id1)?;
            assert!(seen.is_some());
            Ok(child_id)
        })
        .unwrap();
    assert_eq!(db.export_blocks().unwrap().len(), 3);
    assert_eq!(
        db.get(&id2).unwrap().unwrap().parent_todo,
        Some(id1.clone())
    );

    // No-op db.tx elides EventBlock cleanly while returning plain R.
    let answer: i32 = db
        .tx(|tx| {
            let existing = tx.get(&id1)?.unwrap();
            tx.put(&existing.id, &existing)?;
            Ok(42)
        })
        .unwrap();
    assert_eq!(answer, 42);
    assert_eq!(db.export_blocks().unwrap().len(), 3);

    // Concurrent WAL LoamReader works with inherent get/meta AND generic &impl Reader helpers.
    let reader = db.open_reader().unwrap();
    assert_eq!(
        fetch_todo(&reader, &id2).unwrap().map(|d| d.data.title),
        Some("Child task".to_string())
    );
    assert_eq!(
        reader.get(&id2).unwrap().unwrap().parent_todo,
        Some(id1.clone())
    );
    assert!(reader.meta(&id1).unwrap().is_some());

    // Delete returns bool (true then false) and records DeleteDoc keyed by untyped Id.
    assert!(db.delete(&id2).unwrap());
    assert!(!db.delete(&id2).unwrap());
    assert!(db.get(&id2).unwrap().is_none());

    let all_blocks = db.export_blocks().unwrap();
    assert_eq!(
        all_blocks.last().unwrap().mutations.get(&id2.untyped()),
        Some(&DocOp::DeleteDoc)
    );
    assert_eq!(
        all_blocks[1].mutations.get(&id1.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([
            ("done".to_string(), Value::Bool(false)),
            ("notes".to_string(), Value::Null),
            ("parent_todo".to_string(), Value::Null),
            ("project_id".to_string(), Value::Text(proj_id.to_string())),
            (
                "title".to_string(),
                Value::Text("Ship key-addressed Id".to_string())
            ),
            ("votes".to_string(), Value::Integer(0)),
        ])))
    );
}

#[test]
fn typed_atomic_update_and_fields_patch_ergonomics() {
    let mut db = LoamDb::open_in_memory(NodeId([2u8; 32])).unwrap();
    db.register::<Project>().unwrap();
    db.register::<Todo>().unwrap();

    let proj_id = db
        .create(&Project {
            code: "P".to_string(),
            name: "Proj".to_string(),
        })
        .unwrap();
    let id = db
        .create(&Todo {
            project_id: proj_id,
            parent_todo: None,
            title: "Original".to_string(),
            votes: 1,
            done: false,
            notes: None,
        })
        .unwrap();

    // Atomic update mutates only `votes` & `done` -> C-hook emits surgical diff.
    let updated = db
        .update(&id, |todo| {
            todo.votes += 4;
            todo.done = true;
        })
        .unwrap()
        .expect("doc exists");
    assert_eq!(updated.id, id);
    assert_eq!(updated.votes, 5);
    assert!(updated.done);
    assert_eq!(updated.title, "Original");

    let blocks_after_update = db.export_blocks().unwrap();
    assert_eq!(blocks_after_update.len(), 3);
    assert_eq!(
        blocks_after_update[2].mutations.get(&id.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([
            ("done".to_string(), Value::Bool(true)),
            ("votes".to_string(), Value::Integer(5)),
        ])))
    );

    // No-op update returns Some(doc) without emitting a new EventBlock.
    let noop_updated = db.update(&id, |_| {}).unwrap().expect("doc still exists");
    assert_eq!(noop_updated, updated);
    assert_eq!(db.export_blocks().unwrap().len(), 3);

    // Update on missing document returns Ok(None) and emits no EventBlock.
    assert!(
        db.update(&Todo::id("missing-id"), |t| t.done = true)
            .unwrap()
            .is_none()
    );
    assert_eq!(db.export_blocks().unwrap().len(), 3);

    // Read-free field-level patch with fluent Fields builder (zero Value::... boilerplate!).
    let patched = db
        .patch(
            &id,
            Fields::new()
                .set("votes", 42)
                .set("notes", Some("patched note")),
        )
        .unwrap();
    assert!(patched);
    let after_patch = db.get(&id).unwrap().unwrap();
    assert_eq!(after_patch.votes, 42);
    assert_eq!(after_patch.notes.as_deref(), Some("patched note"));

    let blocks_after_patch = db.export_blocks().unwrap();
    assert_eq!(blocks_after_patch.len(), 4);
    assert_eq!(
        blocks_after_patch[3].mutations.get(&id.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([
            ("notes".to_string(), Value::Text("patched note".to_string())),
            ("votes".to_string(), Value::Integer(42)),
        ])))
    );

    // Patch on absent document returns Ok(false) and emits no EventBlock.
    assert!(
        !db.patch(&Todo::id("missing-id"), Fields::new().set("done", false))
            .unwrap()
    );
    assert_eq!(db.export_blocks().unwrap().len(), 4);

    // Empty patch returns true if document exists, false if absent, and emits no EventBlock.
    assert!(db.patch(&id, Fields::new()).unwrap());
    assert!(!db.patch(&Todo::id("missing-id"), Fields::new()).unwrap());
    assert_eq!(db.export_blocks().unwrap().len(), 4);

    // Unknown field in patch returns UnknownSchemaItem error.
    assert!(matches!(
        db.patch(&id, Fields::new().set("nonexistent", 1)),
        Err(LoamError::UnknownSchemaItem(_))
    ));

    // Patch + update coalesce inside db.tx into a single EventBlock.
    let final_doc = db
        .tx(|tx| {
            tx.patch(&id, Fields::new().set("votes", 100))?;
            tx.update(&id, |t| {
                t.title = "Coalesced Title".to_string();
                t.votes += 1;
            })
        })
        .unwrap()
        .expect("updated inside tx");
    assert_eq!(final_doc.title, "Coalesced Title");
    assert_eq!(final_doc.votes, 101);
    let blocks = db.export_blocks().unwrap();
    assert_eq!(
        blocks.last().unwrap().mutations.get(&id.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([
            (
                "title".to_string(),
                Value::Text("Coalesced Title".to_string())
            ),
            ("votes".to_string(), Value::Integer(101)),
        ])))
    );
}

fn fetch_raw<R: Reader>(store: &R, id: &Id) -> Result<Option<Doc>, LoamError> {
    store.get(id)
}

#[test]
fn dynamic_untyped_id_and_doc_fields_full_verb_parity() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("slice_02_raw.sqlite");

    let mut db = LoamDb::open(&db_path, NodeId([3u8; 32])).unwrap();
    let schema = CollectionSchema::new("widgets")
        .field(FieldDef::new("label", FieldType::Text, false))
        .field(FieldDef::new("count", FieldType::Integer, false))
        .field(FieldDef::new("active", FieldType::Bool, false))
        .field(FieldDef::new("weight", FieldType::Real, true))
        .field(FieldDef::new("payload", FieldType::Bytes, true));
    db.register_collection(&schema).unwrap();

    // Dynamic create_raw returns untyped Id (= Id<Fields>).
    let initial = Fields::new()
        .set("label", "sprocket")
        .set("count", 3)
        .set("active", true)
        .set("weight", 1.25f64)
        .set("payload", vec![0xDEu8, 0xAD]);
    let id: Id = db.create_raw("widgets", &initial).unwrap();
    assert_eq!(id.collection(), "widgets");
    assert_eq!(id.as_str().len(), 36);

    // Dynamic get returns Doc (= Doc<Fields>) with exact typed scalar values.
    let fetched: Doc = fetch_raw(&db, &id).unwrap().expect("raw doc exists");
    assert_eq!(fetched.id, id);
    assert_eq!(fetched.data, initial);
    assert!(db.meta(&id).unwrap().is_some());

    // Dynamic update mutates Fields in place; removing a nullable key persists as Value::Null
    // and the returned Doc matches persisted state.
    let updated = db
        .update(&id, |fields| {
            fields.insert_value("count", 9);
            fields.remove("weight");
        })
        .unwrap()
        .expect("updated raw doc");
    assert_eq!(updated.get("count"), Some(&Value::Integer(9)));
    assert_eq!(updated.get("weight"), Some(&Value::Null));
    assert_eq!(fetch_raw(&db, &id).unwrap(), Some(updated));

    let blocks = db.export_blocks().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        blocks[1].mutations.get(&id),
        Some(&DocOp::Upsert(BTreeMap::from([
            ("count".to_string(), Value::Integer(9)),
            ("weight".to_string(), Value::Null),
        ])))
    );

    // Dynamic put at explicit Id::raw + read-free patch inside tx (including Integer -> Real coercion).
    let explicit_id = Id::raw("widgets", "w-explicit");
    db.tx(|tx| {
        let explicit = Fields::new()
            .set("label", "cog")
            .set("count", 1)
            .set("active", false);
        tx.put(&explicit_id, &explicit)?;
        assert!(tx.patch(
            &explicit_id,
            Fields::new().set("active", true).set("weight", 5),
        )?);
        Ok(())
    })
    .unwrap();
    assert_eq!(db.export_blocks().unwrap().len(), 3);

    // Concurrent WAL LoamReader reads Doc & meta identically (Integer in REAL reads as Value::Real).
    let reader = db.open_reader().unwrap();
    let explicit_doc = fetch_raw(&reader, &explicit_id)
        .unwrap()
        .expect("explicit doc exists");
    assert_eq!(
        explicit_doc.get("label"),
        Some(&Value::Text("cog".to_string()))
    );
    assert_eq!(explicit_doc.get("active"), Some(&Value::Bool(true)));
    assert_eq!(explicit_doc.get("weight"), Some(&Value::Real(5.0)));
    assert_eq!(explicit_doc.get("payload"), Some(&Value::Null));
    assert!(reader.meta(&explicit_id).unwrap().is_some());

    // Dynamic delete returns bool (true then false).
    assert!(db.delete(&explicit_id).unwrap());
    assert!(!db.delete(&explicit_id).unwrap());
    assert!(fetch_raw(&db, &explicit_id).unwrap().is_none());

    // Empty explicit ID on dynamic put and unknown collection fail cleanly.
    assert!(db.put(&Id::raw("widgets", ""), &initial).is_err());
    assert!(matches!(
        db.get(&Id::raw("missing_col", "x")),
        Err(LoamError::UnknownSchemaItem(_))
    ));

    // Typed Id with mismatched collection (e.g. from untrusted deserialization) is rejected cleanly.
    db.register::<Project>().unwrap();
    let bad_typed: Id<Project> = Id::from_parts("widgets", id.as_str());
    assert!(matches!(
        db.get(&bad_typed),
        Err(LoamError::InvalidSchema(_))
    ));
    assert!(matches!(
        db.put(
            &bad_typed,
            &Project {
                code: "X".to_string(),
                name: "Wrong".to_string(),
            }
        ),
        Err(LoamError::InvalidSchema(_))
    ));
    assert!(matches!(
        db.update(&bad_typed, |p| p.name = "Nope".to_string()),
        Err(LoamError::InvalidSchema(_))
    ));
}
