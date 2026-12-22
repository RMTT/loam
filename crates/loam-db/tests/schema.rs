use std::collections::BTreeMap;

use loam_core::{FieldType, Fields, Hlc, LwwStamp, NodeId, Value};
use loam_db::doc_state::{DocStamps, FieldWinner};
use loam_db::rusqlite::{Connection, params};
use loam_db::{CollectionSchema, FieldDef, IndexDef, LoamDb, LoamError};
use tempfile::tempdir;

fn note_v1() -> CollectionSchema {
    CollectionSchema::new("notes")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("body", FieldType::Text, false))
}

fn note_v2() -> CollectionSchema {
    CollectionSchema::new("notes")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("tag", FieldType::Text, true))
        .field(FieldDef::new("body", FieldType::Text, false))
        .index(IndexDef::new("idx_notes_tag", vec!["tag"]))
}

fn note_v3() -> CollectionSchema {
    note_v2()
        .field(FieldDef::new("priority", FieldType::Integer, true))
        .index(IndexDef::new("idx_notes_tag_prio", vec!["tag", "priority"]))
}

#[test]
fn additive_upgrades_preserve_rows_indexes_and_promote_extra_fields() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("schema_upgrade.db");
    let peer_a = NodeId([0x11; 32]);
    let peer_b = NodeId([0x22; 32]);

    let mut db = LoamDb::open(&db_path, peer_a).expect("open");
    db.register_collection(&note_v1()).expect("register v1");

    let id = db
        .create_raw(
            "notes",
            &Fields::new().set("title", "hello").set("body", "v1"),
        )
        .expect("create");
    let id_promote = db
        .create_raw(
            "notes",
            &Fields::new().set("title", "future").set("body", "v1"),
        )
        .expect("create promote");
    drop(db);

    // Inject a remote `extra_fields["tag"]` delta while still on v1 so v2 backfill is exercised.
    {
        let raw = Connection::open(&db_path).expect("raw open");
        let mut stamps = DocStamps::default();
        stamps.apply_field_stamps(
            ["title".to_owned(), "body".to_owned()],
            LwwStamp::new(Hlc::new(100, 0), peer_a),
            false,
        );
        stamps.extra_fields.insert(
            "tag".to_owned(),
            FieldWinner {
                stamp: LwwStamp::new(Hlc::new(200, 0), peer_b),
                value: Value::Text("from-v2-peer".to_owned()),
                is_stable: false,
            },
        );
        raw.execute(
            "INSERT OR IGNORE INTO _loam_peers (node_id) VALUES (?1)",
            params![peer_b.0.as_slice()],
        )
        .expect("insert peer_b");
        let peer_a_id: i64 = raw
            .query_row(
                "SELECT peer_id FROM _loam_peers WHERE node_id = ?1",
                params![peer_a.0.as_slice()],
                |r| r.get(0),
            )
            .expect("peer_a id");
        let peer_b_id: i64 = raw
            .query_row(
                "SELECT peer_id FROM _loam_peers WHERE node_id = ?1",
                params![peer_b.0.as_slice()],
                |r| r.get(0),
            )
            .expect("peer_b id");
        let row = stamps
            .to_inline_meta(&note_v1(), &mut |n| {
                Ok::<_, loam_core::CoreError>(loam_db::PeerId(if n == peer_a {
                    peer_a_id
                } else {
                    peer_b_id
                }))
            })
            .expect("encode inline");
        raw.execute(
            "UPDATE notes SET _loam_hlc = ?1, _loam_peer = ?2, _loam_flags = ?3, _loam_deltas = ?4 WHERE _id = ?5",
            params![
                row.base_hlc.to_bytes().as_slice(),
                row.base_peer_id.0,
                row.flags,
                row.deltas.as_deref(),
                id_promote.as_str(),
            ],
        )
        .expect("inject extra_fields");
    }

    // Reopen and jump directly from v1 -> v3 in one call (mid-struct + trailing columns + 2 indexes).
    let mut db = LoamDb::open(&db_path, peer_a).expect("reopen");
    db.register_collection(&note_v3())
        .expect("upgrade v1 -> v3");
    // Re-registering with reordered fields/indexes is idempotent.
    db.register_collection(&note_v3())
        .expect("idempotent re-register");

    let doc = db.get(&id).expect("get v1 row").expect("present");
    assert_eq!(doc.get("title"), Some(&Value::Text("hello".into())));
    assert_eq!(doc.get("tag"), Some(&Value::Null));
    assert_eq!(doc.get("priority"), Some(&Value::Null));

    let promoted = db.get(&id_promote).expect("get promoted").expect("present");
    assert_eq!(
        promoted.get("tag"),
        Some(&Value::Text("from-v2-peer".into()))
    );

    let indexes: Vec<String> = db
        .sql_query(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'notes' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            [],
            |r| r.get(0),
        )
        .expect("indexes");
    assert_eq!(indexes, vec!["idx_notes_tag", "idx_notes_tag_prio"]);

    // Patching a newly added column emits a surgical diff.
    db.patch(&id, Fields::new().set("priority", 5i64))
        .expect("patch priority");
    let last = db.sync().export_since(&[]).expect("export").pop().unwrap();
    assert_eq!(
        last.mutations,
        BTreeMap::from([(
            id,
            loam_core::DocOp::Upsert(BTreeMap::from([("priority".to_owned(), Value::Integer(5))])),
        )])
    );
}

#[test]
fn breaking_schema_changes_are_rejected_atomically_without_partial_ddl() {
    let mut db = LoamDb::open_in_memory(NodeId([0x33; 32])).expect("open");
    db.register_collection(&note_v2()).expect("register v2");
    db.register_collection(&CollectionSchema::new("other").field(FieldDef::new(
        "tag",
        FieldType::Text,
        true,
    )))
    .expect("register other");

    let breaking = [
        // Removed field
        CollectionSchema::new("notes")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("body", FieldType::Text, false))
            .index(IndexDef::new("idx_notes_tag", vec!["tag"])),
        // Retyped field
        CollectionSchema::new("notes")
            .field(FieldDef::new("title", FieldType::Integer, false))
            .field(FieldDef::new("tag", FieldType::Text, true))
            .field(FieldDef::new("body", FieldType::Text, false))
            .index(IndexDef::new("idx_notes_tag", vec!["tag"])),
        // Nullability flip
        CollectionSchema::new("notes")
            .field(FieldDef::new("title", FieldType::Text, true))
            .field(FieldDef::new("tag", FieldType::Text, true))
            .field(FieldDef::new("body", FieldType::Text, false))
            .index(IndexDef::new("idx_notes_tag", vec!["tag"])),
        // Non-null new field (combined with a valid nullable field to prove atomicity)
        note_v2()
            .field(FieldDef::new("valid_extra", FieldType::Text, true))
            .field(FieldDef::new("bad_required", FieldType::Integer, false)),
        // Replicated flag flip
        note_v2().with_replicated(false),
        // Omitted existing index
        CollectionSchema::new("notes")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("tag", FieldType::Text, true))
            .field(FieldDef::new("body", FieldType::Text, false)),
        // Redefined index columns
        CollectionSchema::new("notes")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("tag", FieldType::Text, true))
            .field(FieldDef::new("body", FieldType::Text, false))
            .index(IndexDef::new("idx_notes_tag", vec!["body"])),
        // Case-insensitive column collision
        note_v2().field(FieldDef::new("TITLE", FieldType::Text, true)),
    ];

    for bad in breaking {
        assert!(
            matches!(
                db.register_collection(&bad),
                Err(LoamError::InvalidSchema(_))
            ),
            "expected InvalidSchema for breaking evolution"
        );
    }

    // Cross-collection index name collision must also fail cleanly without leaking DDL.
    let colliding_other = CollectionSchema::new("other")
        .field(FieldDef::new("tag", FieldType::Text, true))
        .field(FieldDef::new("leaked_col", FieldType::Text, true))
        .index(IndexDef::new("idx_notes_tag", vec!["tag"]));
    assert!(db.register_collection(&colliding_other).is_err());

    let notes_cols: Vec<String> = db
        .sql_query("SELECT name FROM pragma_table_info('notes')", [], |r| {
            r.get(0)
        })
        .expect("notes cols");
    assert!(!notes_cols.iter().any(|c| c == "valid_extra"));

    let other_cols: Vec<String> = db
        .sql_query("SELECT name FROM pragma_table_info('other')", [], |r| {
            r.get(0)
        })
        .expect("other cols");
    assert!(!other_cols.iter().any(|c| c == "leaked_col"));
}

#[test]
fn reopen_and_long_lived_wal_reader_discover_new_collections_and_additive_columns() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("reader_schema.db");

    let mut db = LoamDb::open(&db_path, NodeId([0x44; 32])).expect("open");
    // Open a long-lived reader BEFORE any collections are registered.
    let mut reader = db.open_reader().expect("open reader");

    db.register_collection(&note_v1()).expect("register v1");
    let id = db
        .create_raw(
            "notes",
            &Fields::new().set("title", "first").set("body", "hello"),
        )
        .expect("create");

    // Reader auto-discovers the new collection without reopening.
    assert_eq!(
        reader.get(&id).expect("reader get").unwrap().get("title"),
        Some(&Value::Text("first".into()))
    );
    assert!(reader.meta(&id).expect("reader meta").is_some());

    // Writer evolves schema additively; reader picks up new column after refresh_schemas().
    db.register_collection(&note_v2()).expect("upgrade v2");
    db.patch(&id, Fields::new().set("tag", "urgent"))
        .expect("patch tag");

    reader.refresh_schemas().expect("refresh schemas");
    let rows = reader.query_raw("notes").fetch().expect("query_raw");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("tag"), Some(&Value::Text("urgent".into())));

    // Reopening from disk without calling register_collection hydrates from `_loam_collections`.
    drop(reader);
    drop(db);
    let mut reopened = LoamDb::open(&db_path, NodeId([0x44; 32])).expect("reopen");
    assert_eq!(
        reopened.get(&id).expect("reopen get").unwrap().get("tag"),
        Some(&Value::Text("urgent".into()))
    );
    reopened
        .patch(&id, Fields::new().set("tag", "done"))
        .expect("post-reopen patch");
    assert_eq!(
        reopened.get(&id).expect("get").unwrap().get("tag"),
        Some(&Value::Text("done".into()))
    );
}

#[test]
fn reserved_meta_case_indexes_table_collision_and_extra_map_fields_upgrade() {
    use loam_core::{DocOp, EventBlock, LoamMap, MapDelta, MapKey};

    let mut db = LoamDb::open_in_memory(NodeId([0x55; 32])).expect("open");

    // 1. Case-insensitive `_meta` collection name and `idx_loam_`/`sqlite_` index prefixes rejected.
    for bad_col in ["users_META", "Items_Meta"] {
        assert!(matches!(
            db.register_collection(&CollectionSchema::new(bad_col).field(FieldDef::new(
                "x",
                FieldType::Text,
                false
            ))),
            Err(LoamError::InvalidSchema(_))
        ));
    }
    for bad_idx in ["idx_loam_custom", "IDX_LOAM_UP", "sqlite_auto"] {
        assert!(matches!(
            db.register_collection(
                &CollectionSchema::new("widgets")
                    .field(FieldDef::new("x", FieldType::Text, false))
                    .index(IndexDef::new(bad_idx, vec!["x"]))
            ),
            Err(LoamError::InvalidSchema(_))
        ));
    }

    // 2. Remote EventBlock with a future Map field promotes `extra_map_fields` on schema upgrade.
    let v1 = CollectionSchema::new("profiles").field(FieldDef::new("name", FieldType::Text, false));
    db.register_collection(&v1).expect("v1");

    let mut mdelta = MapDelta {
        ensure_map: true,
        ops: BTreeMap::new(),
    };
    mdelta
        .ops
        .insert(MapKey::from("k"), loam_core::MapOp::Set(Value::Integer(42)));
    let remote = EventBlock::new(
        vec![],
        BTreeMap::from([(
            loam_core::Id::raw("profiles", "p1"),
            DocOp::Patch {
                fields: BTreeMap::from([("name".into(), Value::Text("Ada".into()))]),
                maps: BTreeMap::from([("attrs".into(), mdelta)]),
            },
        )]),
        Hlc::new(200, 0),
        NodeId([0x66; 32]),
    )
    .unwrap();
    db.sync()
        .load_blocks([remote])
        .expect("load v2 delta on v1");

    let v2 = v1.field(FieldDef::new("attrs", FieldType::Map, true));
    db.register_collection(&v2).expect("upgrade v2");
    let mut expected = LoamMap::new();
    expected.insert(MapKey::from("k"), Value::Integer(42));
    assert_eq!(
        db.get(&loam_core::Id::raw("profiles", "p1"))
            .unwrap()
            .unwrap()
            .get("attrs"),
        Some(&Value::Map(expected))
    );
}

#[test]
fn scoped_collection_creates_non_unique_auto_index_without_extra_columns() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("scoped_schema.db");
    let peer = NodeId([0x77; 32]);

    let scoped = CollectionSchema::new("tasks")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .scope_field("project_id");
    let unscoped = CollectionSchema::new("notes")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false));

    let mut db = LoamDb::open(&db_path, peer).expect("open");
    db.register_collection(&scoped).expect("register scoped");
    db.register_collection(&unscoped)
        .expect("register unscoped");

    // 1. Auto-index `idx_tasks_scope_project_id` exists and is non-unique (`unique == 0`).
    let idx_info: Vec<(String, i64)> = db
        .sql_query(
            "SELECT name, \"unique\" FROM pragma_index_list('tasks')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("index list");
    assert!(
        idx_info
            .iter()
            .any(|(name, unique)| name == "idx_tasks_scope_project_id" && *unique == 0),
        "expected non-unique auto scope index, got {idx_info:?}"
    );

    // 2. Scoped Present Table adds zero extra SQLite columns; `_loam_*` offsets match unscoped.
    let cols = |table: &str, db: &LoamDb| -> Vec<(i64, String)> {
        db.sql_query(
            &format!("SELECT cid, name FROM pragma_table_info('{table}') ORDER BY cid"),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("table info")
    };
    let expected_cols = vec![
        (0, "_id".to_string()),
        (1, "_loam_hlc".to_string()),
        (2, "_loam_peer".to_string()),
        (3, "_loam_flags".to_string()),
        (4, "_loam_deltas".to_string()),
        (5, "project_id".to_string()),
        (6, "title".to_string()),
    ];
    assert_eq!(cols("tasks", &db), expected_cols);
    assert_eq!(cols("notes", &db), expected_cols);

    // 3. Reopen preserves `scope_field` from `_loam_collections`.
    drop(db);
    let mut reopened = LoamDb::open(&db_path, peer).expect("reopen");
    // Re-registering identical scoped schema is idempotent.
    reopened
        .register_collection(&scoped)
        .expect("idempotent scoped re-register");
    // Changing/removing/adding scope_field is rejected after reopen.
    assert!(matches!(
        reopened.register_collection(&unscoped.clone().scope_field("project_id")),
        Err(LoamError::InvalidSchema(_))
    ));
}

#[test]
fn auto_scope_index_respects_leading_column_coverage_and_non_leading_indexes() {
    let mut db = LoamDb::open_in_memory(NodeId([0x88; 32])).expect("open");

    // Single-column user index on scope field skips auto-index.
    let single = CollectionSchema::new("t_single")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .scope_field("project_id")
        .index(IndexDef::new("idx_single_proj", vec!["project_id"]));
    db.register_collection(&single).expect("register single");
    let single_idxs: Vec<String> = db
        .sql_query(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 't_single' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            [],
            |r| r.get(0),
        )
        .expect("single idxs");
    assert_eq!(single_idxs, vec!["idx_single_proj"]);

    // Composite leading-column user index (declared before .scope_field) skips auto-index.
    let composite = CollectionSchema::new("t_comp")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .index(IndexDef::new(
            "idx_comp_proj_title",
            vec!["project_id", "title"],
        ))
        .scope_field("project_id");
    db.register_collection(&composite)
        .expect("register composite");
    let comp_idxs: Vec<String> = db
        .sql_query(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 't_comp' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            [],
            |r| r.get(0),
        )
        .expect("comp idxs");
    assert_eq!(comp_idxs, vec!["idx_comp_proj_title"]);

    // Non-leading user index (scope field is second column) still creates auto-index.
    let non_leading = CollectionSchema::new("t_nonlead")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .scope_field("project_id")
        .index(IndexDef::new(
            "idx_nonlead_title_proj",
            vec!["title", "project_id"],
        ));
    db.register_collection(&non_leading)
        .expect("register non_leading");
    let nonlead_idxs: Vec<String> = db
        .sql_query(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 't_nonlead' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            [],
            |r| r.get(0),
        )
        .expect("nonlead idxs");
    assert_eq!(
        nonlead_idxs,
        vec!["idx_nonlead_title_proj", "idx_t_nonlead_scope_project_id"]
    );
}

#[test]
fn additive_upgrade_rejects_adding_removing_or_changing_scope_field() {
    let mut db = LoamDb::open_in_memory(NodeId([0x99; 32])).expect("open");

    let unscoped = CollectionSchema::new("docs")
        .field(FieldDef::new("org_id", FieldType::Text, false))
        .field(FieldDef::new("team_id", FieldType::Text, false));
    db.register_collection(&unscoped)
        .expect("register unscoped");
    // Adding scope_field is rejected.
    assert!(matches!(
        db.register_collection(&unscoped.clone().scope_field("org_id")),
        Err(LoamError::InvalidSchema(_))
    ));

    let scoped = CollectionSchema::new("tasks")
        .field(FieldDef::new("org_id", FieldType::Text, false))
        .field(FieldDef::new("team_id", FieldType::Text, false))
        .scope_field("org_id");
    db.register_collection(&scoped).expect("register scoped");

    // Removing scope_field is rejected.
    let removed = CollectionSchema::new("tasks")
        .field(FieldDef::new("org_id", FieldType::Text, false))
        .field(FieldDef::new("team_id", FieldType::Text, false));
    assert!(matches!(
        db.register_collection(&removed),
        Err(LoamError::InvalidSchema(_))
    ));

    // Changing scope_field is rejected.
    let changed = scoped.clone().scope_field("team_id");
    assert!(matches!(
        db.register_collection(&changed),
        Err(LoamError::InvalidSchema(_))
    ));

    // Adding a new user index colliding case-insensitively with existing auto scope index fails.
    let colliding_idx = scoped
        .clone()
        .index(IndexDef::new("IDX_TASKS_SCOPE_ORG_ID", vec!["org_id"]));
    assert!(matches!(
        db.register_collection(&colliding_idx),
        Err(LoamError::InvalidSchema(_))
    ));

    // Valid additive nullable column + non-colliding index succeeds and preserves scope_field.
    let evolved = scoped
        .field(FieldDef::new("note", FieldType::Text, true))
        .index(IndexDef::new("idx_tasks_team", vec!["team_id"]));
    db.register_collection(&evolved)
        .expect("valid additive upgrade on scoped collection");
    assert!(matches!(
        db.register_collection(&evolved.clone().scope_field("team_id")),
        Err(LoamError::InvalidSchema(_))
    ));

    // Cross-collection collision with an auto-generated scope index fails cleanly.
    let cross_col = CollectionSchema::new("other")
        .field(FieldDef::new("x", FieldType::Text, false))
        .index(IndexDef::new("idx_tasks_scope_org_id", vec!["x"]));
    assert!(matches!(
        db.register_collection(&cross_col),
        Err(LoamError::InvalidSchema(_))
    ));
}
