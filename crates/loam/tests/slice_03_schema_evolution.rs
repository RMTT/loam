use std::collections::BTreeMap;

use loam::{
    CollectionSchema, DocOp, FieldDef, FieldType, Fields, Id, IndexDef, LoamDb, LoamError, NodeId,
    Value, collection,
};

#[collection("notes")]
#[derive(Debug, Clone, PartialEq)]
struct NoteV1 {
    title: String,
    pinned: bool,
}

// V2 adds a trailing nullable field AND a new secondary index.
#[collection("notes")]
#[derive(Debug, Clone, PartialEq)]
struct NoteV2 {
    title: String,
    pinned: bool,
    #[loam(index)]
    tag: Option<String>,
}

// V3 inserts a nullable field in the MIDDLE of the struct and adds a composite index.
#[collection("notes", index("idx_notes_pinned_score", "pinned", "score"))]
#[derive(Debug, Clone, PartialEq)]
struct NoteV3 {
    title: String,
    score: Option<f64>,
    pinned: bool,
    #[loam(index)]
    tag: Option<String>,
}

#[collection("local_cache", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct LocalCacheV1 {
    key_name: String,
}

#[collection("local_cache", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct LocalCacheV2 {
    key_name: String,
    #[loam(index)]
    etag: Option<String>,
}

fn table_indexes(db: &LoamDb, table: &str) -> Vec<String> {
    db.sql_query(
        "SELECT name FROM sqlite_master
         WHERE type = 'index' AND tbl_name = ?1 AND name NOT LIKE 'sqlite_%'
         ORDER BY name ASC",
        [table],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn additive_nullable_fields_mid_struct_order_and_secondary_indexes() {
    let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    db.register::<NoteV1>().unwrap();

    let id1 = db
        .create(&NoteV1 {
            title: "First".to_string(),
            pinned: true,
        })
        .unwrap();
    let meta_before = db.meta(&id1).unwrap().expect("v1 meta exists");
    assert_eq!(db.export_blocks().unwrap().len(), 1);

    // Upgrade v1 -> v2: adds nullable `tag` + single-field index `idx_notes_tag`.
    db.register::<NoteV2>().unwrap();
    // Re-registering v2 is idempotent and leaves existing CRDT metadata/history undisturbed.
    db.register::<NoteV2>().unwrap();
    assert_eq!(db.meta(&id1).unwrap(), Some(meta_before));
    assert_eq!(db.export_blocks().unwrap().len(), 1);

    // Existing live doc preserved with tag = None.
    let v2_existing = db
        .get(&NoteV2::id(id1.as_str()))
        .unwrap()
        .expect("v2 exists");
    assert_eq!(
        v2_existing.data,
        NoteV2 {
            title: "First".to_string(),
            pinned: true,
            tag: None,
        }
    );

    // Patching the newly added field updates Present Table and emits surgical EventBlock diff.
    assert!(
        db.patch(&NoteV2::id(id1.as_str()), Fields::new().set("tag", "rust"))
            .unwrap()
    );
    let blocks = db.export_blocks().unwrap();
    assert_eq!(
        blocks.last().unwrap().mutations.get(&id1.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([(
            "tag".to_string(),
            Value::Text("rust".to_string()),
        )])))
    );

    // Upgrade v2 -> v3: adds mid-struct nullable `score` + composite index `idx_notes_pinned_score`.
    db.register::<NoteV3>().unwrap();
    db.register::<NoteV3>().unwrap();

    // Typed get & query map columns cleanly into NoteV3's struct field order even though
    // `score` was appended physically at the end of the SQLite table.
    let v3_doc = db
        .get(&NoteV3::id(id1.as_str()))
        .unwrap()
        .expect("v3 exists");
    assert_eq!(
        v3_doc.data,
        NoteV3 {
            title: "First".to_string(),
            score: None,
            pinned: true,
            tag: Some("rust".to_string()),
        }
    );

    // Updating the newly added mid-struct field through `update` captures ONLY `score` in C-hook!
    let updated = db
        .update(&NoteV3::id(id1.as_str()), |n| {
            n.score = Some(9.5);
        })
        .unwrap()
        .expect("updated v3");
    assert_eq!(updated.score, Some(9.5));
    assert!(updated.pinned);
    assert_eq!(updated.tag.as_deref(), Some("rust"));

    let blocks = db.export_blocks().unwrap();
    assert_eq!(
        blocks.last().unwrap().mutations.get(&id1.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([(
            "score".to_string(),
            Value::Real(9.5),
        )])))
    );

    // Querying all V3 docs works with the struct's column order.
    let all_v3 = db
        .query::<NoteV3>()
        .filter("score > 5.0", [])
        .fetch()
        .unwrap();
    assert_eq!(all_v3.len(), 1);
    assert_eq!(all_v3[0].title, "First");
    assert_eq!(all_v3[0].score, Some(9.5));

    // Verify both newly created secondary indexes exist in SQLite catalog.
    assert_eq!(
        table_indexes(&db, "notes"),
        vec![
            "idx_notes_pinned_score".to_string(),
            "idx_notes_tag".to_string(),
        ]
    );
}

#[test]
fn breaking_schema_changes_are_rejected_atomically_without_partial_ddl() {
    let mut db = LoamDb::open_in_memory(NodeId([2u8; 32])).unwrap();
    let v1 = CollectionSchema::new("items")
        .field(FieldDef::new("name", FieldType::Text, false))
        .field(FieldDef::new("note", FieldType::Text, true))
        .index(IndexDef::new("idx_items_name", vec!["name"]));
    db.register_collection(&v1).unwrap();

    let id = db
        .create_raw(
            "items",
            &Fields::new().set("name", "wrench").set("note", "steel"),
        )
        .unwrap();

    let breaking_cases: Vec<(&str, CollectionSchema)> = vec![
        (
            "removed field",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "renamed field",
            CollectionSchema::new("items")
                .field(FieldDef::new("title", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["title"])),
        ),
        (
            "type changed",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Integer, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "nullable to non-null",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, false))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "non-null to nullable",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, true))
                .field(FieldDef::new("note", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "valid nullable addition paired with non-nullable addition",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .field(FieldDef::new("safe_extra", FieldType::Text, true))
                .field(FieldDef::new("bad_required", FieldType::Integer, false))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "replicated flipped",
            CollectionSchema::new("items")
                .with_replicated(false)
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "omitted existing index paired with valid nullable addition",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .field(FieldDef::new("safe_extra", FieldType::Text, true)),
        ),
        (
            "redefined existing index fields",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["name", "note"])),
        ),
        (
            "forbidden UNIQUE constraint on new field",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .field(FieldDef::new("sku", FieldType::Text, true).unique())
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "forbidden FOREIGN KEY constraint on new field",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .field(FieldDef::new("owner_id", FieldType::Text, true).foreign_key("users", "_id"))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "forbidden UNIQUE secondary index paired with valid nullable addition",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .field(FieldDef::new("safe_extra", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["name"]))
                .index(IndexDef::new("idx_items_note_unique", vec!["note"]).unique()),
        ),
        (
            "case-only column name collision",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .field(FieldDef::new("Note", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["name"])),
        ),
        (
            "case-only index name collision",
            CollectionSchema::new("items")
                .field(FieldDef::new("name", FieldType::Text, false))
                .field(FieldDef::new("note", FieldType::Text, true))
                .index(IndexDef::new("idx_items_name", vec!["name"]))
                .index(IndexDef::new("IDX_ITEMS_NAME", vec!["note"])),
        ),
    ];

    for (label, bad_schema) in breaking_cases {
        let err = db
            .register_collection(&bad_schema)
            .expect_err(&format!("expected InvalidSchema for case: {label}"));
        assert!(
            matches!(err, LoamError::InvalidSchema(_)),
            "expected InvalidSchema for '{label}', got {err:?}"
        );
    }

    // Cross-collection index name collision (exact or case-only) is rejected without phantom catalog entries.
    let other_v1 =
        CollectionSchema::new("other_items").field(FieldDef::new("label", FieldType::Text, false));
    db.register_collection(&other_v1).unwrap();
    assert!(matches!(
        db.register_collection(
            &other_v1
                .clone()
                .index(IndexDef::new("IDX_ITEMS_NAME", vec!["label"]))
        ),
        Err(LoamError::InvalidSchema(_))
    ));
    assert!(table_indexes(&db, "other_items").is_empty());

    // Verify zero partial DDL leaked onto the Present Table, indexes, or `_loam_collections`.
    let cols: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('items') ORDER BY cid ASC",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        cols,
        vec![
            "_id",
            "_loam_hlc",
            "_loam_peer",
            "_loam_flags",
            "_loam_deltas",
            "name",
            "note"
        ]
    );
    assert_eq!(
        table_indexes(&db, "items"),
        vec!["idx_items_name".to_string()]
    );

    let stored_blob: Vec<u8> = db
        .sql_query_one(
            "SELECT schema_blob FROM _loam_collections WHERE collection = 'items'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .expect("items schema stored");
    let stored_schema = CollectionSchema::from_bytes(&stored_blob).unwrap();
    assert_eq!(stored_schema, v1);

    // Existing row and metadata remain completely unaffected.
    let meta_before = db.meta(&id).unwrap().expect("item meta exists");
    let doc = db.get(&id).unwrap().expect("existing row intact");
    assert_eq!(doc.get("name"), Some(&Value::Text("wrench".to_string())));

    // Index-only additive upgrade creates the new index without disturbing rows or metadata,
    // and re-registering with reordered fields/indexes stays idempotent.
    let v2 = v1
        .clone()
        .index(IndexDef::new("idx_items_note", vec!["note"]));
    db.register_collection(&v2).unwrap();
    assert_eq!(
        table_indexes(&db, "items"),
        vec!["idx_items_name".to_string(), "idx_items_note".to_string()]
    );
    assert_eq!(db.meta(&id).unwrap(), Some(meta_before));
    assert_eq!(
        db.get(&id).unwrap().unwrap().get("note"),
        Some(&Value::Text("steel".to_string()))
    );

    let v2_reordered = CollectionSchema::new("items")
        .field(FieldDef::new("note", FieldType::Text, true))
        .field(FieldDef::new("name", FieldType::Text, false))
        .index(IndexDef::new("idx_items_note", vec!["note"]))
        .index(IndexDef::new("idx_items_name", vec!["name"]));
    db.register_collection(&v2_reordered).unwrap();

    // Mid-transaction DDL failure rolls back earlier ALTER TABLE ADD COLUMN cleanly.
    db.tx(|tx| {
        tx.sql_exec(
            "CREATE INDEX idx_external_collision ON other_items(label)",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let mid_tx_fail = v2
        .clone()
        .field(FieldDef::new("would_leak", FieldType::Text, true))
        .index(IndexDef::new("idx_external_collision", vec!["would_leak"]));
    assert!(matches!(
        db.register_collection(&mid_tx_fail),
        Err(LoamError::Sqlite(_))
    ));
    let cols_after_rollback: Vec<String> = db
        .sql_query(
            "SELECT name FROM pragma_table_info('items') ORDER BY cid ASC",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        cols_after_rollback,
        vec![
            "_id",
            "_loam_hlc",
            "_loam_peer",
            "_loam_flags",
            "_loam_deltas",
            "name",
            "note"
        ]
    );
}

#[test]
fn single_step_multi_field_and_multi_index_upgrade_v1_to_v3() {
    let mut db = LoamDb::open_in_memory(NodeId([4u8; 32])).unwrap();
    db.register::<NoteV1>().unwrap();
    let id = db
        .create(&NoteV1 {
            title: "Jump".to_string(),
            pinned: false,
        })
        .unwrap();

    // Jump directly from NoteV1 -> NoteV3 in a single register() call (2 new nullable fields + 2 new indexes).
    db.register::<NoteV3>().unwrap();
    let doc = db.get(&NoteV3::id(id.as_str())).unwrap().expect("v3 doc");
    assert_eq!(
        doc.data,
        NoteV3 {
            title: "Jump".to_string(),
            score: None,
            pinned: false,
            tag: None,
        }
    );
    let updated = db
        .update(&NoteV3::id(id.as_str()), |n| {
            n.score = Some(7.5);
            n.tag = Some("multi".to_string());
        })
        .unwrap()
        .expect("updated");
    assert_eq!(updated.score, Some(7.5));
    assert_eq!(updated.tag.as_deref(), Some("multi"));
}

#[test]
fn file_backed_reopen_wal_reader_and_local_collection_after_additive_evolution() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("evolution_wal.sqlite");

    // Step 1: Open v1 DB, insert initial replicated + local docs, and close.
    let old_note_id = {
        let mut db = LoamDb::open(&db_path, NodeId([9u8; 32])).unwrap();
        db.register::<NoteV1>().unwrap();
        db.register::<LocalCacheV1>().unwrap();

        let id = db
            .create(&NoteV1 {
                title: "Legacy".to_string(),
                pinned: false,
            })
            .unwrap();
        db.put(
            &LocalCacheV1::id("c1"),
            &LocalCacheV1 {
                key_name: "feed".to_string(),
            },
        )
        .unwrap();
        id
    };

    // Step 2: Reopen, evolve to NoteV3 (mid-struct nullable + indexes) and LocalCacheV2,
    // mutate old + new docs, and verify concurrent WAL LoamReader immediately sees both.
    let new_note_id = {
        let mut db = LoamDb::open(&db_path, NodeId([9u8; 32])).unwrap();
        // Reading NoteV3 before registering fails cleanly with UnknownSchemaItem.
        assert!(matches!(
            db.get(&NoteV3::id(old_note_id.as_str())),
            Err(LoamError::UnknownSchemaItem(_))
        ));

        db.register::<NoteV2>().unwrap();
        db.register::<NoteV3>().unwrap();
        db.register::<LocalCacheV2>().unwrap();

        db.patch(
            &NoteV3::id(old_note_id.as_str()),
            Fields::new().set("tag", "migrated").set("score", 4.0f64),
        )
        .unwrap();

        let created = db
            .create(&NoteV3 {
                title: "Fresh".to_string(),
                score: Some(10.0),
                pinned: true,
                tag: Some("v3".to_string()),
            })
            .unwrap();

        db.patch(
            &LocalCacheV2::id("c1"),
            Fields::new().set("etag", "W/\"abc\""),
        )
        .unwrap();

        let reader = db.open_reader().unwrap();
        let old_doc = reader
            .get(&NoteV3::id(old_note_id.as_str()))
            .unwrap()
            .expect("old note visible on reader");
        assert_eq!(old_doc.title, "Legacy");
        assert_eq!(old_doc.score, Some(4.0));
        assert_eq!(old_doc.tag.as_deref(), Some("migrated"));

        let high = reader
            .query::<NoteV3>()
            .filter("score >= 10.0", [])
            .fetch()
            .unwrap();
        assert_eq!(high.len(), 1);
        assert_eq!(high[0].id, created);

        let cache = reader
            .get(&LocalCacheV2::id("c1"))
            .unwrap()
            .expect("local cache visible on reader");
        assert_eq!(cache.etag.as_deref(), Some("W/\"abc\""));
        assert!(reader.meta(&LocalCacheV2::id("c1")).unwrap().is_none());

        created
    };

    // Step 3: Reopen WITHOUT re-registering — persisted `_loam_collections` drives everything!
    let mut reopened = LoamDb::open(&db_path, NodeId([9u8; 32])).unwrap();
    let reader = reopened.open_reader().unwrap();

    let all_notes = reader
        .query::<NoteV3>()
        .filter("tag IS NOT NULL", [])
        .fetch()
        .unwrap();
    assert_eq!(all_notes.len(), 2);

    let raw_new = reader
        .get(&Id::raw("notes", new_note_id.as_str()))
        .unwrap()
        .expect("raw read sees evolved columns");
    assert_eq!(raw_new.get("score"), Some(&Value::Real(10.0)));
    assert_eq!(raw_new.get("tag"), Some(&Value::Text("v3".to_string())));

    // Reopened DB can continue writing both old and newly added fields cleanly.
    let updated = reopened
        .update(&new_note_id, |n| {
            n.score = Some(11.5);
        })
        .unwrap()
        .expect("updated after reopen");
    assert_eq!(updated.score, Some(11.5));
    assert_eq!(
        reopened
            .export_blocks()
            .unwrap()
            .last()
            .unwrap()
            .mutations
            .get(&new_note_id.untyped()),
        Some(&DocOp::Upsert(BTreeMap::from([(
            "score".to_string(),
            Value::Real(11.5),
        )])))
    );
}
