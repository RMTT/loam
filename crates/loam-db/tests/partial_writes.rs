use loam_core::{
    CollectionFilter, FieldType, Fields, Id, NodeId, SyncFilter, SyncMessage, SyncMode, Value,
};
use loam_db::rusqlite::Connection;
use loam_db::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError, SyncConfig};
use tempfile::tempdir;

fn projects_schema() -> CollectionSchema {
    CollectionSchema::new("projects").field(FieldDef::new("name", FieldType::Text, false))
}

fn tasks_schema() -> CollectionSchema {
    CollectionSchema::new("tasks")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .scope_field("project_id")
}

fn drafts_schema() -> CollectionSchema {
    CollectionSchema::new("drafts")
        .with_replicated(false)
        .field(FieldDef::new("body", FieldType::Text, false))
}

fn register_all(db: &mut LoamDb) {
    db.register_collection(&projects_schema())
        .expect("register projects");
    db.register_collection(&tasks_schema())
        .expect("register tasks");
    db.register_collection(&drafts_schema())
        .expect("register drafts");
}

fn partial_mode_proj_a() -> SyncMode {
    SyncMode::from_collection_filters(vec![
        CollectionFilter::whole("projects").expect("projects filter"),
        CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("tasks filter"),
    ])
    .expect("partial mode")
}

fn mark_bootstrapped_on_disk(db_path: &std::path::Path) {
    let raw = Connection::open(db_path).expect("raw open");
    raw.execute(
        "INSERT OR REPLACE INTO _loam_meta (key, value) VALUES ('partial_bootstrapped', X'01')",
        [],
    )
    .expect("mark partial_bootstrapped");
}

fn open_bootstrapped_partial(db_path: &std::path::Path, node_id: NodeId, mode: SyncMode) -> LoamDb {
    {
        let mut db = LoamDb::open_with_config(
            db_path,
            LoamConfig::new(node_id).with_sync_mode(mode.clone()),
        )
        .expect("initial open");
        register_all(&mut db);
    }
    mark_bootstrapped_on_disk(db_path);
    let db = LoamDb::open_with_config(db_path, LoamConfig::new(node_id).with_sync_mode(mode))
        .expect("reopen bootstrapped");
    assert!(db.is_partial_bootstrapped());
    db
}

#[test]
fn pre_bootstrap_blocks_replicated_writes_but_allows_local_only() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("pre_boot.db");
    let node_id = NodeId([0x11; 32]);

    let mut db = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(node_id).with_sync_mode(partial_mode_proj_a()),
    )
    .expect("open partial");
    register_all(&mut db);
    assert!(!db.is_partial_bootstrapped());

    // All replicated write paths fail eagerly with PartialBootstrapRequired.
    assert!(matches!(
        db.create_raw(
            "tasks",
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "blocked"),
        ),
        Err(LoamError::PartialBootstrapRequired(_))
    ));
    assert!(matches!(
        db.put(
            &Id::raw("projects", "p1"),
            &Fields::new().set("name", "Alpha"),
        ),
        Err(LoamError::PartialBootstrapRequired(_))
    ));
    assert!(matches!(
        db.sql_exec(
            "INSERT INTO projects (_id, name) VALUES ('p1', 'Alpha')",
            [],
        ),
        Err(LoamError::PartialBootstrapRequired(_))
    ));

    // Local-only writes (`replicated = false`) succeed immediately with zero EventBlocks.
    let draft_id = db
        .create_raw("drafts", &Fields::new().set("body", "offline scratch"))
        .expect("local-only write succeeds pre-bootstrap");
    assert_eq!(
        db.get(&draft_id)
            .expect("get draft")
            .expect("exists")
            .get("body"),
        Some(&Value::Text("offline scratch".to_string()))
    );
    assert!(db.sync().export_since(&[]).expect("export").is_empty());

    // Also test patch/delete pre-bootstrap on a row inserted directly via raw SQL.
    drop(db);
    {
        let raw = Connection::open(&db_path).expect("raw");
        raw.execute(
            "INSERT INTO tasks (_id, project_id, title) VALUES ('t0', 'proj:A', 'seed')",
            [],
        )
        .expect("seed");
    }
    let mut reopened = LoamDb::open_with_config(
        &db_path,
        LoamConfig::new(node_id).with_sync_mode(partial_mode_proj_a()),
    )
    .expect("reopen");
    assert!(!reopened.is_partial_bootstrapped());
    assert!(matches!(
        reopened.patch(&Id::raw("tasks", "t0"), Fields::new().set("title", "nope")),
        Err(LoamError::PartialBootstrapRequired(_))
    ));
    assert!(matches!(
        reopened.delete(&Id::raw("tasks", "t0")),
        Err(LoamError::PartialBootstrapRequired(_))
    ));
}

#[test]
fn eager_outside_sync_filter_isolates_savepoints_aborts_uncaught_tx_and_allows_mixed_tx() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("filter_guards.db");
    let node_id = NodeId([0x22; 32]);
    let mut db = open_bootstrapped_partial(&db_path, node_id, partial_mode_proj_a());

    // 1. Caught OutsideSyncFilter inside nested savepoint rolls back only the rejected statement.
    db.tx(|tx| {
        tx.put(
            &Id::raw("projects", "p1"),
            &Fields::new().set("name", "Alpha"),
        )?;
        let sp_err = tx.savepoint(|sp| {
            sp.put(
                &Id::raw("tasks", "t_ok"),
                &Fields::new()
                    .set("project_id", "proj:A")
                    .set("title", "rolled back too"),
            )?;
            sp.put(
                &Id::raw("tasks", "t_bad"),
                &Fields::new()
                    .set("project_id", "proj:B")
                    .set("title", "forbidden"),
            )
        });
        assert!(matches!(sp_err, Err(LoamError::OutsideSyncFilter(_))));
        tx.put(
            &Id::raw("drafts", "d1"),
            &Fields::new().set("body", "local draft"),
        )?;
        tx.put(
            &Id::raw("tasks", "t1"),
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "kept"),
        )?;
        Ok(())
    })
    .expect("outer tx commits cleanly");

    assert!(db.get(&Id::raw("projects", "p1")).unwrap().is_some());
    assert!(db.get(&Id::raw("tasks", "t1")).unwrap().is_some());
    assert!(db.get(&Id::raw("drafts", "d1")).unwrap().is_some());
    assert!(db.get(&Id::raw("tasks", "t_ok")).unwrap().is_none());
    assert!(db.get(&Id::raw("tasks", "t_bad")).unwrap().is_none());

    // Multi-slice + mixed local-only commit produces exactly ONE EventBlock containing only
    // replicated docs (projects:p1 + tasks:t1), never drafts:d1.
    let blocks = db.sync().export_since(&[]).expect("export");
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].mutations.contains_key(&Id::raw("projects", "p1")));
    assert!(blocks[0].mutations.contains_key(&Id::raw("tasks", "t1")));
    assert!(!blocks[0].mutations.contains_key(&Id::raw("drafts", "d1")));
    assert_eq!(
        blocks[0]
            .scopes
            .get(&Id::raw("tasks", "t1"))
            .map(String::as_str),
        Some("proj:A")
    );
    assert!(!blocks[0].scopes.contains_key(&Id::raw("projects", "p1")));

    // 2. Uncaught OutsideSyncFilter aborts the entire db.tx atomically, including local-only writes.
    let tx_err = db.tx(|tx| {
        tx.put(
            &Id::raw("drafts", "d_abort"),
            &Fields::new().set("body", "must roll back"),
        )?;
        tx.put(
            &Id::raw("tasks", "t_ok2"),
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "must roll back"),
        )?;
        tx.put(
            &Id::raw("tasks", "t_bad2"),
            &Fields::new()
                .set("project_id", "proj:B")
                .set("title", "denied"),
        )?;
        Ok(())
    });
    assert!(matches!(tx_err, Err(LoamError::OutsideSyncFilter(_))));
    assert!(db.get(&Id::raw("drafts", "d_abort")).unwrap().is_none());
    assert!(db.get(&Id::raw("tasks", "t_ok2")).unwrap().is_none());
    assert!(db.get(&Id::raw("tasks", "t_bad2")).unwrap().is_none());
    assert_eq!(db.sync().export_since(&[]).expect("export").len(), 1);
}

#[test]
fn immutable_scope_rejects_empty_and_all_mutation_paths_including_dormant_revival() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("immutable_scope.db");
    let node_id = NodeId([0x33; 32]);
    let mut db = open_bootstrapped_partial(&db_path, node_id, partial_mode_proj_a());

    // 1. Empty scope string rejected on insert.
    assert!(matches!(
        db.put(
            &Id::raw("tasks", "t_empty"),
            &Fields::new().set("project_id", "").set("title", "bad"),
        ),
        Err(LoamError::ImmutableScope(_))
    ));

    let tid = Id::raw("tasks", "t1");
    db.put(
        &tid,
        &Fields::new()
            .set("project_id", "proj:A")
            .set("title", "initial"),
    )
    .expect("insert t1");

    // 2. Scope change rejected via put, update, patch, sql_exec, and same-tx delete+reinsert.
    assert!(matches!(
        db.put(
            &tid,
            &Fields::new()
                .set("project_id", "proj:B")
                .set("title", "moved"),
        ),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(matches!(
        db.update(&tid, |fields: &mut Fields| {
            fields.insert_value("project_id", "proj:B");
        }),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(matches!(
        db.patch(&tid, Fields::new().set("project_id", "proj:B")),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(matches!(
        db.sql_exec(
            "UPDATE tasks SET project_id = 'proj:B' WHERE _id = 't1'",
            [],
        ),
        Err(LoamError::ImmutableScope(_))
    ));
    assert!(matches!(
        db.tx(|tx| {
            tx.delete(&tid)?;
            tx.put(
                &tid,
                &Fields::new()
                    .set("project_id", "proj:B")
                    .set("title", "reborn"),
            )?;
            Ok(())
        }),
        Err(LoamError::ImmutableScope(_))
    ));

    // Original row remains intact in proj:A.
    assert_eq!(
        db.get(&tid).unwrap().unwrap().get("project_id"),
        Some(&Value::Text("proj:A".to_string()))
    );

    // 3. Delete and reopen: dormant revival rejects scope change (even in a broader filter).
    assert!(db.delete(&tid).expect("delete t1"));
    drop(db);
    let wider = SyncMode::from_collection_filters(vec![
        CollectionFilter::scoped("tasks", ["proj:A".to_string(), "proj:B".to_string()])
            .expect("wider filter"),
    ])
    .expect("wider mode");
    {
        let raw = Connection::open(&db_path).expect("raw");
        let filter_json = serde_json::to_vec(wider.filter()).expect("json");
        raw.execute(
            "UPDATE _loam_meta SET value = ?1 WHERE key = 'sync_filter'",
            [filter_json],
        )
        .expect("widen persisted filter");
    }
    let mut reopened =
        LoamDb::open_with_config(&db_path, LoamConfig::new(node_id).with_sync_mode(wider))
            .expect("reopen wider");
    assert!(matches!(
        reopened.put(
            &tid,
            &Fields::new()
                .set("project_id", "proj:B")
                .set("title", "revive wrong scope"),
        ),
        Err(LoamError::ImmutableScope(_))
    ));
    reopened
        .put(
            &tid,
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "revive same scope"),
        )
        .expect("revive with matching scope succeeds");
    assert_eq!(
        reopened.get(&tid).unwrap().unwrap().get("title"),
        Some(&Value::Text("revive same scope".to_string()))
    );
}

#[test]
fn sql_exec_pk_rename_validates_both_sides_and_preserves_old_scope_on_delete_meta() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("pk_rename.db");
    let node_id = NodeId([0x44; 32]);
    let mode = SyncMode::from_collection_filters(vec![
        CollectionFilter::scoped("tasks", ["proj:A".to_string(), "proj:C".to_string()])
            .expect("filter"),
    ])
    .expect("mode");
    let mut db = open_bootstrapped_partial(&db_path, node_id, mode);

    db.put(
        &Id::raw("tasks", "old_id"),
        &Fields::new()
            .set("project_id", "proj:A")
            .set("title", "movable"),
    )
    .expect("seed old_id");

    // Rename into out-of-filter scope fails with OutsideSyncFilter.
    assert!(matches!(
        db.sql_exec(
            "UPDATE tasks SET _id = 'new_bad', project_id = 'proj:B' WHERE _id = 'old_id'",
            [],
        ),
        Err(LoamError::OutsideSyncFilter(_))
    ));

    // Rename into empty scope fails with ImmutableScope.
    assert!(matches!(
        db.sql_exec(
            "UPDATE tasks SET _id = 'new_empty', project_id = '' WHERE _id = 'old_id'",
            [],
        ),
        Err(LoamError::ImmutableScope(_))
    ));

    // Rename across two subscribed scopes succeeds and emits DeleteDoc(old_scope) + Upsert(new_scope).
    db.sql_exec(
        "UPDATE tasks SET _id = 'new_id', project_id = 'proj:C' WHERE _id = 'old_id'",
        [],
    )
    .expect("rename within filter");
    let blocks = db.sync().export_since(&[]).expect("export");
    let rename_block = blocks.last().expect("rename block");
    let meta = rename_block.to_meta(None).expect("block meta");
    let old_doc = meta
        .docs
        .iter()
        .find(|d| d.collection == "tasks" && d.doc_id == "old_id")
        .expect("old_id doc meta");
    assert!(matches!(
        old_doc.op_kind,
        loam_core::DocOpKindMeta::DeleteDoc
    ));
    assert_eq!(old_doc.scope.as_deref(), Some("proj:A"));

    let new_doc = meta
        .docs
        .iter()
        .find(|d| d.collection == "tasks" && d.doc_id == "new_id")
        .expect("new_id doc meta");
    assert!(matches!(
        new_doc.op_kind,
        loam_core::DocOpKindMeta::Upsert(_)
    ));
    assert_eq!(new_doc.scope.as_deref(), Some("proj:C"));
}

#[test]
fn empty_partial_filter_rejects_all_replicated_writes_and_allows_local_only() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("empty_filter.db");
    let node_id = NodeId([0x55; 32]);
    let empty_mode = SyncMode::partial(SyncFilter::partial(vec![]).expect("empty filter"))
        .expect("empty partial mode");
    let mut db = open_bootstrapped_partial(&db_path, node_id, empty_mode);

    assert!(matches!(
        db.put(
            &Id::raw("projects", "p1"),
            &Fields::new().set("name", "denied"),
        ),
        Err(LoamError::OutsideSyncFilter(_))
    ));
    assert!(matches!(
        db.put(
            &Id::raw("tasks", "t1"),
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "denied"),
        ),
        Err(LoamError::OutsideSyncFilter(_))
    ));
    let draft_id = db
        .create_raw("drafts", &Fields::new().set("body", "ok"))
        .expect("local-only succeeds under empty filter");
    assert!(db.get(&draft_id).unwrap().is_some());
    assert!(db.sync().export_since(&[]).expect("export").is_empty());
}

#[test]
fn partial_mode_skips_mst_blocks_p2p_sync_and_persists_mode_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let partial_path = dir.path().join("partial_mode.db");
    let full_path = dir.path().join("full_mode.db");
    let node_id = NodeId([0x66; 32]);

    // Partial mode writes leave `_mst_nodes` empty (0 rows) and `_loam_meta['mst_meta']` absent.
    let mut db = open_bootstrapped_partial(&partial_path, node_id, partial_mode_proj_a());
    db.put(
        &Id::raw("tasks", "t1"),
        &Fields::new().set("project_id", "proj:A").set("title", "a1"),
    )
    .expect("put t1");

    let mst_rows: i64 = db
        .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
        .expect("mst count")
        .expect("row");
    assert_eq!(mst_rows, 0);
    let mst_meta_rows: i64 = db
        .sql_query_one(
            "SELECT COUNT(*) FROM _loam_meta WHERE key = 'mst_meta'",
            [],
            |r| r.get(0),
        )
        .expect("mst_meta count")
        .expect("row");
    assert_eq!(mst_meta_rows, 0);

    // P2P RBSR sync methods and rebuild_mst reject SyncMode::Partial.
    assert!(matches!(
        db.sync().initiate(),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));
    assert!(matches!(
        db.sync().initiate_with_config(SyncConfig::default()),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));
    assert!(matches!(
        db.sync().responder(),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));
    assert!(matches!(
        db.sync().responder_with_config(SyncConfig::default()),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));
    assert!(matches!(
        db.rebuild_mst(),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));

    let mut full_db = LoamDb::open(&full_path, NodeId([0x77; 32])).expect("open full");
    let mut full_sess = full_db.sync().responder().expect("full responder");
    assert!(matches!(
        db.sync().step(&mut full_sess, SyncMessage::Done),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));

    // Reopening a Partial DB as Full fails cleanly.
    drop(db);
    assert!(matches!(
        LoamDb::open(&partial_path, node_id),
        Err(LoamError::Authority(_))
    ));

    // Reopening a Full DB as Partial fails cleanly.
    drop(full_db);
    assert!(matches!(
        LoamDb::open_with_config(
            &full_path,
            LoamConfig::new(NodeId([0x77; 32])).with_sync_mode(partial_mode_proj_a()),
        ),
        Err(LoamError::Authority(_))
    ));

    // Persisted sync_filter and partial_bootstrapped survive reopen (even if a different partial
    // filter is passed on reopen, persisted state is authoritative).
    let other_partial =
        SyncMode::partial(SyncFilter::partial(vec![]).expect("empty")).expect("other partial");
    let reopened = LoamDb::open_with_config(
        &partial_path,
        LoamConfig::new(node_id).with_sync_mode(other_partial),
    )
    .expect("reopen partial");
    assert!(reopened.is_partial_bootstrapped());
    assert_eq!(reopened.sync_mode(), &partial_mode_proj_a());
}
