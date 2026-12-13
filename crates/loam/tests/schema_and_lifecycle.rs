use loam::{Fields, LoamDb, LoamError, LoamMap, NodeId, WalCheckpointMode, collection, params};
use tempfile::tempdir;

#[collection("notes")]
#[derive(Debug, Clone, PartialEq)]
struct NoteV1 {
    title: String,
    body: String,
}

#[collection("notes", index("idx_notes_tag_prio", "tag", "priority"))]
#[derive(Debug, Clone, PartialEq)]
struct NoteV3 {
    title: String,
    #[loam(index)]
    tag: Option<String>,
    body: String,
    priority: Option<i64>,
    flags: Option<LoamMap<String, bool>>,
}

#[collection("local_cache", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct LocalCacheV1 {
    val: String,
}

#[collection("local_cache", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct LocalCacheV2 {
    val: String,
    hint: Option<String>,
}

#[test]
fn app_schema_upgrade_across_restarts_with_typed_maps_and_wal_reader() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("upgrade.db");

    let mut db = LoamDb::open(&db_path, NodeId([1u8; 32])).expect("open");
    db.register::<NoteV1>().expect("NoteV1");
    db.register::<LocalCacheV1>().expect("LocalCacheV1");

    let note_id = db
        .create(&NoteV1 {
            title: "Original".into(),
            body: "v1 body".into(),
        })
        .expect("create v1");
    db.put(
        &LocalCacheV1::id("k1"),
        &LocalCacheV1 {
            val: "cached".into(),
        },
    )
    .expect("put local v1");

    // Reading as NoteV3 before registering fails with UnknownSchemaItem.
    assert!(matches!(
        db.get(&NoteV3::id(note_id.as_str())),
        Err(LoamError::UnknownSchemaItem(_))
    ));

    let reader = db.open_reader().expect("reader");

    // Single-step upgrade V1 -> V3 adds mid-struct nullable field, trailing optional LoamMap, and indexes.
    db.register::<NoteV3>().expect("upgrade NoteV3");
    db.register::<LocalCacheV2>().expect("upgrade LocalCacheV2");

    let v3_id = NoteV3::id(note_id.as_str());
    let before = db.get(&v3_id).expect("get v3").expect("present");
    assert_eq!(before.title, "Original");
    assert_eq!(before.body, "v1 body");
    assert_eq!(before.tag, None);
    assert_eq!(before.flags, None);

    let mut flags = LoamMap::new();
    flags.insert("pinned".to_owned(), true);
    db.update(&v3_id, |n| {
        n.tag = Some("release".into());
        n.priority = Some(1);
        n.flags = Some(flags.clone());
    })
    .expect("update v3");
    db.patch(&LocalCacheV2::id("k1"), Fields::new().set("hint", "warm"))
        .expect("patch local v2");

    // Long-lived WAL reader observes evolved typed Documents without reopening.
    let queried = reader
        .query::<NoteV3>()
        .filter("tag = ?1", params!["release"])
        .fetch()
        .expect("reader query v3");
    assert_eq!(queried.len(), 1);
    assert_eq!(queried[0].flags, Some(flags));
    assert_eq!(
        reader
            .get(&LocalCacheV2::id("k1"))
            .unwrap()
            .unwrap()
            .hint
            .as_deref(),
        Some("warm")
    );

    // Reopen from disk without calling register::<NoteV3>() and continue reading & writing.
    drop(reader);
    drop(db);
    let mut reopened = LoamDb::open(&db_path, NodeId([1u8; 32])).expect("reopen");
    assert_eq!(reopened.get(&v3_id).unwrap().unwrap().priority, Some(1));
    reopened
        .patch(&v3_id, Fields::new().set("priority", 2i64))
        .expect("post-reopen patch");
    assert_eq!(reopened.get(&v3_id).unwrap().unwrap().priority, Some(2));
}

#[test]
fn savepoint_recovery_bulk_sql_and_live_compaction() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("lifecycle.db");

    let mut db = LoamDb::open(&db_path, NodeId([2u8; 32])).expect("open");
    db.register::<NoteV1>().expect("NoteV1");

    let (kept_id, bulk_id) = db
        .tx(|tx| {
            let a = tx.create(&NoteV1 {
                title: "Keep".into(),
                body: "v1".into(),
            })?;
            let b = tx.create(&NoteV1 {
                title: "Bulk".into(),
                body: "v1".into(),
            })?;
            let reverted: Result<(), LoamError> = tx.savepoint(|sp| {
                sp.create(&NoteV1 {
                    title: "Discard".into(),
                    body: "rolled back".into(),
                })?;
                Err(LoamError::Aborted("cancel draft".into()))
            });
            assert!(reverted.is_err());
            Ok((a, b))
        })
        .expect("tx");

    db.sql_exec(
        "UPDATE notes SET body = 'v2-bulk' WHERE _id = ?1",
        params![bulk_id.as_str()],
    )
    .expect("bulk sql_exec");

    let root_before = db.sync_root_hash().unwrap();
    let blocks_before = db.sync().export_since(&[]).unwrap();

    let ckpt = db
        .wal_checkpoint(WalCheckpointMode::Truncate)
        .expect("ckpt");
    assert!(!ckpt.busy);
    db.vacuum().expect("live vacuum");

    assert_eq!(db.sync_root_hash().unwrap(), root_before);
    assert_eq!(db.sync().export_since(&[]).unwrap(), blocks_before);

    let reader = db.open_reader().expect("reader");
    assert_eq!(reader.query::<NoteV1>().count().unwrap(), 2);
    assert_eq!(reader.get(&kept_id).unwrap().unwrap().body, "v1");
    assert_eq!(reader.get(&bulk_id).unwrap().unwrap().body, "v2-bulk");

    // Writes after live vacuum continue cleanly.
    let extra = db
        .create(&NoteV1 {
            title: "PostVacuum".into(),
            body: "ok".into(),
        })
        .expect("post vacuum write");
    assert!(reader.get(&extra).unwrap().is_some());
}
