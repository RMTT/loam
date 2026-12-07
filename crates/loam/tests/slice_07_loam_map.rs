use std::collections::BTreeMap;
use std::sync::Arc;

use loam::{
    Doc, DocOp, Fields, Id, LoamConfig, LoamDb, LoamMap, ManualClock, MapDelta, MapKey, MapOp,
    NodeId, Value, collection,
};

#[collection("tags")]
#[derive(Debug, Clone, PartialEq)]
struct Tag {
    label: String,
}

#[collection("profiles")]
#[derive(Debug, Clone, PartialEq)]
struct Profile {
    name: String,
    prefs: LoamMap,
    scores: LoamMap<i64, String>,
    tag_flags: LoamMap<Id<Tag>, bool>,
    buckets: LoamMap<Vec<u8>, LoamMap<i64, Vec<u8>>>,
    extra_cfg: Option<LoamMap<String, i64>>,
}

fn dyn_map<const N: usize>(entries: [(MapKey, Value); N]) -> LoamMap {
    LoamMap::from(entries)
}

#[test]
fn collection_macro_projects_typed_loam_maps_as_blob_and_emits_minimal_deltas() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([1u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open db");
    db.register::<Tag>().expect("register Tag");
    db.register::<Profile>().expect("register Profile");

    let tag_rust = Tag::id("rust");
    let tag_db = Tag::id("db");

    let prefs = dyn_map([
        (MapKey::from("lang"), Value::from("en")),
        (MapKey::from("drop_me"), Value::from(true)),
        (
            MapKey::from("ui"),
            Value::from(dyn_map([
                (MapKey::from("theme"), Value::from("light")),
                (
                    MapKey::from("sidebar"),
                    Value::from(dyn_map([
                        (MapKey::from("width"), Value::from(240_i64)),
                        (MapKey::from("pinned"), Value::from(true)),
                    ])),
                ),
            ])),
        ),
    ]);

    let scores: LoamMap<i64, String> =
        LoamMap::from([(1, "gold".to_string()), (2, "silver".to_string())]);
    let tag_flags: LoamMap<Id<Tag>, bool> =
        LoamMap::from([(tag_rust.clone(), true), (tag_db.clone(), false)]);

    let mut buckets: LoamMap<Vec<u8>, LoamMap<i64, Vec<u8>>> = LoamMap::new();
    let bucket_key = vec![0x00, 0x01];
    buckets
        .entry(bucket_key.clone())
        .or_default()
        .insert(10, vec![0xde, 0xad]);
    buckets
        .entry(bucket_key.clone())
        .or_default()
        .insert(20, vec![0xbe, 0xef]);

    let profile = Profile {
        name: "Ada".to_string(),
        prefs,
        scores,
        tag_flags,
        buckets,
        extra_cfg: None,
    };
    let id = db.create(&profile).expect("create profile");
    assert_eq!(
        db.get(&id).expect("get"),
        Some(Doc::new(id.clone(), profile))
    );

    // Verify Present Table stores LoamMap columns as SQLite BLOBs.
    let col_types: (String, String, String, String) = db
        .sql_query_one(
            "SELECT typeof(prefs), typeof(scores), typeof(tag_flags), typeof(buckets) FROM profiles WHERE _id = ?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("query typeof")
        .expect("row exists");
    assert_eq!(
        col_types,
        (
            "blob".to_string(),
            "blob".to_string(),
            "blob".to_string(),
            "blob".to_string()
        )
    );

    // 1. Typed `update` using pure Map API across heterogeneous key types -> minimal MapDeltas.
    clock.advance_ms(10);
    let updated = db
        .update(&id, |p| {
            if let Some(Value::Map(ui)) = p.prefs.get_mut(&MapKey::from("ui")) {
                ui.insert(MapKey::from("theme"), Value::from("dark"));
            }
            p.prefs.remove(&MapKey::from("drop_me"));

            p.scores.insert(3, "bronze".to_string());
            p.scores.remove(&2);

            p.tag_flags.insert(tag_db.clone(), true);

            if let Some(inner) = p.buckets.get_mut(&bucket_key) {
                inner.insert(10, vec![0xca, 0xfe]);
                inner.remove(&20);
            }
        })
        .expect("typed update")
        .expect("doc exists");

    assert_eq!(updated.scores.get(&1).map(String::as_str), Some("gold"));
    assert_eq!(updated.scores.get(&2), None);
    assert_eq!(updated.scores.get(&3).map(String::as_str), Some("bronze"));
    assert_eq!(updated.tag_flags.get(&tag_db), Some(&true));
    assert_eq!(
        updated.buckets[&bucket_key].get(&10),
        Some(&vec![0xca, 0xfe])
    );
    assert_eq!(updated.buckets[&bucket_key].get(&20), None);

    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        blocks[1].mutations.get(&id.untyped()),
        Some(&DocOp::Patch {
            fields: BTreeMap::new(),
            maps: BTreeMap::from([
                (
                    "buckets".to_string(),
                    MapDelta::new().patch(
                        bucket_key.as_slice(),
                        MapDelta::new()
                            .set(10_i64, vec![0xca_u8, 0xfe])
                            .remove(20_i64),
                    ),
                ),
                (
                    "prefs".to_string(),
                    MapDelta::new()
                        .remove("drop_me")
                        .patch("ui", MapDelta::new().set("theme", "dark")),
                ),
                (
                    "scores".to_string(),
                    MapDelta::new().remove(2_i64).set(3_i64, "bronze"),
                ),
                ("tag_flags".to_string(), MapDelta::new().set(&tag_db, true)),
            ]),
        })
    );

    // 2. Typed `put` modifying a deep sibling key + setting Option<LoamMap<String, i64>>.
    clock.advance_ms(10);
    let mut next_profile = updated.data.clone();
    if let Some(Value::Map(ui)) = next_profile.prefs.get_mut(&MapKey::from("ui"))
        && let Some(Value::Map(sidebar)) = ui.get_mut(&MapKey::from("sidebar"))
    {
        sidebar.remove(&MapKey::from("pinned"));
        sidebar.insert(MapKey::from("width"), Value::from(300_i64));
    }
    next_profile.extra_cfg = Some(LoamMap::from([("retries".to_string(), 5)]));
    db.put(&id, &next_profile).expect("typed put");

    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 3);
    assert_eq!(
        blocks[2].mutations.get(&id.untyped()),
        Some(&DocOp::Patch {
            fields: BTreeMap::from([(
                "extra_cfg".to_string(),
                Value::Map(dyn_map([(MapKey::from("retries"), Value::from(5_i64))])),
            )]),
            maps: BTreeMap::from([(
                "prefs".to_string(),
                MapDelta::new().patch(
                    "ui",
                    MapDelta::new().patch(
                        "sidebar",
                        MapDelta::new().remove("pinned").set("width", 300_i64),
                    ),
                ),
            )]),
        })
    );

    // 3. Dynamic `patch` & `update` on untyped `Id` emit minimal MapDeltas too.
    clock.advance_ms(10);
    let raw_id: Id = id.untyped();
    let mut patched_extra: LoamMap<String, i64> =
        LoamMap::from([("retries".to_string(), 5), ("timeout_ms".to_string(), 2500)]);
    assert!(
        db.patch(
            &raw_id,
            Fields::new().set("extra_cfg", patched_extra.clone())
        )
        .expect("dynamic patch")
    );
    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 4);
    assert_eq!(
        blocks[3].mutations.get(&raw_id),
        Some(&DocOp::Patch {
            fields: BTreeMap::new(),
            maps: BTreeMap::from([(
                "extra_cfg".to_string(),
                MapDelta::new().set("timeout_ms", 2500_i64),
            )]),
        })
    );

    clock.advance_ms(10);
    db.update(&raw_id, |fields| {
        fields.insert_value("name", "Ada Lovelace");
        patched_extra.remove("retries");
        fields.insert_value("extra_cfg", patched_extra.clone());
    })
    .expect("dynamic update");
    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 5);
    assert_eq!(
        blocks[4].mutations.get(&raw_id),
        Some(&DocOp::Patch {
            fields: BTreeMap::from([("name".to_string(), Value::Text("Ada Lovelace".to_string()))]),
            maps: BTreeMap::from([("extra_cfg".to_string(), MapDelta::new().remove("retries"))]),
        })
    );

    // 4. No-op put emits zero EventBlocks.
    let current = db.get(&id).expect("get current").expect("exists");
    db.put(&id, &current.data).expect("noop put");
    assert_eq!(db.export_blocks().expect("export").len(), 5);
}

#[test]
fn wal_reader_disk_reopen_and_dormant_revival_work_with_typed_loam_maps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("maps.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let p1 = Profile::id("p1");
    let tag_core = Tag::id("core");

    {
        let mut db = LoamDb::open_with_config(
            &path,
            LoamConfig::new(NodeId([2u8; 32])).with_clock(Arc::clone(&clock)),
        )
        .expect("open file db");
        db.register::<Tag>().expect("register Tag");
        db.register::<Profile>().expect("register Profile");

        let scores: LoamMap<i64, String> =
            LoamMap::from([(10, "ten".to_string()), (20, "twenty".to_string())]);
        let tag_flags: LoamMap<Id<Tag>, bool> = LoamMap::from([(tag_core.clone(), true)]);

        db.put(
            &p1,
            &Profile {
                name: "Alice".to_string(),
                prefs: dyn_map([(MapKey::from("active"), Value::from(true))]),
                scores,
                tag_flags,
                buckets: LoamMap::new(),
                extra_cfg: Some(LoamMap::from([("tier".to_string(), 3)])),
            },
        )
        .expect("put p1");

        // Read typed Document via concurrent WAL LoamReader.
        let reader = db.open_reader().expect("wal reader");
        let read_doc = reader.get(&p1).expect("reader get").expect("exists");
        assert_eq!(read_doc.scores.get(&10).map(String::as_str), Some("ten"));
        assert_eq!(read_doc.tag_flags.get(&tag_core), Some(&true));
        assert_eq!(
            read_doc.extra_cfg.as_ref().and_then(|m| m.get("tier")),
            Some(&3)
        );

        // Delete p1 -> dormant; then revive with different integer & text keys.
        clock.advance_ms(10);
        assert!(db.delete(&p1).expect("delete p1"));
        assert!(!db.meta(&p1).expect("meta dormant").unwrap().is_live);

        clock.advance_ms(10);
        db.put(
            &p1,
            &Profile {
                name: "Alice Revived".to_string(),
                prefs: dyn_map([(MapKey::from("fresh_key"), Value::from("v2"))]),
                scores: LoamMap::from([(30, "thirty".to_string())]),
                tag_flags: LoamMap::new(),
                buckets: LoamMap::new(),
                extra_cfg: None,
            },
        )
        .expect("revive p1");

        // Verify revival EventBlock tombstoned dropped keys (both text and i64 keys).
        let blocks = db.export_blocks().expect("export blocks");
        let revival_op = blocks.last().unwrap().mutations.get(&p1.untyped()).unwrap();
        match revival_op {
            DocOp::Patch { maps, .. } => {
                let prefs_delta = maps.get("prefs").expect("prefs delta on revival");
                assert_eq!(
                    prefs_delta.ops.get(&MapKey::from("active")),
                    Some(&MapOp::Remove)
                );
                assert_eq!(
                    prefs_delta.ops.get(&MapKey::from("fresh_key")),
                    Some(&MapOp::Set(Value::Text("v2".to_string())))
                );

                let scores_delta = maps.get("scores").expect("scores delta on revival");
                assert_eq!(
                    scores_delta.ops.get(&MapKey::Integer(10)),
                    Some(&MapOp::Remove)
                );
                assert_eq!(
                    scores_delta.ops.get(&MapKey::Integer(20)),
                    Some(&MapOp::Remove)
                );
                assert_eq!(
                    scores_delta.ops.get(&MapKey::Integer(30)),
                    Some(&MapOp::Set(Value::Text("thirty".to_string())))
                );

                let tags_delta = maps.get("tag_flags").expect("tag_flags delta on revival");
                assert!(tags_delta.ensure_map);
                assert_eq!(
                    tags_delta.ops.get(&MapKey::from(&tag_core)),
                    Some(&MapOp::Remove)
                );
            }
            other => panic!("expected DocOp::Patch on map revival, got {other:?}"),
        }
    }

    // Reopen from disk and verify persisted typed LoamMaps.
    let db = LoamDb::open(&path, NodeId([2u8; 32])).expect("reopen db");
    let loaded = db.get(&p1).expect("get p1").expect("p1 exists");
    assert_eq!(loaded.name, "Alice Revived");
    assert_eq!(
        loaded.prefs,
        dyn_map([(MapKey::from("fresh_key"), Value::from("v2"))])
    );
    assert_eq!(loaded.scores.len(), 1);
    assert_eq!(loaded.scores.get(&30).map(String::as_str), Some("thirty"));
    assert!(loaded.tag_flags.is_empty());
    assert_eq!(loaded.extra_cfg, None);
}

#[test]
fn additive_schema_evolution_supports_optional_typed_loam_map_column() {
    #[collection("settings")]
    #[derive(Debug, Clone, PartialEq)]
    struct SettingsV1 {
        label: String,
    }

    #[collection("settings")]
    #[derive(Debug, Clone, PartialEq)]
    struct SettingsV2 {
        label: String,
        flags: Option<LoamMap<String, bool>>,
    }

    let mut db = LoamDb::open_in_memory(NodeId([3u8; 32])).expect("open");
    db.register::<SettingsV1>().expect("register v1");
    let id_v1 = SettingsV1::id("s1");
    db.put(
        &id_v1,
        &SettingsV1 {
            label: "default".to_string(),
        },
    )
    .expect("put v1");

    db.register::<SettingsV2>().expect("upgrade to v2");
    let id_v2 = SettingsV2::id("s1");
    let loaded = db.get(&id_v2).expect("get v2").expect("exists");
    assert_eq!(loaded.flags, None);

    let flags: LoamMap<String, bool> = LoamMap::from([("dark".to_string(), true)]);
    db.patch(&id_v2, Fields::new().set("flags", flags.clone()))
        .expect("patch flags");

    let reloaded = db.get(&id_v2).expect("get reloaded").expect("exists");
    assert_eq!(reloaded.flags, Some(flags));
}
