use std::collections::BTreeMap;
use std::sync::Arc;

use loam::{
    Doc, DocOp, Fields, Id, LoamConfig, LoamDb, LoamMap, ManualClock, MapDelta, MapOp, NodeId,
    Value, collection,
};

#[collection("profiles")]
#[derive(Debug, Clone, PartialEq)]
struct Profile {
    name: String,
    prefs: LoamMap,
    extra_cfg: Option<LoamMap>,
}

#[test]
fn collection_macro_projects_loam_map_as_json_text_and_emits_minimal_deltas() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([1u8; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open db");
    db.register::<Profile>().expect("register Profile");

    let mut prefs = LoamMap::new().set("lang", "en").set("drop_me", true);
    prefs.set_path(&["ui", "theme"], "light").unwrap();
    prefs
        .set_path(&["ui", "sidebar", "width"], 240_i64)
        .unwrap();
    prefs.set_path(&["ui", "sidebar", "pinned"], true).unwrap();

    let profile = Profile {
        name: "Ada".to_string(),
        prefs: prefs.clone(),
        extra_cfg: None,
    };
    let id = db.create(&profile).expect("create profile");
    assert_eq!(
        db.get(&id).expect("get"),
        Some(Doc::new(id.clone(), profile.clone()))
    );

    // 1. Typed `update` editing one nested key & removing one top-level key -> minimal MapDelta.
    clock.advance_ms(10);
    let updated = db
        .update(&id, |p| {
            p.prefs.set_path(&["ui", "theme"], "dark").unwrap();
            p.prefs.remove("drop_me");
        })
        .expect("typed update")
        .expect("doc exists");
    assert_eq!(
        updated.prefs.get_path(&["ui", "theme"]),
        Some(&Value::Text("dark".to_string()))
    );
    assert_eq!(updated.prefs.get("drop_me"), None);
    assert_eq!(
        updated.prefs.get_path(&["ui", "sidebar", "width"]),
        Some(&Value::Integer(240))
    );

    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 2);
    let expected_delta_1 = MapDelta::new()
        .remove("drop_me")
        .patch("ui", MapDelta::new().set("theme", "dark"));
    assert_eq!(
        blocks[1].mutations.get(&id.untyped()),
        Some(&DocOp::Patch {
            fields: BTreeMap::new(),
            maps: BTreeMap::from([("prefs".to_string(), expected_delta_1)]),
        })
    );

    // 2. Typed `put` modifying a deep sibling key + setting Option<LoamMap> -> minimal MapDelta.
    clock.advance_ms(10);
    let mut next_profile = updated.data.clone();
    next_profile.prefs.remove_path(&["ui", "sidebar", "pinned"]);
    next_profile
        .prefs
        .set_path(&["ui", "sidebar", "width"], 300_i64)
        .unwrap();
    next_profile.extra_cfg = Some(LoamMap::new().set("beta", true));
    db.put(&id, &next_profile).expect("typed put");

    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 3);
    let expected_delta_2 = MapDelta::new().patch(
        "ui",
        MapDelta::new().patch(
            "sidebar",
            MapDelta::new().remove("pinned").set("width", 300_i64),
        ),
    );
    assert_eq!(
        blocks[2].mutations.get(&id.untyped()),
        Some(&DocOp::Patch {
            fields: BTreeMap::from([(
                "extra_cfg".to_string(),
                Value::Map(LoamMap::new().set("beta", true)),
            )]),
            maps: BTreeMap::from([("prefs".to_string(), expected_delta_2)]),
        })
    );

    // 3. Dynamic `patch` & `update` on untyped `Id` -> minimal MapDelta.
    clock.advance_ms(10);
    let raw_id: Id = id.untyped();
    let mut patched_extra = LoamMap::new().set("beta", true).set("cohort", "alpha");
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
                MapDelta::new().set("cohort", "alpha"),
            )]),
        })
    );

    // Dynamic `update` removing `beta` from `extra_cfg` and adding scalar change to `name`.
    clock.advance_ms(10);
    db.update(&raw_id, |fields| {
        fields.insert_value("name", "Ada Lovelace");
        patched_extra.remove("beta");
        fields.insert_value("extra_cfg", patched_extra.clone());
    })
    .expect("dynamic update");
    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 5);
    assert_eq!(
        blocks[4].mutations.get(&raw_id),
        Some(&DocOp::Patch {
            fields: BTreeMap::from([("name".to_string(), Value::Text("Ada Lovelace".to_string()))]),
            maps: BTreeMap::from([("extra_cfg".to_string(), MapDelta::new().remove("beta"))]),
        })
    );

    // 4. SQL `json_set` / `json_remove` via `sql_exec` also emits minimal MapDelta.
    clock.advance_ms(10);
    db.sql_exec(
        "UPDATE profiles SET prefs = json_set(prefs, '$.ui.zoom', 125) WHERE _id = ?1",
        [id.as_str()],
    )
    .expect("sql_exec json_set");
    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 6);
    assert_eq!(
        blocks[5].mutations.get(&raw_id),
        Some(&DocOp::Patch {
            fields: BTreeMap::new(),
            maps: BTreeMap::from([(
                "prefs".to_string(),
                MapDelta::new().patch("ui", MapDelta::new().set("zoom", 125_i64)),
            )]),
        })
    );

    // 5. No-op put emits zero EventBlocks.
    let current = db.get(&id).expect("get current").expect("exists");
    db.put(&id, &current.data).expect("noop put");
    assert_eq!(db.export_blocks().expect("export").len(), 6);
}

#[test]
fn json_extract_queries_reopen_and_dormant_revival_work_with_loam_map() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("maps.db");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let p1 = Profile::id("p1");
    let p2 = Profile::id("p2");

    {
        let mut db = LoamDb::open_with_config(
            &path,
            LoamConfig::new(NodeId([2u8; 32])).with_clock(Arc::clone(&clock)),
        )
        .expect("open file db");
        db.register::<Profile>().expect("register");

        let mut dark_prefs = LoamMap::new().set("active", true);
        dark_prefs.set_path(&["ui", "theme"], "dark").unwrap();
        dark_prefs.set_path(&["ui", "font_size"], 16_i64).unwrap();

        let mut light_prefs = LoamMap::new().set("active", false);
        light_prefs.set_path(&["ui", "theme"], "light").unwrap();
        light_prefs.set_path(&["ui", "font_size"], 12_i64).unwrap();

        db.put(
            &p1,
            &Profile {
                name: "Alice".to_string(),
                prefs: dark_prefs,
                extra_cfg: Some(LoamMap::new().set("tier", "pro")),
            },
        )
        .expect("put p1");
        clock.advance_ms(10);
        db.put(
            &p2,
            &Profile {
                name: "Bob".to_string(),
                prefs: light_prefs,
                extra_cfg: None,
            },
        )
        .expect("put p2");

        // Filter via fluent query() + json_extract().
        let dark_profiles = db
            .query::<Profile>()
            .filter("json_extract(prefs, '$.ui.theme') = ?1", ["dark"])
            .fetch()
            .expect("query json_extract");
        assert_eq!(dark_profiles.len(), 1);
        assert_eq!(dark_profiles[0].id, p1);
        assert_eq!(dark_profiles[0].name, "Alice");

        // Inspect nested paths via concurrent WAL LoamReader + json_extract().
        let reader = db.open_reader().expect("wal reader");
        let font_size: Option<i64> = reader
            .sql_query_one(
                "SELECT json_extract(prefs, '$.ui.font_size') FROM profiles WHERE _id = ?1",
                [p1.as_str()],
                |r| r.get(0),
            )
            .expect("reader json_extract");
        assert_eq!(font_size, Some(16));

        let pro_ids: Vec<String> = reader
            .sql_query(
                "SELECT _id FROM profiles WHERE json_extract(extra_cfg, '$.tier') = ?1",
                ["pro"],
                |r| r.get(0),
            )
            .expect("reader extra_cfg json_extract");
        assert_eq!(pro_ids, vec!["p1"]);

        // Delete p1 -> moves to dormant state; then re-insert with different map keys.
        clock.advance_ms(10);
        assert!(db.delete(&p1).expect("delete p1"));
        assert!(!db.meta(&p1).expect("meta dormant").unwrap().is_live);

        clock.advance_ms(10);
        let revived_prefs = LoamMap::new().set("fresh_key", "v2");
        db.put(
            &p1,
            &Profile {
                name: "Alice Revived".to_string(),
                prefs: revived_prefs.clone(),
                extra_cfg: None,
            },
        )
        .expect("revive p1");

        // Verify the revival EventBlock tombstoned dropped map keys (`active`, `ui`) so remote
        // replicas won't ghost-resurrect pre-delete keys.
        let blocks = db.export_blocks().expect("export blocks");
        let revival_op = blocks.last().unwrap().mutations.get(&p1.untyped()).unwrap();
        match revival_op {
            DocOp::Patch { maps, .. } => {
                let delta = maps.get("prefs").expect("prefs delta on revival");
                assert_eq!(delta.ops.get("active"), Some(&MapOp::Remove));
                assert_eq!(delta.ops.get("ui"), Some(&MapOp::Remove));
                assert_eq!(
                    delta.ops.get("fresh_key"),
                    Some(&MapOp::Set(Value::Text("v2".to_string())))
                );
            }
            other => panic!("expected DocOp::Patch on map revival, got {other:?}"),
        }
    }

    // Reopen from disk and verify persisted LoamMap & json_extract().
    let db = LoamDb::open(&path, NodeId([2u8; 32])).expect("reopen db");
    let loaded = db.get(&p1).expect("get p1").expect("p1 exists");
    assert_eq!(loaded.name, "Alice Revived");
    assert_eq!(loaded.prefs, LoamMap::new().set("fresh_key", "v2"));
    assert_eq!(loaded.extra_cfg, None);
}

#[test]
fn additive_schema_evolution_supports_optional_loam_map_column() {
    #[collection("settings")]
    #[derive(Debug, Clone, PartialEq)]
    struct SettingsV1 {
        label: String,
    }

    #[collection("settings")]
    #[derive(Debug, Clone, PartialEq)]
    struct SettingsV2 {
        label: String,
        meta: Option<LoamMap>,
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
    assert_eq!(loaded.meta, None);

    let mut meta = LoamMap::new();
    meta.set_path(&["flags", "dark"], true).unwrap();
    db.patch(&id_v2, Fields::new().set("meta", meta.clone()))
        .expect("patch meta");

    let hits = db
        .query::<SettingsV2>()
        .filter("json_extract(meta, '$.flags.dark') = 1", [])
        .fetch()
        .expect("fetch");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].meta, Some(meta));
}
