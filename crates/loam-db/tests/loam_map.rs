use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::{
    CoreError, DocOp, FieldType, Fields, Hlc, Id, LoamMap, LwwStamp, ManualClock, MapDelta, MapKey,
    NodeId, Value,
};
use loam_db::doc_state::DocState;
use loam_db::{CollectionSchema, DocStamps, FieldDef, LoamConfig, LoamDb, PeerId};

fn schema_with_maps() -> CollectionSchema {
    CollectionSchema::new("profiles")
        .field(FieldDef::new("name", FieldType::Text, false))
        .field(FieldDef::new("prefs", FieldType::Map, false))
        .field(FieldDef::new("extra_cfg", FieldType::Map, true))
}

fn dyn_map<const N: usize>(entries: [(MapKey, Value); N]) -> LoamMap {
    let mut map = LoamMap::new();
    for (k, v) in entries {
        map.insert(k, v);
    }
    map
}

fn nested_map(map: &LoamMap, key: impl Into<MapKey>) -> &LoamMap {
    match map.get(&key.into()) {
        Some(Value::Map(m)) => m,
        other => panic!("expected nested Value::Map, got {other:?}"),
    }
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let picked = rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, picked.clone());
            out.push(tail);
        }
    }
    out
}

#[derive(Clone)]
enum TestOp {
    Upsert(BTreeMap<String, Value>, LwwStamp, bool),
    MapDelta(String, MapDelta, LwwStamp, bool),
    Delete(LwwStamp, bool),
}

fn apply_sequence(ops: &[TestOp]) -> DocState {
    let mut state = DocState::default();
    for op in ops {
        match op {
            TestOp::Upsert(fields, stamp, stable) => {
                state.apply_upsert(fields, *stamp, *stable);
            }
            TestOp::MapDelta(field, delta, stamp, stable) => {
                state.apply_map_delta(field, delta, *stamp, *stable);
            }
            TestOp::Delete(stamp, stable) => {
                state.apply_delete(*stamp, *stable);
            }
        }
    }
    state
}

#[test]
fn concurrent_nested_map_edits_and_deletes_converge_across_permutations() {
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);
    let t1 = LwwStamp::new(Hlc::new(100, 0), node_a);
    let t2_a = LwwStamp::new(Hlc::new(200, 0), node_a);
    let t2_b = LwwStamp::new(Hlc::new(200, 0), node_b);

    // 1. Disjoint top-level and nested edits (including binary keys) survive at identical HLC.
    let disjoint_ops = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".into(), Value::from("Ada")),
                (
                    "prefs".into(),
                    Value::from(dyn_map([(
                        MapKey::from("ui"),
                        Value::from(dyn_map([(MapKey::from("theme"), Value::from("light"))])),
                    )])),
                ),
            ]),
            t1,
            false,
        ),
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new()
                .patch("ui", MapDelta::new().set("font", 14_i64))
                .set(b"\x01\x02".as_slice(), "bin-a"),
            t2_a,
            false,
        ),
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new()
                .patch("ui", MapDelta::new().set("compact", true))
                .set(42_i64, "int-b"),
            t2_b,
            false,
        ),
    ];

    for perm in permutations(&disjoint_ops) {
        let state = apply_sequence(&perm);
        let Value::Map(prefs) = state.resolved_field("prefs").unwrap() else {
            panic!("expected map");
        };
        let ui = nested_map(&prefs, "ui");
        assert_eq!(ui.get(&MapKey::from("theme")), Some(&Value::from("light")));
        assert_eq!(ui.get(&MapKey::from("font")), Some(&Value::from(14_i64)));
        assert_eq!(ui.get(&MapKey::from("compact")), Some(&Value::from(true)));
        assert_eq!(
            prefs.get(&MapKey::from(b"\x01\x02".as_slice())),
            Some(&Value::from("bin-a"))
        );
        assert_eq!(
            prefs.get(&MapKey::from(42_i64)),
            Some(&Value::from("int-b"))
        );
    }

    // 2. Subtree remove suppresses older nested writes, allows newer revival, and child remove
    //    after parent delete never resurrects the deleted parent.
    let tombstone_ops = vec![
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new().patch("ui", MapDelta::new().set("old", 1_i64)),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new().remove("ui"),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new().patch("ui", MapDelta::new().remove("old")),
            LwwStamp::new(Hlc::new(250, 0), node_a),
            false,
        ),
    ];
    for perm in permutations(&tombstone_ops) {
        let state = apply_sequence(&perm);
        let Value::Map(prefs) = state.resolved_field("prefs").unwrap() else {
            panic!("expected map");
        };
        assert_eq!(prefs.get(&MapKey::from("ui")), None);
    }

    // 3. Newer map delta revives a doc after concurrent DeleteDoc across all permutations.
    let revive_ops = vec![
        TestOp::Upsert(
            BTreeMap::from([("name".into(), Value::from("Ada"))]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::Delete(LwwStamp::new(Hlc::new(200, 0), node_b), false),
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new().set("revived", true),
            LwwStamp::new(Hlc::new(300, 0), node_a),
            false,
        ),
    ];
    let schema = schema_with_maps();
    for perm in permutations(&revive_ops) {
        let state = apply_sequence(&perm);
        assert!(state.evaluate(&schema).is_live);
        let Value::Map(prefs) = state.resolved_field("prefs").unwrap() else {
            panic!("expected map");
        };
        assert_eq!(
            prefs.get(&MapKey::from("revived")),
            Some(&Value::from(true))
        );
    }
}

#[test]
fn scalar_null_and_map_conflicts_and_inline_meta_round_trip_converge() {
    let schema = schema_with_maps();
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);

    // Scalar vs nested map and Null vs map resolve deterministically by LWW stamp.
    let conflict_ops = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".into(), Value::from("Ada")),
                ("extra_cfg".into(), Value::Null),
            ]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new().set("mode", "scalar-old"),
            LwwStamp::new(Hlc::new(150, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".into(),
            MapDelta::new().patch("mode", MapDelta::new().set("nested", 1_i64)),
            LwwStamp::new(Hlc::new(250, 0), node_b),
            false,
        ),
        TestOp::MapDelta(
            "extra_cfg".into(),
            MapDelta::new().set("enabled", true),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
    ];

    let baseline = apply_sequence(&conflict_ops);
    for perm in permutations(&conflict_ops) {
        let state = apply_sequence(&perm);
        assert_eq!(
            state.resolved_field("prefs"),
            baseline.resolved_field("prefs")
        );
        assert_eq!(
            state.resolved_field("extra_cfg"),
            Some(Value::Map(dyn_map([(
                MapKey::from("enabled"),
                Value::from(true)
            )])))
        );
    }

    // InlineMetaRow round-trip preserves nested map stamps and tombstones against stale writes.
    let mut with_tombstone = baseline;
    with_tombstone.apply_map_delta(
        "prefs",
        &MapDelta::new().remove("dropped"),
        LwwStamp::new(Hlc::new(300, 0), node_a),
        false,
    );
    let peers = [node_a, node_b];
    let inline = with_tombstone
        .to_live_stamps(&schema)
        .to_inline_meta(&schema, &mut |nid| {
            let idx = peers.iter().position(|p| *p == nid).unwrap();
            Ok::<_, CoreError>(PeerId((idx + 1) as i64))
        })
        .expect("encode inline");
    let decoded = DocStamps::from_inline_meta(&inline, &schema, &mut |pid| {
        Ok::<_, CoreError>(peers[(pid.0 - 1) as usize])
    })
    .expect("decode inline");

    let live_values = BTreeMap::from([
        ("name".into(), Value::from("Ada")),
        (
            "prefs".into(),
            with_tombstone.resolved_field("prefs").unwrap(),
        ),
        (
            "extra_cfg".into(),
            with_tombstone.resolved_field("extra_cfg").unwrap(),
        ),
    ]);
    let mut rehydrated = DocState::from_live_stamps_and_values(&decoded, &live_values);
    rehydrated.apply_map_delta(
        "prefs",
        &MapDelta::new().set("dropped", "stale"),
        LwwStamp::new(Hlc::new(250, 0), node_b),
        false,
    );
    let Value::Map(prefs) = rehydrated.resolved_field("prefs").unwrap() else {
        panic!("expected map");
    };
    assert_eq!(prefs.get(&MapKey::from("dropped")), None);
}

#[test]
fn live_row_map_delta_preserves_sibling_stamps_and_scalar_cutoff() {
    let clock = Arc::new(ManualClock::new(100));
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(node_a).with_clock(Arc::clone(&clock)))
            .expect("open");
    db.register_collection(&schema_with_maps())
        .expect("register");

    let id = Id::raw("profiles", "p1");
    db.put(
        &id,
        &Fields::new().set("name", "Ada").set(
            "prefs",
            dyn_map([
                (MapKey::from("keep"), Value::from("orig")),
                (MapKey::from("ui"), Value::from("simple")),
            ]),
        ),
    )
    .expect("put at t=100");

    // At t=200 replace scalar `ui` with nested map and add fresh submap `fresh_sub`, leaving `keep` untouched.
    clock.set_ms(200);
    db.patch(
        &id,
        Fields::new().set(
            "prefs",
            dyn_map([
                (MapKey::from("keep"), Value::from("orig")),
                (
                    MapKey::from("ui"),
                    Value::from(dyn_map([(MapKey::from("theme"), Value::from("dark"))])),
                ),
                (
                    MapKey::from("fresh_sub"),
                    Value::from(dyn_map([(MapKey::from("k"), Value::from(1_i64))])),
                ),
            ]),
        ),
    )
    .expect("patch at t=200");

    // Delete at t=300 to force live-row rehydration into `_loam_dormant_state`.
    clock.set_ms(300);
    assert!(db.delete(&id).expect("delete"));

    let blob: Vec<u8> = db
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE doc_id = ?1",
            ["p1"],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    let mut rehydrated = DocState::from_bytes(&blob).expect("decode dormant");

    // Remote intermediate edit (t=150) wins on untouched `keep`, while early t=50 write loses to
    // `ui` scalar cutoff (t=100) yet succeeds on brand-new `fresh_sub`.
    let mid_delta = MapDelta::new().set("keep", "remote-mid");
    let early_delta = MapDelta::new()
        .patch("ui", MapDelta::new().set("stale", 1_i64))
        .patch("fresh_sub", MapDelta::new().set("early_ok", 2_i64));
    rehydrated.apply_map_delta(
        "prefs",
        &mid_delta,
        LwwStamp::new(Hlc::new(150, 0), node_b),
        false,
    );
    rehydrated.apply_map_delta(
        "prefs",
        &early_delta,
        LwwStamp::new(Hlc::new(50, 0), node_b),
        false,
    );

    let mut direct = DocState::default();
    for block in db.sync().export_since(&[]).unwrap() {
        direct.apply_doc_op(
            block.mutations.get(&id).unwrap(),
            LwwStamp::new(block.hlc_ts, block.node_id),
            false,
        );
    }
    direct.apply_map_delta(
        "prefs",
        &mid_delta,
        LwwStamp::new(Hlc::new(150, 0), node_b),
        false,
    );
    direct.apply_map_delta(
        "prefs",
        &early_delta,
        LwwStamp::new(Hlc::new(50, 0), node_b),
        false,
    );

    assert_eq!(
        rehydrated.resolved_field("prefs"),
        direct.resolved_field("prefs")
    );
    let Value::Map(resolved) = rehydrated.resolved_field("prefs").unwrap() else {
        panic!("expected map");
    };
    assert_eq!(
        resolved.get(&MapKey::from("keep")),
        Some(&Value::from("remote-mid"))
    );
    assert_eq!(
        nested_map(&resolved, "ui").get(&MapKey::from("stale")),
        None
    );
    assert_eq!(
        nested_map(&resolved, "fresh_sub").get(&MapKey::from("early_ok")),
        Some(&Value::Integer(2))
    );
}

#[test]
fn dormant_revival_to_empty_map_and_schema_blob_round_trip() {
    let schema = schema_with_maps();
    assert_eq!(
        CollectionSchema::from_bytes(&schema.to_bytes().unwrap()).unwrap(),
        schema
    );

    let clock = Arc::new(ManualClock::new(100));
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(node_a).with_clock(Arc::clone(&clock)))
            .expect("open");
    db.register_collection(&schema).expect("register");

    let map_cols: Vec<(String, String, i64)> = db
        .sql_query(
            "SELECT name, type, \"notnull\" FROM pragma_table_info('profiles') WHERE name IN ('prefs', 'extra_cfg') ORDER BY name",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        map_cols,
        vec![
            ("extra_cfg".to_owned(), "BLOB".to_owned(), 0),
            ("prefs".to_owned(), "BLOB".to_owned(), 1),
        ]
    );

    let id = Id::raw("profiles", "p1");
    db.put(
        &id,
        &Fields::new()
            .set("name", "Ada")
            .set("prefs", Value::Map(LoamMap::new()))
            .set(
                "extra_cfg",
                dyn_map([(MapKey::from("a"), Value::from(1_i64))]),
            ),
    )
    .expect("put");
    clock.set_ms(150);
    assert!(db.delete(&id).unwrap());

    // Revive with empty map `{}` -> emits ensure_map = true and beats concurrent older Null across all 24 permutations.
    clock.set_ms(300);
    db.put(
        &id,
        &Fields::new()
            .set("name", "Ada")
            .set("prefs", Value::Map(LoamMap::new()))
            .set("extra_cfg", Value::Map(LoamMap::new())),
    )
    .expect("revive");

    let blocks = db.sync().export_since(&[]).unwrap();
    let DocOp::Patch { maps, .. } = blocks[2].mutations.get(&id).unwrap() else {
        panic!("expected DocOp::Patch on revival");
    };
    let delta = maps.get("extra_cfg").unwrap();
    assert!(delta.ensure_map);

    let ops = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".into(), Value::from("Ada")),
                ("prefs".into(), Value::Map(LoamMap::new())),
                (
                    "extra_cfg".into(),
                    Value::Map(dyn_map([(MapKey::from("a"), Value::from(1_i64))])),
                ),
            ]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::Delete(LwwStamp::new(Hlc::new(150, 0), node_a), false),
        TestOp::Upsert(
            BTreeMap::from([("extra_cfg".into(), Value::Null)]),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
        TestOp::MapDelta(
            "extra_cfg".into(),
            delta.clone(),
            LwwStamp::new(Hlc::new(300, 0), node_a),
            false,
        ),
    ];
    for perm in permutations(&ops) {
        assert_eq!(
            apply_sequence(&perm).resolved_field("extra_cfg"),
            Some(Value::Map(LoamMap::new()))
        );
    }
}

#[test]
fn flatten_preserves_empty_submap_witness_revived_fields_and_dormant_tombstone_only_deltas() {
    let n1 = NodeId([0x01; 32]);
    let n2 = NodeId([0x02; 32]);
    let nullable_schema = CollectionSchema::new("items")
        .field(FieldDef::new("note", FieldType::Text, true))
        .field(FieldDef::new("meta", FieldType::Map, true));

    // 1. Tombstone-only MapDelta on an all-nullable schema must stay dormant (not live).
    let mut tomb_only_delta = MapDelta::default();
    tomb_only_delta
        .ops
        .insert(MapKey::from("k"), loam_core::MapOp::Remove);
    let mut dormant_state = DocState::default();
    dormant_state.apply_doc_op(
        &DocOp::Patch {
            fields: BTreeMap::new(),
            maps: BTreeMap::from([("meta".into(), tomb_only_delta)]),
        },
        LwwStamp::new(Hlc::new(100, 0), n1),
        true,
    );
    assert!(!dormant_state.evaluate(&nullable_schema).is_live);

    // 2. Empty submap witness preservation across pre-horizon flattening + concurrent older Null.
    let mut submap_delta = MapDelta {
        ensure_map: true,
        ..Default::default()
    };
    submap_delta.ops.insert(
        MapKey::from("nested"),
        loam_core::MapOp::Patch(MapDelta {
            ensure_map: true,
            ops: BTreeMap::from([(MapKey::from("x"), loam_core::MapOp::Set(Value::Integer(1)))]),
        }),
    );
    let mut remove_x_delta = MapDelta::default();
    remove_x_delta.ops.insert(
        MapKey::from("nested"),
        loam_core::MapOp::Patch(MapDelta {
            ensure_map: false,
            ops: BTreeMap::from([(MapKey::from("x"), loam_core::MapOp::Remove)]),
        }),
    );
    let mut submap_state = DocState::default();
    submap_state.apply_doc_op(
        &DocOp::Upsert(BTreeMap::from([("note".into(), Value::Text("ok".into()))])),
        LwwStamp::new(Hlc::new(100, 0), n1),
        true,
    );
    submap_state.apply_doc_op(
        &DocOp::Patch {
            fields: BTreeMap::new(),
            maps: BTreeMap::from([("meta".into(), submap_delta)]),
        },
        LwwStamp::new(Hlc::new(200, 0), n1),
        true,
    );
    submap_state.apply_doc_op(
        &DocOp::Patch {
            fields: BTreeMap::new(),
            maps: BTreeMap::from([("meta".into(), remove_x_delta)]),
        },
        LwwStamp::new(Hlc::new(250, 0), n1),
        true,
    );
    assert!(submap_state.flatten_pre_horizon_tombstones(Hlc::new(300, 0)));
    submap_state.apply_doc_op(
        &DocOp::Upsert(BTreeMap::from([("meta".into(), Value::Null)])),
        LwwStamp::new(Hlc::new(150, 0), n2),
        true,
    );
    let expected_sub = dyn_map([(MapKey::from("nested"), Value::Map(LoamMap::new()))]);
    assert_eq!(
        submap_state.resolved_field("meta"),
        Some(Value::Map(expected_sub))
    );

    // 3. Revived live doc preserves non-tombstoned live fields across pre-horizon flattening.
    let mut revived = DocState::default();
    revived.apply_doc_op(
        &DocOp::Upsert(BTreeMap::from([("note".into(), Value::Text("v1".into()))])),
        LwwStamp::new(Hlc::new(100, 0), n1),
        true,
    );
    revived.apply_delete(LwwStamp::new(Hlc::new(150, 0), n1), true);
    revived.apply_doc_op(
        &DocOp::Upsert(BTreeMap::from([(
            "note".into(),
            Value::Text("revived".into()),
        )])),
        LwwStamp::new(Hlc::new(250, 0), n2),
        true,
    );
    revived.flatten_pre_horizon_tombstones(Hlc::new(200, 0));
    assert_eq!(
        revived.resolved_field("note"),
        Some(Value::Text("revived".to_string()))
    );
}
