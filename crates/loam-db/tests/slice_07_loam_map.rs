use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::{
    CoreError, FieldType, Fields, Hlc, Id, LoamMap, LwwStamp, ManualClock, MapDelta, NodeId, Value,
};
use loam_db::doc_state::DocState;
use loam_db::{CollectionSchema, DocStamps, FieldDef, LoamConfig, LoamDb, PeerId};

fn schema_with_maps() -> CollectionSchema {
    CollectionSchema::new("profiles")
        .field(FieldDef::new("name", FieldType::Text, false))
        .field(FieldDef::new("prefs", FieldType::Map, false))
        .field(FieldDef::new("extra_cfg", FieldType::Map, true))
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let picked = rest.remove(i);
        for mut sub in permutations(&rest) {
            sub.insert(0, picked.clone());
            out.push(sub);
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
fn concurrent_disjoint_nested_map_edits_survive_across_all_permutations() {
    let schema = schema_with_maps();
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);

    let mut base_prefs = LoamMap::new().set("theme", "light");
    base_prefs.set_path(&["ui", "sidebar"], true).unwrap();

    let ops = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".to_string(), Value::Text("Ada".to_string())),
                ("prefs".to_string(), Value::Map(base_prefs)),
            ]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            true,
        ),
        // Peer A edits `prefs.theme` and `prefs.ui.font_size`
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new()
                .set("theme", "dark")
                .patch("ui", MapDelta::new().set("font_size", 14_i64)),
            LwwStamp::new(Hlc::new(200, 0), node_a),
            false,
        ),
        // Peer B concurrently edits `prefs.lang` and `prefs.ui.density`
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new()
                .set("lang", "en")
                .patch("ui", MapDelta::new().set("density", "compact")),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
    ];

    let mut expected_prefs = LoamMap::new().set("theme", "dark").set("lang", "en");
    expected_prefs.set_path(&["ui", "sidebar"], true).unwrap();
    expected_prefs
        .set_path(&["ui", "font_size"], 14_i64)
        .unwrap();
    expected_prefs
        .set_path(&["ui", "density"], "compact")
        .unwrap();

    for perm in permutations(&ops) {
        let state = apply_sequence(&perm);
        let summary = state.evaluate(&schema);
        assert!(summary.is_live);
        assert_eq!(summary.updated_hlc, Hlc::new(200, 0));
        assert_eq!(summary.updated_by, node_b);
        assert!(!summary.is_stable);
        assert_eq!(
            state.resolved_field("prefs"),
            Some(Value::Map(expected_prefs.clone()))
        );
    }
}

#[test]
fn per_key_delete_reinsert_and_nested_tombstone_converge_across_permutations() {
    let schema = schema_with_maps();
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);

    let mut initial = LoamMap::new();
    initial.set_path(&["group", "old_key"], "v1").unwrap();
    initial.set_path(&["group", "stale_key"], "s1").unwrap();

    let ops = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".to_string(), Value::Text("Ada".to_string())),
                ("prefs".to_string(), Value::Map(initial.clone())),
            ]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        // Stale nested write at t=150 (must be suppressed by group removal at t=200)
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("group", MapDelta::new().set("stale_key", "s2")),
            LwwStamp::new(Hlc::new(150, 0), node_b),
            false,
        ),
        // Remove entire `group` subtree at t=200
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().remove("group"),
            LwwStamp::new(Hlc::new(200, 0), node_a),
            false,
        ),
        // Newer write into `group.revived` at t=250 revives `group` with ONLY `revived`
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("group", MapDelta::new().set("revived", "yes")),
            LwwStamp::new(Hlc::new(250, 0), node_b),
            false,
        ),
    ];

    let mut expected_prefs = LoamMap::new();
    expected_prefs
        .set_path(&["group", "revived"], "yes")
        .unwrap();

    for perm in permutations(&ops) {
        let state = apply_sequence(&perm);
        assert!(state.evaluate(&schema).is_live);
        assert_eq!(
            state.resolved_field("prefs"),
            Some(Value::Map(expected_prefs.clone()))
        );
    }

    // Removing a child key at t=250 must NOT resurrect a parent subtree deleted at t=200.
    let remove_child_after_parent = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".to_string(), Value::Text("Ada".to_string())),
                ("prefs".to_string(), Value::Map(initial)),
            ]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().remove("group"),
            LwwStamp::new(Hlc::new(200, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("group", MapDelta::new().remove("old_key")),
            LwwStamp::new(Hlc::new(250, 0), node_b),
            false,
        ),
    ];
    for perm in permutations(&remove_child_after_parent) {
        let state = apply_sequence(&perm);
        let Value::Map(resolved) = state.resolved_field("prefs").unwrap() else {
            panic!("expected Value::Map");
        };
        assert_eq!(resolved.get("group"), None);
    }

    // Document-level DeleteDoc at t=180 + concurrent newer nested map edit at t=220 revives doc identically.
    let doc_delete_ops = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".to_string(), Value::Text("Ada".to_string())),
                (
                    "prefs".to_string(),
                    Value::Map(LoamMap::new().set("a", 1_i64)),
                ),
            ]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::Delete(LwwStamp::new(Hlc::new(180, 0), node_a), false),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().set("b", 2_i64),
            LwwStamp::new(Hlc::new(220, 0), node_b),
            false,
        ),
    ];
    for perm in permutations(&doc_delete_ops) {
        let state = apply_sequence(&perm);
        assert!(state.evaluate(&schema).is_live);
        assert_eq!(
            state.resolved_field("prefs"),
            Some(Value::Map(LoamMap::new().set("a", 1_i64).set("b", 2_i64)))
        );
    }
}

#[test]
fn scalar_vs_nested_map_and_null_vs_map_conflicts_converge_identically() {
    let schema = schema_with_maps();
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);

    // Case 1: `prefs.mode` is set to scalar at t=200, stale nested child at t=150, newer nested child at t=250.
    let ops_nested_wins = vec![
        TestOp::Upsert(
            BTreeMap::from([("name".to_string(), Value::Text("Ada".to_string()))]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().set("mode", "simple"),
            LwwStamp::new(Hlc::new(200, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("mode", MapDelta::new().set("stale", 1_i64)),
            LwwStamp::new(Hlc::new(150, 0), node_b),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("mode", MapDelta::new().set("advanced", true)),
            LwwStamp::new(Hlc::new(250, 0), node_b),
            false,
        ),
    ];

    let mut expected_nested_wins = LoamMap::new();
    expected_nested_wins
        .set_path(&["mode", "advanced"], true)
        .unwrap();
    for perm in permutations(&ops_nested_wins) {
        let state = apply_sequence(&perm);
        assert_eq!(
            state.resolved_field("prefs"),
            Some(Value::Map(expected_nested_wins.clone()))
        );
    }

    // Case 2: nullable `extra_cfg` set to Null at t=200 vs older nested delta at t=150 -> resolves to Null.
    let ops_null_wins = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".to_string(), Value::Text("Ada".to_string())),
                ("prefs".to_string(), Value::Map(LoamMap::new())),
                ("extra_cfg".to_string(), Value::Null),
            ]),
            LwwStamp::new(Hlc::new(200, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "extra_cfg".to_string(),
            MapDelta::new().set("k", "stale"),
            LwwStamp::new(Hlc::new(150, 0), node_b),
            false,
        ),
    ];
    for perm in permutations(&ops_null_wins) {
        let state = apply_sequence(&perm);
        assert!(state.evaluate(&schema).is_live);
        assert_eq!(state.resolved_field("extra_cfg"), Some(Value::Null));
    }

    // Case 3: nullable `extra_cfg` set to Null at t=150 vs newer nested delta at t=200 -> resolves to Map.
    let ops_map_beats_null = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".to_string(), Value::Text("Ada".to_string())),
                ("prefs".to_string(), Value::Map(LoamMap::new())),
                ("extra_cfg".to_string(), Value::Null),
            ]),
            LwwStamp::new(Hlc::new(150, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "extra_cfg".to_string(),
            MapDelta::new().set("k", "fresh"),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
    ];
    for perm in permutations(&ops_map_beats_null) {
        let state = apply_sequence(&perm);
        assert!(state.evaluate(&schema).is_live);
        assert_eq!(
            state.resolved_field("extra_cfg"),
            Some(Value::Map(LoamMap::new().set("k", "fresh")))
        );
    }
}

#[test]
fn doc_state_and_inline_meta_round_trip_nested_map_stamps_and_tombstones() {
    let schema = schema_with_maps();
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);

    let mut state = DocState::default();
    let mut initial = LoamMap::new().set("keep", 1_i64).set("drop", 2_i64);
    initial.set_path(&["nested", "a"], "old").unwrap();
    state.apply_upsert(
        &BTreeMap::from([
            ("name".to_string(), Value::Text("Ada".to_string())),
            ("prefs".to_string(), Value::Map(initial)),
        ]),
        LwwStamp::new(Hlc::new(100, 0), node_a),
        true,
    );
    state.apply_map_delta(
        "prefs",
        &MapDelta::new()
            .remove("drop")
            .patch("nested", MapDelta::new().set("a", "new")),
        LwwStamp::new(Hlc::new(200, 0), node_b),
        false,
    );

    // 1. DocState binary round-trip preserves full nested map state & tombstones.
    let bytes = state.to_bytes().expect("encode DocState");
    let decoded_state = DocState::from_bytes(&bytes).expect("decode DocState");
    assert_eq!(decoded_state, state);

    // 2. InlineMetaRow (_loam_deltas with FLAG_HAS_MAP_META) round-trips DocStamps losslessly.
    let stamps = state.to_live_stamps(&schema);
    let mut peers = vec![node_a, node_b];
    let inline = stamps
        .to_inline_meta(&schema, &mut |nid| {
            let pos = peers.iter().position(|p| *p == nid).unwrap_or_else(|| {
                peers.push(nid);
                peers.len() - 1
            });
            Ok::<_, CoreError>(PeerId((pos + 1) as i64))
        })
        .expect("encode InlineMetaRow");
    assert!(
        inline.deltas.is_some(),
        "divergent map stamps require _loam_deltas"
    );
    assert_eq!(
        inline.flags & 1,
        0,
        "mixed stability must clear doc is_stable bit"
    );

    let decoded_stamps = DocStamps::from_inline_meta(&inline, &schema, &mut |pid| {
        Ok::<_, CoreError>(peers[(pid.0 - 1) as usize])
    })
    .expect("decode InlineMetaRow");
    assert_eq!(decoded_stamps, stamps);

    // 3. Rehydrating DocState from live JSON values + decoded DocStamps preserves tombstones
    //    so a stale write to the removed key `drop` at t=150 is still rejected.
    let mut live_values = BTreeMap::new();
    live_values.insert("name".to_string(), Value::Text("Ada".to_string()));
    live_values.insert("prefs".to_string(), state.resolved_field("prefs").unwrap());

    let mut rehydrated = DocState::from_live_stamps_and_values(&decoded_stamps, &live_values);
    rehydrated.apply_map_delta(
        "prefs",
        &MapDelta::new().set("drop", 999_i64),
        LwwStamp::new(Hlc::new(150, 0), node_a),
        false,
    );
    let Value::Map(resolved) = rehydrated.resolved_field("prefs").unwrap() else {
        panic!("expected Value::Map");
    };
    assert_eq!(
        resolved.get("drop"),
        None,
        "stale write must not beat tombstone at t=200"
    );
    assert_eq!(resolved.get("keep"), Some(&Value::Integer(1)));
    assert_eq!(
        resolved.get_path(&["nested", "a"]),
        Some(&Value::Text("new".to_string()))
    );
}

#[test]
fn schema_round_trip_supports_field_type_map() {
    let schema = schema_with_maps();
    schema.validate().expect("validate map schema");
    let bytes = schema.to_bytes().expect("encode schema");
    let decoded = CollectionSchema::from_bytes(&bytes).expect("decode schema");
    assert_eq!(decoded, schema);

    let ddl = schema.ddl_statements();
    assert!(
        ddl[0].contains("\"prefs\" TEXT NOT NULL"),
        "expected NOT NULL TEXT column for LoamMap, got: {}",
        ddl[0]
    );
    assert!(
        ddl[0].contains("\"extra_cfg\" TEXT"),
        "expected nullable TEXT column for Option<LoamMap>, got: {}",
        ddl[0]
    );
}

#[test]
fn live_row_map_delta_preserves_original_stamps_on_untouched_sibling_and_nested_keys() {
    let clock = Arc::new(ManualClock::new(100));
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(node_a).with_clock(Arc::clone(&clock)))
            .expect("open db");
    let schema = schema_with_maps();
    db.register_collection(&schema).expect("register");

    let mut initial = LoamMap::new().set("keep", 1_i64).set("edit", 1_i64);
    initial.set_path(&["sub", "stay"], "a").unwrap();
    initial.set_path(&["sub", "change"], "b").unwrap();

    let id = Id::raw("profiles", "p1");
    db.put(
        &id,
        &Fields::new()
            .set("name", "Ada")
            .set("prefs", initial.clone()),
    )
    .expect("put at t=100");

    // Partial update at t=200 touching ONLY `edit` and `sub.change` (leaving `keep` and `sub.stay` untouched).
    clock.set_ms(200);
    let mut modified = initial;
    modified.insert_value("edit", 2_i64);
    modified.set_path(&["sub", "change"], "c").unwrap();
    db.patch(&id, Fields::new().set("prefs", modified))
        .expect("patch at t=200");

    // Delete at t=300 so `seal_local_mutations` rehydrates live InlineMetaRow + JSON into `_loam_dormant_state`.
    clock.set_ms(300);
    assert!(db.delete(&id).expect("delete at t=300"));

    let blob: Vec<u8> = db
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE doc_id = ?1",
            ["p1"],
            |r| r.get(0),
        )
        .expect("query dormant")
        .expect("dormant row");
    let mut dormant = DocState::from_bytes(&blob).expect("decode dormant");

    // Concurrent remote edit at t=150 targeting untouched `keep` and `sub.stay` MUST beat t=100!
    let remote_stamp = LwwStamp::new(Hlc::new(150, 0), node_b);
    dormant.apply_map_delta(
        "prefs",
        &MapDelta::new()
            .set("keep", 99_i64)
            .patch("sub", MapDelta::new().set("stay", "remote_150")),
        remote_stamp,
        false,
    );
    // While a stale edit at t=150 on `edit` (updated at t=200) MUST lose.
    dormant.apply_map_delta(
        "prefs",
        &MapDelta::new().set("edit", -1_i64),
        remote_stamp,
        false,
    );

    let Value::Map(resolved) = dormant.resolved_field("prefs").unwrap() else {
        panic!("expected Value::Map");
    };
    assert_eq!(
        resolved.get("keep"),
        Some(&Value::Integer(99)),
        "untouched top-level sibling must keep original t=100 stamp so t=150 wins"
    );
    assert_eq!(
        resolved.get_path(&["sub", "stay"]),
        Some(&Value::Text("remote_150".to_string())),
        "untouched nested sibling must keep original t=100 stamp so t=150 wins"
    );
    assert_eq!(
        resolved.get("edit"),
        Some(&Value::Integer(2)),
        "edited key at t=200 must reject stale t=150"
    );
    assert_eq!(
        resolved.get_path(&["sub", "change"]),
        Some(&Value::Text("c".to_string()))
    );
}

#[test]
fn doc_state_scalar_only_bytes_remain_v1_compatible() {
    let mut state = DocState::default();
    state.apply_upsert(
        &BTreeMap::from([("name".to_string(), Value::Text("Ada".to_string()))]),
        LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
        false,
    );
    let bytes = state.to_bytes().expect("encode scalar-only DocState");
    // Last byte is tombstone flag `0` (no trailing map_count for scalar-only docs).
    assert_eq!(bytes.last(), Some(&0));
    let decoded = DocState::from_bytes(&bytes).expect("decode scalar-only DocState");
    assert_eq!(decoded, state);
}

#[test]
fn shadowed_scalar_patch_created_submap_and_empty_map_match_across_rehydration_and_permutations() {
    let schema = schema_with_maps();
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);

    // 1. Scalar `"simple"` at t=100 shadowed by `Patch("k", Set("a", true))` at t=200, then
    //    `Patch("k", Remove("a"))` at t=300 -> must resolve to `{"k": {}}` in direct DocState,
    //    across all 6 permutations, AND after live-row InlineMetaRow rehydration.
    let shadowed_ops = vec![
        TestOp::Upsert(
            BTreeMap::from([("name".to_string(), Value::Text("Ada".to_string()))]),
            LwwStamp::new(Hlc::new(50, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().set("k", "simple"),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("k", MapDelta::new().set("a", true)),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("k", MapDelta::new().remove("a")),
            LwwStamp::new(Hlc::new(300, 0), node_b),
            false,
        ),
    ];

    let expected_empty_k = LoamMap::new().set("k", LoamMap::new());
    for perm in permutations(&shadowed_ops) {
        let state = apply_sequence(&perm);
        assert_eq!(
            state.resolved_field("prefs"),
            Some(Value::Map(expected_empty_k.clone()))
        );
    }

    // Rehydrate mid-flight (after t=200) via InlineMetaRow and then apply Remove("k.a") at t=300.
    let mut before_remove = apply_sequence(&shadowed_ops[..3]);
    let stamps = before_remove.to_live_stamps(&schema);
    let peers = [node_a, node_b];
    let inline = stamps
        .to_inline_meta(&schema, &mut |nid| {
            let idx = peers.iter().position(|p| *p == nid).unwrap();
            Ok::<_, CoreError>(PeerId((idx + 1) as i64))
        })
        .expect("encode inline");
    let decoded_stamps = DocStamps::from_inline_meta(&inline, &schema, &mut |pid| {
        Ok::<_, CoreError>(peers[(pid.0 - 1) as usize])
    })
    .expect("decode inline");

    let live_values = BTreeMap::from([
        ("name".to_string(), Value::Text("Ada".to_string())),
        (
            "prefs".to_string(),
            before_remove.resolved_field("prefs").unwrap(),
        ),
    ]);
    let mut rehydrated = DocState::from_live_stamps_and_values(&decoded_stamps, &live_values);

    // Rehydration must NOT invent a `map_stamp` on the Patch-created submap `k`.
    assert_eq!(
        rehydrated.map_fields["prefs"]
            .nested
            .as_ref()
            .unwrap()
            .entries["k"]
            .nested
            .as_ref()
            .unwrap()
            .stamp,
        None
    );

    let remove_stamp = LwwStamp::new(Hlc::new(300, 0), node_b);
    let remove_delta = MapDelta::new().patch("k", MapDelta::new().remove("a"));
    before_remove.apply_map_delta("prefs", &remove_delta, remove_stamp, false);
    rehydrated.apply_map_delta("prefs", &remove_delta, remove_stamp, false);
    assert_eq!(
        rehydrated.resolved_field("prefs"),
        before_remove.resolved_field("prefs")
    );
    assert_eq!(
        rehydrated.resolved_field("prefs"),
        Some(Value::Map(expected_empty_k))
    );

    // 2. Submap `g` deleted at t=150, revived via Patch("g", Set("a", 1)) at t=200, then
    //    Patch("g", Remove("a")) at t=300 -> resolves to `{"g": {}}` across all permutations.
    let revived_empty_ops = vec![
        TestOp::Upsert(
            BTreeMap::from([("name".to_string(), Value::Text("Ada".to_string()))]),
            LwwStamp::new(Hlc::new(50, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().remove("g"),
            LwwStamp::new(Hlc::new(150, 0), node_a),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("g", MapDelta::new().set("a", 1_i64)),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
        TestOp::MapDelta(
            "prefs".to_string(),
            MapDelta::new().patch("g", MapDelta::new().remove("a")),
            LwwStamp::new(Hlc::new(300, 0), node_b),
            false,
        ),
    ];
    let expected_empty_g = LoamMap::new().set("g", LoamMap::new());
    for perm in permutations(&revived_empty_ops) {
        let state = apply_sequence(&perm);
        assert_eq!(
            state.resolved_field("prefs"),
            Some(Value::Map(expected_empty_g.clone()))
        );
    }
}

#[test]
fn live_row_nested_scalar_to_map_preserves_scalar_cutoff_without_false_cutoff_on_new_keys() {
    let clock = Arc::new(ManualClock::new(100));
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(node_a).with_clock(Arc::clone(&clock)))
            .expect("open db");
    let schema = schema_with_maps();
    db.register_collection(&schema).expect("register");

    let id = Id::raw("profiles", "p1");
    db.put(
        &id,
        &Fields::new()
            .set("name", "Ada")
            .set("prefs", LoamMap::new().set("ui", "simple")),
    )
    .expect("put at t=100");

    // At t=200, replace scalar `ui` with a nested map AND add a brand-new nested map `fresh_sub`.
    clock.set_ms(200);
    let mut next_prefs = LoamMap::new();
    next_prefs.set_path(&["ui", "theme"], "dark").unwrap();
    next_prefs.set_path(&["fresh_sub", "k"], 1_i64).unwrap();
    db.patch(&id, Fields::new().set("prefs", next_prefs))
        .expect("patch at t=200");

    // Delete at t=300 to trigger live-row rehydration into `_loam_dormant_state`.
    clock.set_ms(300);
    assert!(db.delete(&id).expect("delete at t=300"));

    let blob: Vec<u8> = db
        .sql_query_one(
            "SELECT state_blob FROM _loam_dormant_state WHERE doc_id = ?1",
            ["p1"],
            |r| r.get(0),
        )
        .expect("query dormant")
        .expect("dormant row");
    let mut rehydrated = DocState::from_bytes(&blob).expect("decode dormant");

    // Remote nested write at t=50 (< t=100 scalar cutoff on `ui`, but NO scalar existed on `fresh_sub`).
    let early = LwwStamp::new(Hlc::new(50, 0), node_b);
    let early_delta = MapDelta::new()
        .patch("ui", MapDelta::new().set("stale", 1_i64))
        .patch("fresh_sub", MapDelta::new().set("early_ok", 2_i64));
    rehydrated.apply_map_delta("prefs", &early_delta, early, false);

    // Compare against direct DocState replay of all blocks + the early remote delta.
    let mut direct = DocState::default();
    for block in db.export_blocks().expect("export blocks") {
        let op = block.mutations.get(&id).unwrap();
        direct.apply_doc_op(op, LwwStamp::new(block.hlc_ts, block.node_id), false);
    }
    direct.apply_map_delta("prefs", &early_delta, early, false);

    assert_eq!(
        rehydrated.resolved_field("prefs"),
        direct.resolved_field("prefs")
    );
    let Value::Map(resolved) = rehydrated.resolved_field("prefs").unwrap() else {
        panic!("expected Value::Map");
    };
    assert_eq!(
        resolved.get_path(&["ui", "stale"]),
        None,
        "scalar at t=100 must suppress stale nested write at t=50"
    );
    assert_eq!(
        resolved.get_path(&["fresh_sub", "early_ok"]),
        Some(&Value::Integer(2)),
        "brand-new submap key must not invent a false scalar cutoff"
    );
}

#[test]
fn dormant_revival_to_empty_map_preserves_revival_stamp_against_older_null() {
    let clock = Arc::new(ManualClock::new(100));
    let node_a = NodeId([1u8; 32]);
    let node_b = NodeId([2u8; 32]);
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(node_a).with_clock(Arc::clone(&clock)))
            .expect("open db");
    let schema = schema_with_maps();
    db.register_collection(&schema).expect("register");

    let id = Id::raw("profiles", "p1");
    db.put(
        &id,
        &Fields::new()
            .set("name", "Ada")
            .set("prefs", LoamMap::new())
            .set("extra_cfg", LoamMap::new().set("a", 1_i64)),
    )
    .expect("put at t=100");

    clock.set_ms(150);
    assert!(db.delete(&id).expect("delete at t=150"));

    // Revive at t=300 with empty map `{}` in `extra_cfg`.
    clock.set_ms(300);
    db.put(
        &id,
        &Fields::new()
            .set("name", "Ada")
            .set("prefs", LoamMap::new())
            .set("extra_cfg", LoamMap::new()),
    )
    .expect("revive with empty map at t=300");

    let blocks = db.export_blocks().expect("export blocks");
    assert_eq!(blocks.len(), 3);
    let revival_op = blocks[2].mutations.get(&id).unwrap().clone();
    let loam_core::DocOp::Patch { maps, .. } = &revival_op else {
        panic!("expected DocOp::Patch on revival, got {revival_op:?}");
    };
    let delta = maps.get("extra_cfg").expect("extra_cfg delta");
    assert!(
        delta.ensure_map,
        "empty-map revival must set ensure_map=true"
    );

    // Replay [create(100), delete(150), concurrent Null(200), revival(300)] across all permutations.
    let ops = vec![
        TestOp::Upsert(
            BTreeMap::from([
                ("name".to_string(), Value::Text("Ada".to_string())),
                ("prefs".to_string(), Value::Map(LoamMap::new())),
                (
                    "extra_cfg".to_string(),
                    Value::Map(LoamMap::new().set("a", 1_i64)),
                ),
            ]),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        ),
        TestOp::Delete(LwwStamp::new(Hlc::new(150, 0), node_a), false),
        TestOp::Upsert(
            BTreeMap::from([("extra_cfg".to_string(), Value::Null)]),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        ),
        TestOp::MapDelta(
            "extra_cfg".to_string(),
            delta.clone(),
            LwwStamp::new(Hlc::new(300, 0), node_a),
            false,
        ),
    ];

    for perm in permutations(&ops) {
        let state = apply_sequence(&perm);
        assert_eq!(
            state.resolved_field("extra_cfg"),
            Some(Value::Map(LoamMap::new())),
            "revival to empty map at t=300 must beat concurrent Null at t=200"
        );
    }
}
