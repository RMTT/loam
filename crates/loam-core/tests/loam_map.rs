use std::collections::BTreeMap;

use loam_core::codec::{
    BinaryReader, decode_mutations, decode_value, encode_mutations, encode_value,
};
use loam_core::{
    CoreError, DocOp, EventBlock, FieldType, Hlc, Id, LoamMap, MapDelta, MapOp, NodeId, Value,
};

#[test]
fn loam_map_key_and_path_operations_work_recursively() {
    let mut map = LoamMap::new()
        .set("theme", "light")
        .set("retries", 3_i64)
        .set("enabled", true);

    assert_eq!(map.get("theme"), Some(&Value::Text("light".to_string())));
    assert_eq!(map.get("retries"), Some(&Value::Integer(3)));
    assert_eq!(map.get("enabled"), Some(&Value::Bool(true)));

    map.set_path(&["ui", "sidebar", "width"], 240_i64).unwrap();
    map.set_path(&["ui", "sidebar", "collapsed"], false)
        .unwrap();
    map.set_path(&["ui", "density"], "compact").unwrap();

    assert_eq!(
        map.get_path(&["ui", "sidebar", "width"]),
        Some(&Value::Integer(240))
    );
    assert_eq!(
        map.get_path(&["ui", "density"]),
        Some(&Value::Text("compact".to_string()))
    );
    assert_eq!(map.get_path(&["ui", "missing"]), None);
    assert_eq!(map.get_path(&[]), None);

    // Setting through a scalar key overwrites intermediate scalar with a nested map.
    map.set_path(&["theme", "primary"], "#112233").unwrap();
    assert_eq!(
        map.get_path(&["theme", "primary"]),
        Some(&Value::Text("#112233".to_string()))
    );

    // Empty path on set_path returns an error.
    assert!(matches!(
        map.set_path(&[], "bad"),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Removing nested path leaves sibling keys untouched.
    let removed = map.remove_path(&["ui", "sidebar", "collapsed"]);
    assert_eq!(removed, Some(Value::Bool(false)));
    assert_eq!(map.get_path(&["ui", "sidebar", "collapsed"]), None);
    assert_eq!(
        map.get_path(&["ui", "sidebar", "width"]),
        Some(&Value::Integer(240))
    );
    assert_eq!(map.remove_path(&["ui", "missing"]), None);
}

#[test]
fn loam_map_diff_computes_minimal_recursive_deltas() {
    let mut old = LoamMap::new()
        .set("keep", "same")
        .set("drop_me", 10_i64)
        .set("change_me", 1_i64);
    old.set_path(&["nested", "stay"], true).unwrap();
    old.set_path(&["nested", "edit"], "v1").unwrap();
    old.set_path(&["nested", "gone"], 99_i64).unwrap();
    old.set_path(&["unchanged_sub", "a"], 1_i64).unwrap();

    // Identical maps produce no delta.
    assert_eq!(LoamMap::diff(&old, &old), None);

    let mut new = old.clone();
    new.remove("drop_me");
    new.insert_value("change_me", 2_i64);
    new.insert_value("added", "hello");
    new.set_path(&["nested", "edit"], "v2").unwrap();
    new.remove_path(&["nested", "gone"]);
    new.set_path(&["nested", "added_child"], 3.5_f64).unwrap();

    let delta = LoamMap::diff(&old, &new).expect("expected minimal delta");
    assert!(!delta.ops.contains_key("keep"));
    assert!(!delta.ops.contains_key("unchanged_sub"));
    assert_eq!(delta.ops.get("drop_me"), Some(&MapOp::Remove));
    assert_eq!(
        delta.ops.get("change_me"),
        Some(&MapOp::Set(Value::Integer(2)))
    );
    assert_eq!(
        delta.ops.get("added"),
        Some(&MapOp::Set(Value::Text("hello".to_string())))
    );

    let Some(MapOp::Patch(nested_delta)) = delta.ops.get("nested") else {
        panic!(
            "expected recursive Patch for nested map, got {:?}",
            delta.ops.get("nested")
        );
    };
    assert!(!nested_delta.ops.contains_key("stay"));
    assert_eq!(
        nested_delta.ops.get("edit"),
        Some(&MapOp::Set(Value::Text("v2".to_string())))
    );
    assert_eq!(nested_delta.ops.get("gone"), Some(&MapOp::Remove));
    assert_eq!(
        nested_delta.ops.get("added_child"),
        Some(&MapOp::Set(Value::Real(3.5)))
    );
}

#[test]
fn loam_map_json_round_trip_is_canonical_and_rejects_invalid_values() {
    let mut map = LoamMap::new()
        .set("z_null", Value::Null)
        .set("a_bool", true)
        .set("b_int", -42_i64)
        .set("c_float", 2.0_f64)
        .set("d_str", "line1\n\"quoted\"\\😀");
    map.set_path(&["e_nested", "k"], 7_i64).unwrap();
    map.insert_value("empty_nested", LoamMap::new());

    let json = map.to_json().expect("serialize json");
    // Keys are deterministic (BTreeMap order) and integer-valued float preserves `.0`.
    assert_eq!(
        json,
        r#"{"a_bool":true,"b_int":-42,"c_float":2.0,"d_str":"line1\n\"quoted\"\\😀","e_nested":{"k":7},"empty_nested":{},"z_null":null}"#
    );

    let parsed = LoamMap::from_json(&json).expect("parse json");
    assert_eq!(parsed, map);
    assert_eq!(parsed.get("c_float"), Some(&Value::Real(2.0)));
    assert_eq!(parsed.get("b_int"), Some(&Value::Integer(-42)));

    // Rejects Bytes and non-finite f64 on JSON projection.
    let with_bytes = LoamMap::new().set("raw", vec![1_u8, 2, 3]);
    assert!(matches!(
        with_bytes.to_json(),
        Err(CoreError::InvalidEncoding(_))
    ));
    let with_nan = LoamMap::new().set("bad", f64::NAN);
    assert!(matches!(
        with_nan.to_json(),
        Err(CoreError::InvalidEncoding(_))
    ));
    let with_inf = LoamMap::new().set("bad", f64::INFINITY);
    assert!(matches!(
        with_inf.to_json(),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Rejects non-object JSON, malformed JSON, non-ASCII \u escapes (no panic), and signed \u+001.
    assert!(LoamMap::from_json("[1,2,3]").is_err());
    assert!(LoamMap::from_json(r#"{"a":1} trailing"#).is_err());
    assert!(LoamMap::from_json(r#"{"a":}"#).is_err());
    assert!(LoamMap::from_json("{\"a\":\"\\uéé\"}").is_err());
    assert!(LoamMap::from_json(r#"{"a":"\u+001"}"#).is_err());
}

#[test]
fn value_map_and_doc_op_patch_binary_codec_and_event_block_cid_round_trip() {
    assert_eq!(FieldType::Map.sql_type_name(), "TEXT");

    let mut nested = LoamMap::new().set("x", 1_i64);
    nested.set_path(&["deep", "flag"], true).unwrap();
    let val = Value::Map(nested.clone());

    let mut val_buf = Vec::new();
    encode_value(&mut val_buf, &val).expect("encode Value::Map");
    let mut reader = BinaryReader::new(&val_buf);
    let decoded_val = decode_value(&mut reader).expect("decode Value::Map");
    assert!(reader.is_empty());
    assert_eq!(decoded_val, val);

    let mut inner_delta = MapDelta::new();
    inner_delta.ops.insert("flag".to_string(), MapOp::Remove);
    inner_delta.ops.insert(
        "label".to_string(),
        MapOp::Set(Value::Text("ok".to_string())),
    );

    let mut root_delta = MapDelta::new().with_ensure_map(true);
    root_delta
        .ops
        .insert("deep".to_string(), MapOp::Patch(inner_delta));
    root_delta
        .ops
        .insert("count".to_string(), MapOp::Set(Value::Integer(5)));

    let mutations = BTreeMap::from([(
        Id::raw("profiles", "p1"),
        DocOp::Patch {
            fields: BTreeMap::from([("name".to_string(), Value::Text("Ada".to_string()))]),
            maps: BTreeMap::from([("prefs".to_string(), root_delta)]),
        },
    )]);

    let ops_blob = encode_mutations(&mutations).expect("encode mutations");
    let decoded_mutations = decode_mutations(&ops_blob).expect("decode mutations");
    assert_eq!(decoded_mutations, mutations);

    let hlc = Hlc::new(1_700_000_000_000, 1);
    let node = NodeId([7u8; 32]);
    let block = EventBlock::new(Vec::new(), mutations, hlc, node).expect("event block");
    block.verify().expect("verify");

    let stored = EventBlock::from_stored_parts(
        block.cid,
        &block.encode_parents_blob().unwrap(),
        &block.encode_ops_blob().unwrap(),
        block.hlc_ts,
        block.node_id,
    )
    .expect("round-trip stored EventBlock");
    assert_eq!(stored, block);
}
