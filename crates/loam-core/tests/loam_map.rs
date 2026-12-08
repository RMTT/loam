use std::collections::BTreeMap;

use loam_core::codec::{
    BinaryReader, decode_mutations, decode_value, encode_mutations, encode_value,
};
use loam_core::{
    CollectionName, CoreError, DocOp, EventBlock, FieldType, Hlc, Id, LoamMap, MapDelta, MapKey,
    MapOp, NodeId, Value,
};

struct Tag;

impl CollectionName for Tag {
    fn collection_name() -> &'static str {
        "tags"
    }
}

fn dyn_map<const N: usize>(entries: [(MapKey, Value); N]) -> LoamMap {
    LoamMap::from(entries)
}

#[test]
fn typed_and_untyped_loam_map_behave_like_standard_maps() {
    // Untyped LoamMap<MapKey, Value> supports heterogeneous keys without stringification.
    let mut dynamic: LoamMap = LoamMap::new();
    dynamic.insert(MapKey::from("theme"), Value::from("light"));
    dynamic.insert(MapKey::from(42_i64), Value::from(true));
    dynamic.insert(MapKey::from(true), Value::from("flag"));
    dynamic.insert(
        MapKey::from(b"\x00\xff".as_slice()),
        Value::from(vec![0xde_u8, 0xad]),
    );

    assert_eq!(
        dynamic.get(&MapKey::from("theme")),
        Some(&Value::Text("light".to_string()))
    );
    assert_eq!(dynamic.get(&MapKey::Integer(42)), Some(&Value::Bool(true)));
    assert_eq!(
        dynamic.get(&MapKey::Bool(true)),
        Some(&Value::Text("flag".to_string()))
    );
    assert_eq!(
        dynamic.get(&MapKey::Bytes(vec![0x00, 0xff])),
        Some(&Value::Bytes(vec![0xde, 0xad]))
    );

    // Typed LoamMap<K, V> exposes standard BTreeMap<K, V> ergonomics via Deref/DerefMut.
    let mut scores: LoamMap<i64, String> = LoamMap::from([(1, "gold".to_string())]);
    scores.insert(2, "silver".to_string());
    assert_eq!(scores.get(&1).map(String::as_str), Some("gold"));
    assert_eq!(scores.remove(&2).as_deref(), Some("silver"));
    scores.extend([(3, "bronze".to_string())]);
    assert_eq!(scores.len(), 2);

    // Typed nested map with Id<T> keys and Vec<u8> keys/values.
    let tag_a: Id<Tag> = Id::from_parts("tags", "t-1");
    let mut nested: LoamMap<Id<Tag>, LoamMap<Vec<u8>, Option<u32>>> = LoamMap::new();
    nested
        .entry(tag_a.clone())
        .or_default()
        .insert(vec![1, 2], Some(99));
    nested
        .entry(tag_a.clone())
        .or_default()
        .insert(vec![3], None);

    let untyped = nested.to_untyped();
    let round_tripped =
        LoamMap::<Id<Tag>, LoamMap<Vec<u8>, Option<u32>>>::from_untyped(untyped).unwrap();
    assert_eq!(round_tripped, nested);
    assert_eq!(round_tripped[&tag_a][&vec![1, 2]], Some(99));
    assert_eq!(round_tripped[&tag_a][&vec![3]], None);

    // Collecting pairs directly into a typed LoamMap works via FromIterator.
    let flags: LoamMap<bool, i32> = [(false, -1), (true, 7)].into_iter().collect();
    assert_eq!(flags.get(&false), Some(&-1));
    assert_eq!(flags.get(&true), Some(&7));
}

#[test]
fn loam_map_diff_computes_minimal_recursive_deltas_across_key_types() {
    let old = dyn_map([
        (MapKey::from("keep"), Value::from("same")),
        (MapKey::from(1_i64), Value::from(10_i64)),
        (MapKey::from(2_i64), Value::from(1_i64)),
        (
            MapKey::from("nested"),
            Value::from(dyn_map([
                (MapKey::from(true), Value::from("stay")),
                (MapKey::from(10_i64), Value::from("v1")),
                (MapKey::from(b"gone".as_slice()), Value::from(99_i64)),
            ])),
        ),
        (
            MapKey::from("unchanged_sub"),
            Value::from(dyn_map([(MapKey::from("a"), Value::from(1_i64))])),
        ),
    ]);

    // Identical maps produce no delta.
    assert_eq!(LoamMap::diff(&old, &old), None);

    let mut new = old.clone();
    new.remove(&MapKey::Integer(1));
    new.insert(MapKey::Integer(2), Value::from(2_i64));
    new.insert(MapKey::from(b"added".as_slice()), Value::from("hello"));
    if let Some(Value::Map(nested)) = new.get_mut(&MapKey::from("nested")) {
        nested.insert(MapKey::Integer(10), Value::from("v2"));
        nested.remove(&MapKey::Bytes(b"gone".to_vec()));
        nested.insert(MapKey::from("added_child"), Value::from(3.5_f64));
    }

    let delta = LoamMap::diff(&old, &new).expect("expected minimal delta");
    assert!(!delta.ops.contains_key(&MapKey::from("keep")));
    assert!(!delta.ops.contains_key(&MapKey::from("unchanged_sub")));
    assert_eq!(delta.ops.get(&MapKey::Integer(1)), Some(&MapOp::Remove));
    assert_eq!(
        delta.ops.get(&MapKey::Integer(2)),
        Some(&MapOp::Set(Value::Integer(2)))
    );
    assert_eq!(
        delta.ops.get(&MapKey::Bytes(b"added".to_vec())),
        Some(&MapOp::Set(Value::Text("hello".to_string())))
    );

    let Some(MapOp::Patch(nested_delta)) = delta.ops.get(&MapKey::from("nested")) else {
        panic!(
            "expected recursive Patch for nested map, got {:?}",
            delta.ops.get(&MapKey::from("nested"))
        );
    };
    assert!(!nested_delta.ops.contains_key(&MapKey::Bool(true)));
    assert_eq!(
        nested_delta.ops.get(&MapKey::Integer(10)),
        Some(&MapOp::Set(Value::Text("v2".to_string())))
    );
    assert_eq!(
        nested_delta.ops.get(&MapKey::Bytes(b"gone".to_vec())),
        Some(&MapOp::Remove)
    );
    assert_eq!(
        nested_delta.ops.get(&MapKey::from("added_child")),
        Some(&MapOp::Set(Value::Real(3.5)))
    );
}

#[test]
fn loam_map_binary_blob_round_trip_is_canonical_and_validates_types() {
    let map = dyn_map([
        (MapKey::from(false), Value::Null),
        (
            MapKey::from(-42_i64),
            Value::from(vec![0x00_u8, 0x7f, 0xff]),
        ),
        (MapKey::from("float_neg_zero"), Value::from(-0.0_f64)),
        (MapKey::from("float_nan"), Value::from(f64::NAN)),
        (
            MapKey::from(b"\x01\x02".as_slice()),
            Value::from(dyn_map([(MapKey::from(7_i64), Value::from("nested"))])),
        ),
        (MapKey::from("empty_nested"), Value::Map(LoamMap::new())),
    ]);

    let bytes = map.to_bytes().expect("encode binary blob");
    let decoded = <LoamMap>::from_bytes(&bytes).expect("decode binary blob");
    assert_eq!(decoded, map);

    // Canonicalization: `-0.0` and `+0.0` encode to byte-identical blobs.
    let pos_zero = LoamMap::from([("z".to_string(), 0.0_f64)])
        .to_bytes()
        .unwrap();
    let neg_zero = LoamMap::from([("z".to_string(), -0.0_f64)])
        .to_bytes()
        .unwrap();
    assert_eq!(pos_zero, neg_zero);

    // Typed round-trip and type-mismatch rejection.
    let typed: LoamMap<i64, Vec<u8>> = [(1, vec![1, 2]), (2, vec![3])].into_iter().collect();
    let typed_bytes = typed.to_bytes().expect("encode typed blob");
    assert_eq!(
        LoamMap::<i64, Vec<u8>>::from_bytes(&typed_bytes).expect("decode typed blob"),
        typed
    );
    assert!(matches!(
        LoamMap::<String, Vec<u8>>::from_bytes(&typed_bytes),
        Err(CoreError::InvalidEncoding(_))
    ));
    assert!(matches!(
        LoamMap::<i64, String>::from_bytes(&typed_bytes),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Rejects wrong version, truncated blob, and trailing bytes.
    assert!(<LoamMap>::from_bytes(&[]).is_err());
    assert!(<LoamMap>::from_bytes(&[99, 0, 0, 0, 0]).is_err());
    let mut with_trailing = bytes;
    with_trailing.push(0x00);
    assert!(<LoamMap>::from_bytes(&with_trailing).is_err());
}

#[test]
fn value_map_and_doc_op_patch_binary_codec_and_event_block_cid_round_trip() {
    assert_eq!(FieldType::Map.sql_type_name(), "BLOB");

    let nested = dyn_map([
        (MapKey::from(1_i64), Value::from(vec![10_u8, 20])),
        (
            MapKey::from("deep"),
            Value::from(dyn_map([(MapKey::from(true), Value::from("ok"))])),
        ),
    ]);
    let val = Value::Map(nested);

    let mut val_buf = Vec::new();
    encode_value(&mut val_buf, &val).expect("encode Value::Map");
    let mut reader = BinaryReader::new(&val_buf);
    let decoded_val = decode_value(&mut reader).expect("decode Value::Map");
    assert!(reader.is_empty());
    assert_eq!(decoded_val, val);

    let inner_delta = MapDelta::new()
        .remove(true)
        .set(b"raw_k".as_slice(), vec![0xab_u8]);

    let root_delta = MapDelta::new()
        .with_ensure_map(true)
        .patch("deep", inner_delta)
        .set(99_i64, 5_i64);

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

    // Unsorted parents fail canonical EventBlock verification.
    let mut unsorted = block;
    unsorted.parents = vec![loam_core::Cid([2u8; 32]), loam_core::Cid([1u8; 32])];
    assert!(unsorted.verify().is_err());
}

#[test]
fn std_try_from_conversions_and_custom_types_work_with_loam_map() {
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct RoleKey(String);

    impl From<RoleKey> for MapKey {
        fn from(k: RoleKey) -> Self {
            Self::Text(k.0)
        }
    }

    impl TryFrom<MapKey> for RoleKey {
        type Error = CoreError;

        fn try_from(key: MapKey) -> Result<Self, Self::Error> {
            String::try_from(key).map(Self)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Score(u32);

    impl From<Score> for Value {
        fn from(s: Score) -> Self {
            Self::from(s.0)
        }
    }

    impl TryFrom<Value> for Score {
        type Error = CoreError;

        fn try_from(val: Value) -> Result<Self, Self::Error> {
            u32::try_from(val).map(Self)
        }
    }

    // Direct TryFrom<MapKey> / TryFrom<Value> conversions and error paths.
    assert_eq!(i32::try_from(MapKey::Integer(42)).unwrap(), 42);
    assert!(matches!(
        u32::try_from(MapKey::Integer(-1)),
        Err(CoreError::InvalidEncoding(_))
    ));
    assert_eq!(String::try_from(Value::from("ok")).unwrap(), "ok");
    assert_eq!(Option::<i64>::try_from(Value::Null).unwrap(), None);
    assert_eq!(Option::<i64>::try_from(Value::Integer(7)).unwrap(), Some(7));
    assert!(matches!(
        u32::try_from(Value::Integer(i64::from(u32::MAX) + 1)),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Custom types implementing only std From/TryFrom round-trip in typed and optional LoamMaps.
    let map: LoamMap<RoleKey, Option<Score>> = LoamMap::from([
        (RoleKey("admin".to_string()), Some(Score(100))),
        (RoleKey("guest".to_string()), None),
    ]);
    let bytes = map.to_bytes().unwrap();
    let decoded = LoamMap::<RoleKey, Option<Score>>::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, map);

    let as_val = Value::from(map.clone());
    assert_eq!(
        LoamMap::<RoleKey, Option<Score>>::try_from(as_val).unwrap(),
        map
    );
}
