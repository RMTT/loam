use std::collections::BTreeMap;

use loam_core::{
    Cid, CoreError, DocOp, EventBlock, Hlc, Id, KeyInterval, LoamMap, MapDelta, MapKey, MapOp,
    MstKey, NodeId, ReconcileItem, SubtreeSummary, SyncMessage, Value, decode_event_block,
    decode_event_blocks, decode_frontier, decode_sync_message, encode_event_block,
    encode_event_blocks, encode_frontier, encode_sync_message,
};

#[test]
fn frontier_wire_round_trip_canonicalizes_and_rejects_malformed_inputs() {
    // Empty frontier round-trip.
    let empty_bytes = encode_frontier(&[]).expect("encode empty frontier");
    assert_eq!(decode_frontier(&empty_bytes).expect("decode empty"), vec![]);

    // Unsorted + duplicate CIDs canonicalize on encode to strictly ascending deduplicated order.
    let cid_a = Cid([0x11; 32]);
    let cid_b = Cid([0x22; 32]);
    let cid_c = Cid([0x33; 32]);
    let encoded = encode_frontier(&[cid_c, cid_a, cid_c, cid_b]).expect("encode frontier");
    assert_eq!(
        decode_frontier(&encoded).expect("decode canonical frontier"),
        vec![cid_a, cid_b, cid_c]
    );

    // Unsupported version fails.
    let mut bad_version = encoded.clone();
    bad_version[0] = 99;
    assert!(matches!(
        decode_frontier(&bad_version),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Unsorted CIDs on wire fail.
    let mut unsorted_wire = Vec::new();
    unsorted_wire.push(1);
    unsorted_wire.extend_from_slice(&2u32.to_be_bytes());
    unsorted_wire.extend_from_slice(&cid_b.0);
    unsorted_wire.extend_from_slice(&cid_a.0);
    assert!(matches!(
        decode_frontier(&unsorted_wire),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Duplicate CIDs on wire fail.
    let mut dup_wire = Vec::new();
    dup_wire.push(1);
    dup_wire.extend_from_slice(&2u32.to_be_bytes());
    dup_wire.extend_from_slice(&cid_a.0);
    dup_wire.extend_from_slice(&cid_a.0);
    assert!(matches!(
        decode_frontier(&dup_wire),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Truncated payload fails.
    assert!(matches!(
        decode_frontier(&encoded[..encoded.len() - 1]),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Trailing bytes fail.
    let mut trailing = encoded;
    trailing.push(0xAA);
    assert!(matches!(
        decode_frontier(&trailing),
        Err(CoreError::InvalidEncoding(_))
    ));
}

#[test]
fn event_block_and_batch_wire_round_trip_and_verification() {
    // Empty batch round-trip.
    let empty_batch = encode_event_blocks(&[]).expect("encode empty batch");
    assert_eq!(
        decode_event_blocks(&empty_batch).expect("decode empty"),
        vec![]
    );

    let mut upsert_fields = BTreeMap::new();
    upsert_fields.insert("title".to_string(), Value::Text("Root".to_string()));
    upsert_fields.insert("count".to_string(), Value::Integer(7));
    let block1 = EventBlock::new(
        Vec::new(),
        BTreeMap::from([(Id::raw("tasks", "t1"), DocOp::Upsert(upsert_fields))]),
        Hlc::new(1_000, 1),
        NodeId([1u8; 32]),
    )
    .expect("block1");

    let mut nested_delta = MapDelta::default();
    nested_delta
        .ops
        .insert(MapKey::from("theme"), MapOp::Set(Value::from("dark")));
    let mut map_delta = MapDelta::default();
    map_delta
        .ops
        .insert(MapKey::from("ui"), MapOp::Patch(nested_delta));
    map_delta.ops.insert(MapKey::from("legacy"), MapOp::Remove);

    let block2 = EventBlock::new(
        vec![block1.cid],
        BTreeMap::from([
            (
                Id::raw("tasks", "t1"),
                DocOp::Patch {
                    fields: BTreeMap::from([("done".to_string(), Value::Bool(true))]),
                    maps: BTreeMap::from([("prefs".to_string(), map_delta)]),
                },
            ),
            (Id::raw("tasks", "t2"), DocOp::DeleteDoc),
        ]),
        Hlc::new(2_000, 0),
        NodeId([2u8; 32]),
    )
    .expect("block2");

    // Single EventBlock round-trip and validation.
    let single_bytes = encode_event_block(&block2).expect("encode single");
    assert_eq!(
        decode_event_block(&single_bytes).expect("decode single"),
        block2
    );

    // Batch preserves caller slice order (e.g., intentionally out-of-order delivery).
    let batch = vec![block2.clone(), block1.clone()];
    let batch_bytes = encode_event_blocks(&batch).expect("encode batch");
    assert_eq!(
        decode_event_blocks(&batch_bytes).expect("decode batch"),
        batch
    );

    // Encoding an invalid block (unsorted parents or mismatched CID) is rejected.
    let mut bad_block = block2.clone();
    bad_block.cid = Cid([0xAA; 32]);
    assert!(matches!(
        encode_event_block(&bad_block),
        Err(CoreError::CidMismatch)
    ));
    assert!(matches!(
        encode_event_blocks(&[bad_block]),
        Err(CoreError::CidMismatch)
    ));

    // Tampered CID on wire triggers CoreError::CidMismatch.
    let mut tampered_single = single_bytes.clone();
    tampered_single[1] ^= 0xFF;
    assert!(matches!(
        decode_event_block(&tampered_single),
        Err(CoreError::CidMismatch)
    ));

    // Bad version, truncated bytes, and trailing bytes fail with InvalidEncoding.
    let mut bad_ver = single_bytes.clone();
    bad_ver[0] = 7;
    assert!(matches!(
        decode_event_block(&bad_ver),
        Err(CoreError::InvalidEncoding(_))
    ));
    assert!(matches!(
        decode_event_block(&single_bytes[..single_bytes.len() - 1]),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut trailing_single = single_bytes;
    trailing_single.push(0x01);
    assert!(matches!(
        decode_event_block(&trailing_single),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut bad_batch_ver = batch_bytes.clone();
    bad_batch_ver[0] = 2;
    assert!(matches!(
        decode_event_blocks(&bad_batch_ver),
        Err(CoreError::InvalidEncoding(_))
    ));
    assert!(matches!(
        decode_event_blocks(&batch_bytes[..batch_bytes.len() - 1]),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut trailing_batch = batch_bytes;
    trailing_batch.push(0x01);
    assert!(matches!(
        decode_event_blocks(&trailing_batch),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Verify LoamMap value inside block works seamlessly too.
    let mut map = LoamMap::new();
    map.insert(MapKey::from("k"), Value::from(10_i64));
    let block_map = EventBlock::new(
        Vec::new(),
        BTreeMap::from([(
            Id::raw("profiles", "p1"),
            DocOp::Upsert(BTreeMap::from([("prefs".to_string(), Value::Map(map))])),
        )]),
        Hlc::new(3_000, 0),
        NodeId([3u8; 32]),
    )
    .expect("block_map");
    let encoded_map_block = encode_event_block(&block_map).expect("encode map block");
    assert_eq!(
        decode_event_block(&encoded_map_block).expect("decode map block"),
        block_map
    );
}

#[test]
fn sync_message_wire_round_trip_and_validation() {
    let k1 = MstKey::new(Hlc::new(100, 0), Cid([0x11; 32]));
    let k2 = MstKey::new(Hlc::new(200, 0), Cid([0x22; 32]));
    let k3 = MstKey::new(Hlc::new(300, 0), Cid([0x33; 32]));

    let hello = SyncMessage::Hello {
        root: SubtreeSummary {
            hash: [0xAB; 32],
            count: 3,
        },
        root_split: Some(ReconcileItem::Split {
            interval: KeyInterval::ALL,
            entries: vec![k2],
            children: vec![
                Some(SubtreeSummary {
                    hash: [0x01; 32],
                    count: 1,
                }),
                Some(SubtreeSummary {
                    hash: [0x02; 32],
                    count: 1,
                }),
            ],
        }),
    };
    let hello_bytes = encode_sync_message(&hello).expect("encode hello");
    assert_eq!(
        decode_sync_message(&hello_bytes).expect("decode hello"),
        hello
    );

    let block = EventBlock::new(
        Vec::new(),
        BTreeMap::from([(
            Id::raw("tasks", "t1"),
            DocOp::Upsert(BTreeMap::from([("title".to_string(), Value::from("hi"))])),
        )]),
        Hlc::new(100, 0),
        NodeId([1u8; 32]),
    )
    .expect("block");

    let step = SyncMessage::Step {
        reconcile: vec![
            ReconcileItem::Split {
                interval: KeyInterval {
                    lower: Some(k1),
                    upper: Some(k3),
                },
                entries: vec![k2],
                children: vec![None, None],
            },
            ReconcileItem::Keys {
                interval: KeyInterval {
                    lower: None,
                    upper: Some(k2),
                },
                keys: vec![k1],
            },
            ReconcileItem::NeedRange {
                interval: KeyInterval {
                    lower: Some(k2),
                    upper: None,
                },
            },
        ],
        want_keys: vec![k2, k3],
        blocks: vec![block],
        has_more_blocks: true,
    };
    let step_bytes = encode_sync_message(&step).expect("encode step");
    assert_eq!(decode_sync_message(&step_bytes).expect("decode step"), step);

    let done_bytes = encode_sync_message(&SyncMessage::Done).expect("encode done");
    assert_eq!(
        decode_sync_message(&done_bytes).expect("decode done"),
        SyncMessage::Done
    );

    // Malformed version, trailing bytes, and invalid intervals are rejected.
    let mut bad_ver = done_bytes.clone();
    bad_ver[0] = 99;
    assert!(matches!(
        decode_sync_message(&bad_ver),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut trailing = done_bytes;
    trailing.push(0xAA);
    assert!(matches!(
        decode_sync_message(&trailing),
        Err(CoreError::InvalidEncoding(_))
    ));

    let bad_interval = SyncMessage::Step {
        reconcile: vec![ReconcileItem::NeedRange {
            interval: KeyInterval {
                lower: Some(k2),
                upper: Some(k1),
            },
        }],
        want_keys: Vec::new(),
        blocks: Vec::new(),
        has_more_blocks: false,
    };
    assert!(matches!(
        encode_sync_message(&bad_interval),
        Err(CoreError::InvalidEncoding(_))
    ));
}
