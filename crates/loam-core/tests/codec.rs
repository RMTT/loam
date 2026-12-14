use std::collections::BTreeMap;

use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AuthorityApiError, AuthorityRecord,
    AuthorityStatusResponse, Cid, Clock, ConsensusAckRequest, ConsensusAckResponse,
    ConsensusKvListResponse, ConsensusKvPutRequest, CoreError, DocOp, EventBlock, Hlc,
    HorizonState, Id, JoinNodeRequest, JoinNodeResponse, KeyInterval, LoamMap, ManualClock,
    MapDelta, MapKey, MapOp, MstKey, NodeId, ReconcileItem, RelayBlockEnvelope, RelayPullResponse,
    RelayPushRequest, RelayPushResponse, SNAPSHOT_WIRE_VERSION, SnapshotBlock, SnapshotCollection,
    SnapshotDocument, SnapshotField, SnapshotMapEntry, SnapshotMeta, SnapshotResponse,
    SnapshotStamp, SnapshotUploadRequest, SubtreeSummary, SyncMessage, Value, decode_event_block,
    decode_event_blocks, decode_frontier, decode_snapshot_block, decode_sync_message,
    encode_event_block, encode_event_blocks, encode_frontier, encode_snapshot_block,
    encode_sync_message,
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

#[test]
fn authority_rest_dtos_golden_json_and_round_trip() {
    let cid = Cid([
        0x2c, 0x8a, 0x91, 0xe4, 0xf0, 0xb7, 0x3d, 0x62, 0xa5, 0x14, 0xc8, 0x90, 0xe7, 0xf1, 0xb3,
        0x2d, 0x48, 0xa6, 0xc9, 0x05, 0xe1, 0x72, 0xf4, 0xb8, 0xd3, 0x06, 0xa9, 0xe2, 0xc5, 0x17,
        0x4f, 0x80,
    ]);
    let node_id = NodeId([0x11; 32]);
    let sha = [0x9f; 32];
    let hlc = Hlc::new(0x0000_019b_1847_f680, 0);
    let hlc_next = Hlc::new(0x0000_019b_1848_0000, 3);
    let expected_hlc_hex = "0000019b1847f6800000";
    let expected_hlc_next_hex = "0000019b184800000003";
    let expected_cid_hex = "2c8a91e4f0b73d62a514c890e7f1b32d48a6c905e172f4b8d306a9e2c5174f80";
    let expected_node_hex = "11".repeat(32);
    let expected_sha_hex = "9f".repeat(32);

    let horizon = HorizonState {
        horizon_hlc: hlc,
        sealed_hlc: hlc_next,
        sealed_seq: 42,
    };
    let snap_meta = SnapshotMeta {
        horizon_hlc: hlc,
        snapshot_sha256: sha,
    };

    // 1. AuthorityStatusResponse golden-vector check.
    let status = AuthorityStatusResponse {
        protocol_version: AUTHORITY_PROTOCOL_VERSION,
        authority_id: "auth-prod-1".to_string(),
        horizon,
        latest_snapshot: Some(snap_meta),
        latest_relay_seq: 45,
        max_pruned_seq: 40,
        kv_revision: 12,
        max_clock_skew_ms: Some(30_000),
    };
    let status_json = serde_json::to_string(&status).expect("serialize status");
    assert_eq!(
        status_json,
        format!(
            r#"{{"protocol_version":1,"authority_id":"auth-prod-1","horizon":{{"horizon_hlc":"{expected_hlc_hex}","sealed_hlc":"{expected_hlc_next_hex}","sealed_seq":42}},"latest_snapshot":{{"horizon_hlc":"{expected_hlc_hex}","snapshot_sha256":"{expected_sha_hex}"}},"latest_relay_seq":45,"max_pruned_seq":40,"kv_revision":12,"max_clock_skew_ms":30000}}"#
        )
    );
    assert_eq!(
        serde_json::from_str::<AuthorityStatusResponse>(&status_json).expect("round-trip status"),
        status
    );

    // 2. RelayBlockEnvelope, RelayPushRequest/Response, RelayPullResponse.
    let block = EventBlock::new(
        Vec::new(),
        BTreeMap::from([(
            Id::raw("notes", "n1"),
            DocOp::Upsert(BTreeMap::from([(
                "body".to_string(),
                Value::Text("hello".to_string()),
            )])),
        )]),
        hlc_next,
        node_id,
    )
    .expect("block");
    let env_push = RelayBlockEnvelope::from_event_block(&block).expect("envelope");
    assert_eq!(env_push.decode_event_block().expect("decode"), block);
    let push_req = RelayPushRequest {
        node_id,
        blocks: vec![env_push.clone()],
    };
    let push_req_json = serde_json::to_string(&push_req).expect("serialize push req");
    assert!(!push_req_json.contains("relay_seq"));
    assert!(push_req_json.contains(&expected_node_hex));
    assert!(push_req_json.contains(expected_hlc_next_hex));
    assert_eq!(
        serde_json::from_str::<RelayPushRequest>(&push_req_json).expect("round-trip push req"),
        push_req
    );

    let push_resp = RelayPushResponse {
        accepted_count: 1,
        duplicate_count: 0,
        latest_relay_seq: 46,
        horizon_hlc: hlc,
    };
    let push_resp_json = serde_json::to_string(&push_resp).expect("serialize push resp");
    assert_eq!(
        push_resp_json,
        format!(
            r#"{{"accepted_count":1,"duplicate_count":0,"latest_relay_seq":46,"horizon_hlc":"{expected_hlc_hex}"}}"#
        )
    );
    assert_eq!(
        serde_json::from_str::<RelayPushResponse>(&push_resp_json).expect("round-trip push resp"),
        push_resp
    );

    let env_pull = RelayBlockEnvelope {
        relay_seq: Some(46),
        cid,
        hlc_ts: hlc_next,
        payload: vec![1, 0, 0, 0, 1], // "AQAAAAE="
    };
    let pull_resp = RelayPullResponse {
        blocks: vec![env_pull],
        next_seq: 46,
        latest_relay_seq: 46,
        max_pruned_seq: 40,
        has_more: false,
    };
    let pull_json = serde_json::to_string(&pull_resp).expect("serialize pull");
    assert_eq!(
        pull_json,
        format!(
            r#"{{"blocks":[{{"relay_seq":46,"cid":"{expected_cid_hex}","hlc_ts":"{expected_hlc_next_hex}","payload":"AQAAAAE="}}],"next_seq":46,"latest_relay_seq":46,"max_pruned_seq":40,"has_more":false}}"#
        )
    );
    assert_eq!(
        serde_json::from_str::<RelayPullResponse>(&pull_json).expect("round-trip pull"),
        pull_resp
    );

    // 3. SnapshotUploadRequest & SnapshotResponse.
    let snap_up = SnapshotUploadRequest {
        snapshot: vec![1, 0, 0, 0, 1],
    };
    let snap_up_json = serde_json::to_string(&snap_up).expect("serialize snap upload");
    assert_eq!(snap_up_json, r#"{"snapshot":"AQAAAAE="}"#);
    assert_eq!(
        serde_json::from_str::<SnapshotUploadRequest>(&snap_up_json).expect("round-trip snap up"),
        snap_up
    );

    let snap_resp = SnapshotResponse {
        horizon_hlc: hlc,
        snapshot_sha256: sha,
        snapshot: vec![1, 0, 0, 0, 1],
    };
    let snap_resp_json = serde_json::to_string(&snap_resp).expect("serialize snap resp");
    assert_eq!(
        snap_resp_json,
        format!(
            r#"{{"horizon_hlc":"{expected_hlc_hex}","snapshot_sha256":"{expected_sha_hex}","snapshot":"AQAAAAE="}}"#
        )
    );
    assert_eq!(
        serde_json::from_str::<SnapshotResponse>(&snap_resp_json).expect("round-trip snap resp"),
        snap_resp
    );

    // 4. JoinNodeRequest/Response & ConsensusAckRequest/Response.
    let join_req = JoinNodeRequest {
        protocol_version: AUTHORITY_PROTOCOL_VERSION,
        horizon_hlc: hlc,
        snapshot_sha256: Some(sha),
        pushed_hlc: hlc_next,
        pulled_seq: 45,
    };
    let join_req_json = serde_json::to_string(&join_req).expect("serialize join req");
    assert_eq!(
        serde_json::from_str::<JoinNodeRequest>(&join_req_json).expect("round-trip join req"),
        join_req
    );

    let join_resp = JoinNodeResponse {
        authority_id: "auth-prod-1".to_string(),
        node_id,
        horizon,
        latest_snapshot: Some(snap_meta),
        kv_revision: 12,
        latest_relay_seq: 46,
        max_pruned_seq: 40,
    };
    let join_resp_json = serde_json::to_string(&join_resp).expect("serialize join resp");
    assert_eq!(
        serde_json::from_str::<JoinNodeResponse>(&join_resp_json).expect("round-trip join resp"),
        join_resp
    );

    let ack_req = ConsensusAckRequest {
        node_id,
        pushed_hlc: hlc_next,
        pulled_seq: 46,
    };
    let ack_req_json = serde_json::to_string(&ack_req).expect("serialize ack req");
    assert_eq!(
        serde_json::from_str::<ConsensusAckRequest>(&ack_req_json).expect("round-trip ack req"),
        ack_req
    );

    let ack_resp = ConsensusAckResponse {
        horizon,
        kv_revision: 13,
        needs_snapshot_hlc: Some(hlc),
    };
    let ack_resp_json = serde_json::to_string(&ack_resp).expect("serialize ack resp");
    assert!(ack_resp_json.contains(expected_hlc_hex));
    assert_eq!(
        serde_json::from_str::<ConsensusAckResponse>(&ack_resp_json).expect("round-trip ack resp"),
        ack_resp
    );

    let ack_resp_no_snap = ConsensusAckResponse {
        horizon,
        kv_revision: 13,
        needs_snapshot_hlc: None,
    };
    let ack_resp_no_snap_json = serde_json::to_string(&ack_resp_no_snap).expect("ack no snap");
    assert!(!ack_resp_no_snap_json.contains("needs_snapshot_hlc"));

    // 5. ConsensusKvListResponse & ConsensusKvPutRequest.
    let kv_list = ConsensusKvListResponse {
        kv_revision: 13,
        records: vec![
            AuthorityRecord::live(AUTHORITY_HORIZON_KEY, 13, r#"{"horizon_hlc":"0000019b1847f6800000","sealed_hlc":"0000019b184800000003","sealed_seq":42}"#).expect("live rec"),
            AuthorityRecord::tombstone("app/old", 11).expect("tombstone rec"),
        ],
    };
    let kv_list_json = serde_json::to_string(&kv_list).expect("serialize kv list");
    assert_eq!(
        serde_json::from_str::<ConsensusKvListResponse>(&kv_list_json).expect("round-trip kv list"),
        kv_list
    );

    let kv_put = ConsensusKvPutRequest {
        expected_version: 0,
        value: r#"{"enabled":true}"#.to_string(),
    };
    let kv_put_json = serde_json::to_string(&kv_put).expect("serialize kv put");
    assert_eq!(
        serde_json::from_str::<ConsensusKvPutRequest>(&kv_put_json).expect("round-trip kv put"),
        kv_put
    );

    // 6. AuthorityApiError golden envelope.
    let api_err = AuthorityApiError::stale_write_rejected(
        "one or more EventBlocks are at or behind the Stability Horizon",
        hlc,
        Some(vec![cid]),
    );
    assert_eq!(api_err.http_status(), 409);
    let err_json = serde_json::to_string(&api_err).expect("serialize error");
    assert_eq!(
        err_json,
        format!(
            r#"{{"error":{{"code":"stale_write_rejected","message":"one or more EventBlocks are at or behind the Stability Horizon","horizon_hlc":"{expected_hlc_hex}","stale_cids":["{expected_cid_hex}"]}}}}"#
        )
    );
    assert_eq!(
        serde_json::from_str::<AuthorityApiError>(&err_json).expect("round-trip error"),
        api_err
    );
}

#[test]
fn snapshot_block_binary_wire_round_trip_sha256_and_malformed_rejection() {
    use loam_core::LwwStamp;

    let n1 = NodeId([0x11; 32]);
    let n2 = NodeId([0x22; 32]);
    let s1 = LwwStamp::new(Hlc::new(100, 0), n1);
    let s2 = LwwStamp::new(Hlc::new(200, 1), n2);
    let s_tomb = LwwStamp::new(Hlc::new(250, 0), n2);

    let nested_map = SnapshotMapEntry {
        scalar: Some(SnapshotField {
            stamp: s1,
            is_stable: true,
            value: Value::Text("shadowed".to_string()),
        }),
        tombstone: None,
        map_stamp: Some(SnapshotStamp {
            stamp: s2,
            is_stable: true,
        }),
        entries: BTreeMap::from([(
            MapKey::from("theme"),
            SnapshotMapEntry {
                scalar: Some(SnapshotField {
                    stamp: s2,
                    is_stable: true,
                    value: Value::Text("dark".to_string()),
                }),
                tombstone: Some(SnapshotStamp {
                    stamp: s1,
                    is_stable: true,
                }),
                map_stamp: None,
                entries: BTreeMap::new(),
            },
        )]),
    };

    let snap = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(300, 0),
        frontier: vec![Cid([0x01; 32]), Cid([0x02; 32])],
        boundary_anchors: vec![Cid([0x0A; 32])],
        collections: vec![
            SnapshotCollection {
                collection: "items".to_string(),
                documents: vec![
                    SnapshotDocument {
                        doc_id: "d1".to_string(),
                        fields: BTreeMap::from([(
                            "title".to_string(),
                            SnapshotField {
                                stamp: s1,
                                is_stable: true,
                                value: Value::Text("Hello".to_string()),
                            },
                        )]),
                        map_fields: BTreeMap::from([("prefs".to_string(), nested_map)]),
                        tombstone: None,
                    },
                    SnapshotDocument {
                        doc_id: "d2".to_string(),
                        fields: BTreeMap::from([(
                            "title".to_string(),
                            SnapshotField {
                                stamp: s1,
                                is_stable: true,
                                value: Value::Text("Gone".to_string()),
                            },
                        )]),
                        map_fields: BTreeMap::new(),
                        tombstone: Some(SnapshotStamp {
                            stamp: s_tomb,
                            is_stable: true,
                        }),
                    },
                ],
            },
            SnapshotCollection {
                collection: "notes".to_string(),
                documents: Vec::new(),
            },
        ],
    };

    let bytes = encode_snapshot_block(&snap).expect("encode snapshot");
    let decoded = decode_snapshot_block(&bytes).expect("decode snapshot");
    assert_eq!(decoded, snap);

    // Deterministic SHA-256 matching SnapshotResponse/SnapshotUploadRequest round-trip.
    let sha1 = snap.sha256().expect("sha1");
    let sha2 = decoded.sha256().expect("sha2");
    assert_eq!(sha1, sha2);

    let up_req = SnapshotUploadRequest {
        snapshot: bytes.clone(),
    };
    let up_json = serde_json::to_string(&up_req).expect("ser up");
    assert_eq!(
        serde_json::from_str::<SnapshotUploadRequest>(&up_json).expect("de up"),
        up_req
    );
    let dl_resp = SnapshotResponse {
        horizon_hlc: snap.horizon_hlc,
        snapshot_sha256: sha1,
        snapshot: bytes.clone(),
    };
    let dl_json = serde_json::to_string(&dl_resp).expect("ser dl");
    assert_eq!(
        serde_json::from_str::<SnapshotResponse>(&dl_json).expect("de dl"),
        dl_resp
    );

    // Reject wrong version, zero horizon, unsorted frontier, trailing bytes, and oversized count OOM.
    let mut bad_ver = bytes.clone();
    bad_ver[0] = 99;
    assert!(matches!(
        decode_snapshot_block(&bad_ver),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut zero_hlc = snap.clone();
    zero_hlc.horizon_hlc = Hlc::ZERO;
    assert!(matches!(
        encode_snapshot_block(&zero_hlc),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut unsorted_frontier = snap.clone();
    unsorted_frontier.frontier = vec![Cid([0x02; 32]), Cid([0x01; 32])];
    assert!(matches!(
        encode_snapshot_block(&unsorted_frontier),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Reject post-horizon stamps and unstable (`is_stable = false`) stamps on both encode and decode.
    let mut post_horizon_snap = snap.clone();
    post_horizon_snap.collections[0].documents[0]
        .fields
        .get_mut("title")
        .unwrap()
        .stamp = LwwStamp::new(Hlc::new(301, 0), n1);
    assert!(matches!(
        encode_snapshot_block(&post_horizon_snap),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut unstable_snap = snap;
    unstable_snap.collections[0].documents[0]
        .fields
        .get_mut("title")
        .unwrap()
        .is_stable = false;
    assert!(matches!(
        encode_snapshot_block(&unstable_snap),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Craft binary frame with is_stable = 0 and post-horizon timestamp by flipping bytes in `bytes`.
    let mut bad_stable_wire = bytes.clone();
    // Locate the first `is_stable` byte after `"title"` inside the encoded frame (value `1` before Value::Text tag).
    let title_pos = bad_stable_wire
        .windows(5)
        .position(|w| w == b"title")
        .expect("title in wire");
    // Layout after `"title"`: hlc (10) + node_id (32) + is_stable (1)
    let stable_offset = title_pos + 5 + 10 + 32;
    assert_eq!(bad_stable_wire[stable_offset], 1);
    bad_stable_wire[stable_offset] = 0;
    assert!(matches!(
        decode_snapshot_block(&bad_stable_wire),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut post_hlc_wire = bytes.clone();
    let hlc_offset = title_pos + 5;
    post_hlc_wire[hlc_offset..hlc_offset + 10].copy_from_slice(&Hlc::new(301, 0).to_bytes());
    assert!(matches!(
        decode_snapshot_block(&post_hlc_wire),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut trailing = bytes.clone();
    trailing.push(0xAA);
    assert!(matches!(
        decode_snapshot_block(&trailing),
        Err(CoreError::InvalidEncoding(_))
    ));

    assert!(matches!(
        decode_snapshot_block(&bytes[..bytes.len() - 1]),
        Err(CoreError::InvalidEncoding(_))
    ));

    let mut oom_frame = vec![SNAPSHOT_WIRE_VERSION];
    oom_frame.extend_from_slice(&Hlc::new(100, 0).to_bytes());
    oom_frame.extend_from_slice(&0u32.to_be_bytes());
    oom_frame.extend_from_slice(&0u32.to_be_bytes());
    oom_frame.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        decode_snapshot_block(&oom_frame),
        Err(CoreError::InvalidEncoding(_))
    ));
}

#[test]
fn clock_bounds_canonical_floats_unsorted_wire_keys_and_authority_invariants() {
    // 1. Hlc::observe_bounded & ManualClock::advance_ms saturation.
    let mut hlc = Hlc::new(1_000, 0);
    hlc.observe_bounded(Hlc::new(1_500, 0), 1_000, 500)
        .expect("within drift");
    assert_eq!(hlc.physical_ms, 1_500);
    assert!(matches!(
        hlc.observe_bounded(Hlc::new(1_501, 0), 1_000, 500),
        Err(CoreError::InvalidHlc(_))
    ));
    let clock = ManualClock::new(u64::MAX - 5);
    clock.advance_ms(100);
    assert_eq!(clock.now_ms(), u64::MAX);

    // 2. Non-canonical f64 (-0.0 bits) in EventBlock ops rejected on decode.
    let real_block = EventBlock::new(
        vec![],
        BTreeMap::from([(
            Id::raw("metrics", "m1"),
            DocOp::Upsert(BTreeMap::from([("v".into(), Value::Real(1.25))])),
        )]),
        Hlc::new(100, 0),
        NodeId([0x01; 32]),
    )
    .expect("block");
    let mut bad_real_wire = encode_event_block(&real_block).expect("encode");
    let canonical_bits = 1.25_f64.to_be_bytes();
    let pos = bad_real_wire
        .windows(8)
        .position(|w| w == canonical_bits)
        .expect("f64 bytes");
    bad_real_wire[pos..pos + 8].copy_from_slice(&(-0.0_f64).to_bits().to_be_bytes());
    assert!(matches!(
        decode_event_block(&bad_real_wire),
        Err(CoreError::InvalidEncoding(_))
    ));

    // 3. Duplicate parent CIDs on wire rejected on decode.
    let dup_parent = Cid([0x55; 32]);
    let one_parent_block = EventBlock::new(
        vec![dup_parent],
        BTreeMap::from([(Id::raw("metrics", "m2"), DocOp::DeleteDoc)]),
        Hlc::new(101, 0),
        NodeId([0x01; 32]),
    )
    .expect("parented");
    let valid_wire = encode_event_block(&one_parent_block).expect("encode");
    let dup_wire_pos = valid_wire
        .windows(32)
        .rposition(|w| w == dup_parent.0)
        .expect("parent bytes");
    let count_offset = dup_wire_pos - 4;
    let mut dup_wire = valid_wire[..dup_wire_pos + 32].to_vec();
    dup_wire[count_offset..count_offset + 4].copy_from_slice(&2u32.to_be_bytes());
    dup_wire.extend_from_slice(&dup_parent.0);
    dup_wire.extend_from_slice(&valid_wire[dup_wire_pos + 32..]);
    assert!(matches!(
        decode_event_block(&dup_wire),
        Err(CoreError::InvalidEncoding(_))
    ));

    // 4. AuthorityRecord::tombstone rejects empty key & HorizonState rejects sealed < horizon.
    assert!(AuthorityRecord::tombstone("", 1).is_err());
    assert!(
        serde_json::from_str::<HorizonState>(
            r#"{"horizon_hlc":"0000000000000000000a","sealed_hlc":"00000000000000000005","sealed_seq":1}"#
        )
        .is_err()
    );

    // 5. Empty SnapshotDocument and empty SnapshotMapEntry rejected on encode/validate.
    let empty_doc_snap = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(10, 0),
        frontier: vec![],
        boundary_anchors: vec![],
        collections: vec![SnapshotCollection {
            collection: "c".into(),
            documents: vec![SnapshotDocument {
                doc_id: "d".into(),
                fields: BTreeMap::new(),
                map_fields: BTreeMap::new(),
                tombstone: None,
            }],
        }],
    };
    assert!(empty_doc_snap.validate().is_err());

    let empty_entry_snap = SnapshotBlock {
        version: SNAPSHOT_WIRE_VERSION,
        horizon_hlc: Hlc::new(10, 0),
        frontier: vec![],
        boundary_anchors: vec![],
        collections: vec![SnapshotCollection {
            collection: "c".into(),
            documents: vec![SnapshotDocument {
                doc_id: "d".into(),
                fields: BTreeMap::new(),
                map_fields: BTreeMap::from([(
                    "m".into(),
                    SnapshotMapEntry {
                        scalar: None,
                        tombstone: None,
                        map_stamp: None,
                        entries: BTreeMap::new(),
                    },
                )]),
                tombstone: None,
            }],
        }],
    };
    assert!(empty_entry_snap.validate().is_err());
}
