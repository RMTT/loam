use std::sync::Arc;

use loam_authority::AuthorityService;
use loam_core::{
    AUTHORITY_PROTOCOL_VERSION, AUTHORITY_SNAPSHOT_KEY, Cid, ConsensusAckRequest, Hlc,
    JoinNodeRequest, ManualClock, NodeId, RelayBlockEnvelope, RelayPushRequest, SnapshotMeta,
    SnapshotUploadRequest,
};
use sha2::{Digest, Sha256};

fn env(cid_byte: u8, hlc: Hlc, payload: Vec<u8>) -> RelayBlockEnvelope {
    RelayBlockEnvelope {
        relay_seq: None,
        cid: Cid([cid_byte; 32]),
        hlc_ts: hlc,
        payload,
    }
}

#[test]
fn snapshot_upload_idempotency_conflict_not_found_and_gated_relay_pruning() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut svc = AuthorityService::new("auth-snap", None, clock);
    let n1 = NodeId([0x01; 32]);
    let n2 = NodeId([0x02; 32]);
    let n3 = NodeId([0x03; 32]);

    assert_eq!(
        svc.latest_snapshot()
            .expect_err("no snapshot yet")
            .error
            .code,
        "snapshot_not_found"
    );
    assert_eq!(
        svc.snapshot_by_hlc(Hlc::new(500, 0))
            .expect_err("missing hlc")
            .error
            .code,
        "snapshot_not_found"
    );

    svc.join_node(
        n1,
        &JoinNodeRequest {
            protocol_version: AUTHORITY_PROTOCOL_VERSION,
            horizon_hlc: Hlc::ZERO,
            snapshot_sha256: None,
            pushed_hlc: Hlc::ZERO,
            pulled_seq: 0,
        },
    )
    .expect("join n1");

    // Push seq 1 at hlc=600 (POST-horizon once horizon advances to 500) BEFORE seq 2 at hlc=500
    // (PRE-horizon). This simulates out-of-order push so a post-horizon block has relay_seq < sealed_seq!
    svc.push_blocks(&RelayPushRequest {
        node_id: n1,
        blocks: vec![
            env(0x01, Hlc::new(600, 0), b"post-horizon-early-seq".to_vec()),
            env(0x02, Hlc::new(500, 0), b"pre-horizon-later-seq".to_vec()),
        ],
    })
    .expect("push 2 blocks");

    // Advance horizon to 500 -> ack reports needs_snapshot_hlc = Some(500).
    let ack1 = svc
        .ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(500, 0),
            pulled_seq: 2,
        })
        .expect("ack 500");
    assert_eq!(ack1.horizon.horizon_hlc, Hlc::new(500, 0));
    assert_eq!(ack1.needs_snapshot_hlc, Some(Hlc::new(500, 0)));

    // Validation failures: zero horizon, future horizon, empty payload.
    assert_eq!(
        svc.upload_snapshot(
            Hlc::ZERO,
            &SnapshotUploadRequest {
                snapshot: b"snap".to_vec(),
            },
        )
        .expect_err("zero horizon")
        .error
        .code,
        "invalid_request"
    );
    assert_eq!(
        svc.upload_snapshot(
            Hlc::new(501, 0),
            &SnapshotUploadRequest {
                snapshot: b"snap".to_vec(),
            },
        )
        .expect_err("future horizon")
        .error
        .code,
        "invalid_request"
    );
    assert_eq!(
        svc.upload_snapshot(
            Hlc::new(500, 0),
            &SnapshotUploadRequest {
                snapshot: Vec::new(),
            },
        )
        .expect_err("empty snapshot")
        .error
        .code,
        "invalid_request"
    );

    // Upload snapshot for hlc=500 -> prunes ONLY seq 2 (hlc <= 500), preserving seq 1 (hlc=600)!
    let snap_bytes = b"opaque-snapshot-v1".to_vec();
    let expected_sha: [u8; 32] = Sha256::digest(&snap_bytes).into();
    let meta = svc
        .upload_snapshot(
            Hlc::new(500, 0),
            &SnapshotUploadRequest {
                snapshot: snap_bytes.clone(),
            },
        )
        .expect("upload snapshot");
    assert_eq!(meta.horizon_hlc, Hlc::new(500, 0));
    assert_eq!(meta.snapshot_sha256, expected_sha);

    // Idempotent re-upload succeeds without bumping kv_revision; conflicting bytes return 409.
    let rev_after_upload = svc.status().kv_revision;
    let idem = svc
        .upload_snapshot(
            Hlc::new(500, 0),
            &SnapshotUploadRequest {
                snapshot: snap_bytes.clone(),
            },
        )
        .expect("idempotent re-upload");
    assert_eq!(idem, meta);
    assert_eq!(svc.status().kv_revision, rev_after_upload);

    let conflict = svc
        .upload_snapshot(
            Hlc::new(500, 0),
            &SnapshotUploadRequest {
                snapshot: b"different-bytes".to_vec(),
            },
        )
        .expect_err("snapshot_conflict");
    assert_eq!(conflict.error.code, "snapshot_conflict");
    assert_eq!(conflict.http_status(), 409);

    // `max_pruned_seq` updated to 2, seq 1 (hlc=600) survived pruning, and `_loam/snapshot` is in KV.
    assert_eq!(svc.status().max_pruned_seq, 2);
    let pulled = svc.pull_blocks(0, 10).expect("pull surviving");
    assert_eq!(pulled.blocks.len(), 1);
    assert_eq!(pulled.blocks[0].relay_seq, Some(1));
    assert_eq!(pulled.next_seq, 2);
    assert_eq!(pulled.max_pruned_seq, 2);

    let kv_snap = svc
        .get_kv(AUTHORITY_SNAPSHOT_KEY)
        .expect("kv _loam/snapshot");
    let parsed_meta: SnapshotMeta =
        serde_json::from_str(kv_snap.value.as_deref().unwrap()).expect("parse meta");
    assert_eq!(parsed_meta, meta);

    // `needs_snapshot_hlc` is cleared on subsequent acks.
    let ack_cleared = svc
        .ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(500, 0),
            pulled_seq: 2,
        })
        .expect("ack cleared");
    assert_eq!(ack_cleared.needs_snapshot_hlc, None);

    // `latest_snapshot` and `snapshot_by_hlc` return matching payload and sha256.
    let latest = svc.latest_snapshot().expect("latest");
    assert_eq!(latest.horizon_hlc, Hlc::new(500, 0));
    assert_eq!(latest.snapshot_sha256, expected_sha);
    assert_eq!(latest.snapshot, snap_bytes);
    assert_eq!(svc.snapshot_by_hlc(Hlc::new(500, 0)).unwrap(), latest);

    // Joining without or with a stale `snapshot_sha256` fails with 409 join_state_mismatch.
    let missing_sha = svc
        .join_node(
            n2,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::new(500, 0),
                snapshot_sha256: None,
                pushed_hlc: Hlc::new(500, 0),
                pulled_seq: 2,
            },
        )
        .expect_err("missing snapshot_sha256");
    assert_eq!(missing_sha.error.code, "join_state_mismatch");

    let wrong_sha = svc
        .join_node(
            n2,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::new(500, 0),
                snapshot_sha256: Some([0xFF; 32]),
                pushed_hlc: Hlc::new(500, 0),
                pulled_seq: 2,
            },
        )
        .expect_err("stale snapshot_sha256");
    assert_eq!(wrong_sha.error.code, "join_state_mismatch");

    // Joining with exact `snapshot_sha256` and `pulled_seq >= max_pruned_seq` succeeds.
    svc.join_node(
        n3,
        &JoinNodeRequest {
            protocol_version: AUTHORITY_PROTOCOL_VERSION,
            horizon_hlc: Hlc::new(500, 0),
            snapshot_sha256: Some(expected_sha),
            pushed_hlc: Hlc::new(500, 0),
            pulled_seq: pulled.next_seq,
        },
    )
    .expect("valid cold-start join");

    // Uploading a snapshot for a non-milestone horizon (e.g., 450 when only 500 was committed)
    // is rejected with 400 invalid_request, and size/retention caps are enforced.
    let bad_milestone = svc
        .upload_snapshot(
            Hlc::new(450, 0),
            &SnapshotUploadRequest {
                snapshot: b"non-milestone".to_vec(),
            },
        )
        .expect_err("non-milestone snapshot horizon must fail");
    assert_eq!(bad_milestone.error.code, "invalid_request");

    let mut capped = AuthorityService::new("auth-cap", None, Arc::new(ManualClock::new(100)))
        .with_max_snapshot_bytes(4);
    let cap_n = NodeId([0x09; 32]);
    capped
        .join_node(
            cap_n,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::ZERO,
                snapshot_sha256: None,
                pushed_hlc: Hlc::new(100, 0),
                pulled_seq: 0,
            },
        )
        .expect("cap join");
    capped
        .ack(&ConsensusAckRequest {
            node_id: cap_n,
            pushed_hlc: Hlc::new(100, 0),
            pulled_seq: 0,
        })
        .expect("cap ack");
    let too_big = capped
        .upload_snapshot(
            Hlc::new(100, 0),
            &SnapshotUploadRequest {
                snapshot: vec![1, 2, 3, 4, 5],
            },
        )
        .expect_err("oversized snapshot must fail");
    assert_eq!(too_big.error.code, "payload_too_large");
}
