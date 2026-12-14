use std::sync::Arc;

use loam_authority::AuthorityService;
use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, Cid, ConsensusAckRequest,
    ConsensusKvPutRequest, Hlc, JoinNodeRequest, ManualClock, NodeId, RelayBlockEnvelope,
    RelayPushRequest,
};

fn env(cid_byte: u8, hlc: Hlc, payload: Vec<u8>) -> RelayBlockEnvelope {
    RelayBlockEnvelope {
        relay_seq: None,
        cid: Cid([cid_byte; 32]),
        hlc_ts: hlc,
        payload,
    }
}

fn join_req(horizon_hlc: Hlc, pushed_hlc: Hlc, pulled_seq: u64) -> JoinNodeRequest {
    JoinNodeRequest {
        protocol_version: AUTHORITY_PROTOCOL_VERSION,
        horizon_hlc,
        snapshot_sha256: None,
        pushed_hlc,
        pulled_seq,
    }
}

#[test]
fn blind_relay_dedup_cid_conflict_stale_skew_and_incremental_pull() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut svc = AuthorityService::new("auth-relay", Some(200), Arc::clone(&clock) as _)
        .with_max_batch_blocks(2)
        .with_max_batch_bytes(32);
    let n1 = NodeId([0x01; 32]);
    let n2 = NodeId([0x02; 32]);
    svc.join_node(n1, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n1");
    svc.join_node(n2, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n2");

    // Payload / block count caps return 413 payload_too_large atomically.
    let too_many = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![
                env(1, Hlc::new(100, 0), vec![1]),
                env(2, Hlc::new(101, 0), vec![2]),
                env(3, Hlc::new(102, 0), vec![3]),
            ],
        })
        .expect_err("exceeds max_batch_blocks");
    assert_eq!(too_many.error.code, "payload_too_large");
    assert_eq!(too_many.http_status(), 413);

    let too_big = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![env(1, Hlc::new(100, 0), vec![7; 33])],
        })
        .expect_err("exceeds max_batch_bytes");
    assert_eq!(too_big.error.code, "payload_too_large");

    // Clock skew guard rejects physical_ms > now + max_clock_skew_ms with 400.
    let skew = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![env(1, Hlc::new(1_201, 0), vec![1, 2])],
        })
        .expect_err("skew too large");
    assert_eq!(skew.error.code, "clock_skew_too_large");
    assert_eq!(skew.http_status(), 400);
    assert_eq!(skew.error.max_clock_skew_ms, Some(200));
    assert_eq!(skew.error.server_time_ms, Some(1_000));

    // Push two valid opaque blocks.
    let p1 = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![
                env(0x10, Hlc::new(500, 0), b"opaque-a".to_vec()),
                env(0x20, Hlc::new(600, 0), b"opaque-b".to_vec()),
            ],
        })
        .expect("push 1");
    assert_eq!(p1.accepted_count, 2);
    assert_eq!(p1.duplicate_count, 0);
    assert_eq!(p1.latest_relay_seq, 2);

    // Idempotent duplicate push succeeds with duplicate_count = 1 and no new seq.
    let dup = svc
        .push_blocks(&RelayPushRequest {
            node_id: n2,
            blocks: vec![env(0x10, Hlc::new(500, 0), b"opaque-a".to_vec())],
        })
        .expect("idempotent duplicate");
    assert_eq!(dup.accepted_count, 0);
    assert_eq!(dup.duplicate_count, 1);
    assert_eq!(dup.latest_relay_seq, 2);

    // Same Cid with differing payload or hlc_ts fails atomically with 409 cid_conflict.
    let conflict_payload = svc
        .push_blocks(&RelayPushRequest {
            node_id: n2,
            blocks: vec![
                env(0x30, Hlc::new(700, 0), b"valid".to_vec()),
                env(0x10, Hlc::new(500, 0), b"tampered".to_vec()),
            ],
        })
        .expect_err("cid conflict");
    assert_eq!(conflict_payload.error.code, "cid_conflict");
    assert_eq!(conflict_payload.http_status(), 409);
    assert_eq!(
        conflict_payload.error.conflicting_cids,
        Some(vec![Cid([0x10; 32])])
    );
    assert_eq!(
        svc.status().latest_relay_seq,
        2,
        "failed batch must not partially store 0x30"
    );

    let conflict_hlc = svc
        .push_blocks(&RelayPushRequest {
            node_id: n2,
            blocks: vec![env(0x10, Hlc::new(501, 0), b"opaque-a".to_vec())],
        })
        .expect_err("hlc mismatch for same cid");
    assert_eq!(conflict_hlc.error.code, "cid_conflict");

    // Incremental pull pagination (`limit = 1`).
    let page1 = svc.pull_blocks(0, 1).expect("pull page 1");
    assert_eq!(page1.blocks.len(), 1);
    assert_eq!(page1.blocks[0].relay_seq, Some(1));
    assert_eq!(page1.next_seq, 1);
    assert!(page1.has_more);

    let page2 = svc.pull_blocks(page1.next_seq, 1).expect("pull page 2");
    assert_eq!(page2.blocks.len(), 1);
    assert_eq!(page2.blocks[0].relay_seq, Some(2));
    assert_eq!(page2.next_seq, 2);
    assert!(!page2.has_more);

    // Advance horizon to 600 via two-stage barrier.
    svc.ack(&ConsensusAckRequest {
        node_id: n1,
        pushed_hlc: Hlc::new(600, 0),
        pulled_seq: 2,
    })
    .expect("n1 ack");
    let ack2 = svc
        .ack(&ConsensusAckRequest {
            node_id: n2,
            pushed_hlc: Hlc::new(600, 0),
            pulled_seq: 2,
        })
        .expect("n2 ack");
    assert_eq!(ack2.horizon.horizon_hlc, Hlc::new(600, 0));

    // Pushing a block with hlc_ts <= horizon_hlc fails atomically with 409 stale_write_rejected.
    let stale = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![
                env(0x40, Hlc::new(800, 0), b"fresh".to_vec()),
                env(0x41, Hlc::new(600, 0), b"at-horizon".to_vec()),
            ],
        })
        .expect_err("stale write rejected");
    assert_eq!(stale.error.code, "stale_write_rejected");
    assert_eq!(stale.http_status(), 409);
    assert_eq!(stale.error.stale_cids, Some(vec![Cid([0x41; 32])]));
    assert_eq!(svc.status().latest_relay_seq, 2);
}

#[test]
fn join_validation_two_stage_barrier_race_safety_and_eviction_unblocking() {
    let clock = Arc::new(ManualClock::new(2_000));
    let mut svc = AuthorityService::new("auth-barrier", None, clock);
    let n1 = NodeId([0x01; 32]);
    let n2 = NodeId([0x02; 32]);
    let n3 = NodeId([0x03; 32]);

    // Wrong protocol_version returns 400 invalid_request.
    let bad_proto = svc
        .join_node(
            n1,
            &JoinNodeRequest {
                protocol_version: 99,
                horizon_hlc: Hlc::ZERO,
                snapshot_sha256: None,
                pushed_hlc: Hlc::ZERO,
                pulled_seq: 0,
            },
        )
        .expect_err("bad protocol");
    assert_eq!(bad_proto.error.code, "invalid_request");

    svc.join_node(n1, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n1");
    svc.join_node(n2, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n2");

    // n1 pushes block at seq 1 (hlc 500).
    svc.push_blocks(&RelayPushRequest {
        node_id: n1,
        blocks: vec![env(0x01, Hlc::new(500, 0), b"b1".to_vec())],
    })
    .expect("push b1");

    // n1 acks (500, pulled_seq = 1). n2 acks an offline write at (600, pulled_seq = 0) BEFORE
    // pulling seq 1! Stage 1 seals sealed_hlc = 500, sealed_seq = 1, while horizon_hlc stays 0.
    let a1 = svc
        .ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(500, 0),
            pulled_seq: 1,
        })
        .expect("n1 ack");
    assert_eq!(a1.horizon.horizon_hlc, Hlc::ZERO);

    let a2 = svc
        .ack(&ConsensusAckRequest {
            node_id: n2,
            pushed_hlc: Hlc::new(600, 0),
            pulled_seq: 0,
        })
        .expect("n2 ack before pulling seq 1");
    assert_eq!(a2.horizon.horizon_hlc, Hlc::ZERO);
    assert_eq!(a2.horizon.sealed_hlc, Hlc::new(500, 0));
    assert_eq!(a2.horizon.sealed_seq, 1);

    // Meanwhile n2 pushes b2 (seq = 2, hlc = 600).
    svc.push_blocks(&RelayPushRequest {
        node_id: n2,
        blocks: vec![env(0x02, Hlc::new(600, 0), b"b2".to_vec())],
    })
    .expect("push b2");

    // n2 pulls seq 1 & 2 and acks (600, pulled_seq = 2). Stage 2 advances horizon_hlc to 500
    // (NOT 600, because n1 has pulled_seq = 1 < sealed_seq = 2!).
    let a2_pulled = svc
        .ack(&ConsensusAckRequest {
            node_id: n2,
            pushed_hlc: Hlc::new(600, 0),
            pulled_seq: 2,
        })
        .expect("n2 pulled");
    assert_eq!(a2_pulled.horizon.horizon_hlc, Hlc::new(500, 0));
    assert_eq!(a2_pulled.horizon.sealed_hlc, Hlc::new(500, 0));

    // Now n1 acks (600, pulled_seq = 1): Stage 1 seals 600 at sealed_seq = 2, still held back
    // until n1 pulls seq 2.
    let a1_before_pull = svc
        .ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(600, 0),
            pulled_seq: 1,
        })
        .expect("n1 before pull 2");
    assert_eq!(a1_before_pull.horizon.horizon_hlc, Hlc::new(500, 0));
    assert_eq!(a1_before_pull.horizon.sealed_hlc, Hlc::new(600, 0));
    assert_eq!(a1_before_pull.horizon.sealed_seq, 2);

    // n3 with stale horizon_hlc = 0 is rejected from joining with 409 join_state_mismatch.
    let stale_join = svc
        .join_node(n3, &join_req(Hlc::ZERO, Hlc::new(600, 0), 2))
        .expect_err("stale horizon join");
    assert_eq!(stale_join.error.code, "join_state_mismatch");
    assert_eq!(stale_join.http_status(), 409);

    // n3 with pushed_hlc < horizon_hlc is rejected with 409 join_state_mismatch, and
    // pulled_seq > latest_relay_seq is rejected with 400 invalid_request.
    let stale_push_join = svc
        .join_node(n3, &join_req(Hlc::new(500, 0), Hlc::new(400, 0), 2))
        .expect_err("pushed_hlc < horizon_hlc join");
    assert_eq!(stale_push_join.error.code, "join_state_mismatch");

    let future_seq_join = svc
        .join_node(n3, &join_req(Hlc::new(500, 0), Hlc::new(600, 0), 99))
        .expect_err("pulled_seq > latest_relay_seq join");
    assert_eq!(future_seq_join.error.code, "invalid_request");
    assert_eq!(future_seq_join.http_status(), 400);

    // n3 with horizon_hlc = 500, pushed_hlc = 600, pulled_seq = 2 joins cleanly.
    let ok_join = svc
        .join_node(n3, &join_req(Hlc::new(500, 0), Hlc::new(600, 0), 2))
        .expect("valid join n3");
    assert_eq!(ok_join.horizon.horizon_hlc, Hlc::new(500, 0));

    // Evicting lagging n1 immediately unblocks the barrier so horizon advances to 600!
    let after_evict = svc.remove_node(n1).expect("remove n1");
    assert_eq!(after_evict.horizon_hlc, Hlc::new(600, 0));

    // Evicted n1 receives 409 node_evicted on push and ack.
    let evicted_push = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![env(0x99, Hlc::new(700, 0), b"late".to_vec())],
        })
        .expect_err("evicted push");
    assert_eq!(evicted_push.error.code, "node_evicted");

    let evicted_ack = svc
        .ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(700, 0),
            pulled_seq: 2,
        })
        .expect_err("evicted ack");
    assert_eq!(evicted_ack.error.code, "node_evicted");

    // Re-joining with current horizon state clears eviction.
    svc.join_node(n1, &join_req(Hlc::new(600, 0), Hlc::new(600, 0), 2))
        .expect("rejoin n1");
    svc.ack(&ConsensusAckRequest {
        node_id: n1,
        pushed_hlc: Hlc::new(600, 0),
        pulled_seq: 2,
    })
    .expect("ack after rejoin");
}

#[test]
fn consensus_kv_cas_tombstones_delta_sync_and_system_prefix_guard() {
    let clock = Arc::new(ManualClock::new(3_000));
    let mut svc = AuthorityService::new("auth-kv", None, clock);

    // `_loam/` prefix and invalid JSON are rejected.
    for bad_key in ["", "_loam/horizon", "_loam/custom"] {
        let err = svc
            .put_kv(
                bad_key,
                &ConsensusKvPutRequest {
                    expected_version: 0,
                    value: "true".to_string(),
                },
            )
            .expect_err("reserved or empty key");
        assert_eq!(err.error.code, "invalid_request");
        assert_eq!(err.http_status(), 400);
    }

    let bad_json = svc
        .put_kv(
            "app/cfg",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: "{invalid".to_string(),
            },
        )
        .expect_err("invalid json");
    assert_eq!(bad_json.error.code, "invalid_request");

    // Create with expected_version = 0, then CAS conflict check.
    let v_init = svc.status().kv_revision;
    let rec1 = svc
        .put_kv(
            "app/flags/dark",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: r#"{"enabled":true}"#.to_string(),
            },
        )
        .expect("create app/flags/dark");
    assert_eq!(rec1.version, v_init + 1);
    assert!(!rec1.deleted);

    let conflict = svc
        .put_kv(
            "app/flags/dark",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: r#"{"enabled":false}"#.to_string(),
            },
        )
        .expect_err("cas conflict");
    assert_eq!(conflict.error.code, "version_conflict");
    assert_eq!(conflict.http_status(), 409);
    assert_eq!(conflict.error.current_version, Some(rec1.version));

    // Create another key, update first key, delete second key -> global monotonic revision & tombstones.
    let rec2 = svc
        .put_kv(
            "app/flags/beta",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: "1".to_string(),
            },
        )
        .expect("create app/flags/beta");
    let rec1_v2 = svc
        .put_kv(
            "app/flags/dark",
            &ConsensusKvPutRequest {
                expected_version: rec1.version,
                value: r#"{"enabled":false}"#.to_string(),
            },
        )
        .expect("update dark");
    let del2 = svc
        .delete_kv("app/flags/beta", rec2.version)
        .expect("delete beta");
    assert!(del2.deleted);
    assert_eq!(del2.value, None);
    assert_eq!(del2.version, rec1_v2.version + 1);

    // Deleting an already-deleted key returns 404 kv_not_found.
    let del_again = svc
        .delete_kv("app/flags/beta", del2.version)
        .expect_err("delete tombstone");
    assert_eq!(del_again.error.code, "kv_not_found");
    assert_eq!(del_again.http_status(), 404);

    // `since_version` delta sync returns updates and tombstones strictly above that revision.
    let delta = svc.list_kv(Some("app/flags/"), Some(rec1.version));
    assert_eq!(delta.kv_revision, del2.version);
    assert_eq!(delta.records.len(), 2);
    assert!(
        delta
            .records
            .iter()
            .any(|r| r.key == "app/flags/beta" && r.deleted)
    );
    assert!(
        delta
            .records
            .iter()
            .any(|r| r.key == "app/flags/dark" && !r.deleted)
    );

    // System key `_loam/horizon` is readable via `get_kv` and `list_kv`.
    let horizon_rec = svc.get_kv(AUTHORITY_HORIZON_KEY).expect("get horizon");
    assert_eq!(horizon_rec.version, 1);
}

#[test]
fn clock_skew_on_join_ack_pre_seal_push_advances_sealed_seq_and_pull_bounds() {
    let clock = Arc::new(ManualClock::new(1_000));
    let dyn_clock: Arc<dyn loam_core::Clock> = Arc::clone(&clock) as Arc<dyn loam_core::Clock>;
    let mut svc = AuthorityService::new("auth-hardening", Some(100), dyn_clock);
    let n1 = NodeId([0x11; 32]);
    let n2 = NodeId([0x22; 32]);

    // Clock skew enforced on join_node & ack.
    let skew_join = svc
        .join_node(n1, &join_req(Hlc::ZERO, Hlc::new(1_200, 0), 0))
        .expect_err("skewed join must fail");
    assert_eq!(skew_join.error.code, "clock_skew_too_large");

    svc.join_node(n1, &join_req(Hlc::ZERO, Hlc::new(1_050, 0), 0))
        .expect("n1 join");
    svc.join_node(n2, &join_req(Hlc::ZERO, Hlc::new(1_050, 0), 0))
        .expect("n2 join");

    let skew_ack = svc
        .ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(1_200, 0),
            pulled_seq: 0,
        })
        .expect_err("skewed ack must fail");
    assert_eq!(skew_ack.error.code, "clock_skew_too_large");

    // n1 seals at 1_050 while n2 already acked 1_050 => sealed_hlc = 1_050, sealed_seq = 0.
    svc.ack(&ConsensusAckRequest {
        node_id: n1,
        pushed_hlc: Hlc::new(1_050, 0),
        pulled_seq: 0,
    })
    .expect("seal 1050");

    // Advance horizon cleanly to 1_050, then push one block so `latest_relay_seq = 1` before
    // sealing `sealed_hlc = 1_100` with `pulled_seq = 0 < sealed_seq = 1`.
    clock.set_ms(1_100);
    svc.push_blocks(&RelayPushRequest {
        node_id: n1,
        blocks: vec![env(0x99, Hlc::new(1_100, 0), vec![9, 9])],
    })
    .expect("relay seq 1");
    svc.ack(&ConsensusAckRequest {
        node_id: n2,
        pushed_hlc: Hlc::new(1_100, 0),
        pulled_seq: 0,
    })
    .expect("n2 advance");
    let sealed = svc
        .ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(1_100, 0),
            pulled_seq: 0,
        })
        .expect("n1 seal 1100");
    assert_eq!(sealed.horizon.horizon_hlc, Hlc::new(1_050, 0));
    assert_eq!(sealed.horizon.sealed_hlc, Hlc::new(1_100, 0));
    assert_eq!(sealed.horizon.sealed_seq, 1);

    // A block pushed with hlc_ts <= sealed_hlc (1_080 <= 1_100) while sealed_hlc > horizon_hlc
    // must advance sealed_seq to include that block before n1 & n2 can advance horizon_hlc.
    let pushed = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![env(0xAA, Hlc::new(1_080, 0), vec![1, 2, 3])],
        })
        .expect("pre-seal push");
    assert_eq!(svc.status().horizon.sealed_seq, pushed.latest_relay_seq);

    // pull_blocks rejects out-of-range after_seq > latest_relay_seq.
    let oob_pull = svc
        .pull_blocks(pushed.latest_relay_seq + 1, 10)
        .expect_err("after_seq > latest_relay_seq must fail");
    assert_eq!(oob_pull.error.code, "invalid_request");
    assert_eq!(oob_pull.http_status(), 400);
}
