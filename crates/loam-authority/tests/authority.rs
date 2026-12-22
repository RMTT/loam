use std::collections::BTreeMap;
use std::sync::Arc;

use loam_authority::AuthorityService;
use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, Cid, ConsensusAckRequest,
    ConsensusKvPutRequest, CoreError, DocOp, EncryptedRelayBlock, EncryptionContext, EventBlock,
    Hlc, Id, JoinNodeRequest, ManualClock, MapKey, NodeId, PayloadCipher, RelayPullRequest,
    RelayPushRequest, SyncFilter, Value,
};
use sha2::{Digest, Sha256};

struct TestCipher;

impl PayloadCipher for TestCipher {
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let mut h = Sha256::new();
        h.update(ctx.block_nonce);
        h.update(ctx.doc_index.to_be_bytes());
        h.update(ctx.domain_tag.to_be_bytes());
        h.update(aad);
        let tag: [u8; 32] = h.finalize().into();
        let mut out: Vec<u8> = plaintext.iter().map(|b| b ^ 0xA5).collect();
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_doc(
        &self,
        _ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(ciphertext[..ciphertext.len() - 32]
            .iter()
            .map(|b| b ^ 0xA5)
            .collect())
    }

    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError> {
        let mut h = Sha256::new();
        h.update(collection.as_bytes());
        h.update(scope.unwrap_or("").as_bytes());
        h.update(doc_id.as_bytes());
        h.update(field_name.as_bytes());
        for seg in path {
            h.update(format!("{seg:?}").as_bytes());
        }
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        Ok(out)
    }
}

fn make_block(
    parents: Vec<Cid>,
    doc: &str,
    title: &str,
    hlc: Hlc,
    node_id: NodeId,
    nonce: u8,
) -> EncryptedRelayBlock {
    let id = Id::raw("tasks", doc);
    let block = EventBlock::new_scoped(
        parents,
        BTreeMap::from([(
            id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text(title.to_string())),
            ])),
        )]),
        BTreeMap::from([(id, "proj:A".to_string())]),
        hlc,
        node_id,
    )
    .expect("event block");
    EncryptedRelayBlock::from_event_block(&block, [nonce; 16], &TestCipher).expect("encrypt")
}

fn join_req(horizon_hlc: Hlc, pushed_hlc: Hlc, pulled_seq: u64) -> JoinNodeRequest {
    JoinNodeRequest {
        protocol_version: AUTHORITY_PROTOCOL_VERSION,
        horizon_hlc,
        pushed_hlc,
        pulled_seq,
    }
}

#[test]
fn relay_dedup_cid_conflict_stale_skew_and_incremental_pull() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut svc = AuthorityService::new("auth-relay", Some(200), Arc::clone(&clock) as _)
        .with_max_batch_blocks(2)
        .with_max_batch_bytes(4_096);
    let n1 = NodeId([0x01; 32]);
    let n2 = NodeId([0x02; 32]);
    svc.join_node(n1, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n1");
    svc.join_node(n2, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n2");

    let b1 = make_block(vec![], "d1", "one", Hlc::new(500, 0), n1, 1);
    let b2 = make_block(vec![b1.meta.cid], "d2", "two", Hlc::new(600, 0), n1, 2);
    let b3 = make_block(vec![], "d3", "three", Hlc::new(700, 0), n1, 3);

    // Block count cap returns 413 payload_too_large atomically.
    let too_many = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![b1.clone(), b2.clone(), b3],
        })
        .expect_err("exceeds max_batch_blocks");
    assert_eq!(too_many.error.code, "payload_too_large");
    assert_eq!(too_many.http_status(), 413);

    // Clock skew guard rejects physical_ms > now + max_clock_skew_ms with 400.
    let skew_block = make_block(vec![], "sk", "future", Hlc::new(1_201, 0), n1, 4);
    let skew = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![skew_block],
        })
        .expect_err("skew too large");
    assert_eq!(skew.error.code, "clock_skew_too_large");
    assert_eq!(skew.http_status(), 400);
    assert_eq!(skew.error.max_clock_skew_ms, Some(200));
    assert_eq!(skew.error.server_time_ms, Some(1_000));

    // Push two valid encrypted blocks.
    let p1 = svc
        .push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![b1.clone(), b2],
        })
        .expect("push 1");
    assert_eq!(p1.accepted_count, 2);
    assert_eq!(p1.duplicate_count, 0);
    assert_eq!(p1.latest_causal_seq, 2);

    // Idempotent duplicate push succeeds with duplicate_count = 1 and no new seq.
    let dup = svc
        .push_blocks(&RelayPushRequest {
            node_id: n2,
            blocks: vec![b1.clone()],
        })
        .expect("idempotent duplicate");
    assert_eq!(dup.accepted_count, 0);
    assert_eq!(dup.duplicate_count, 1);
    assert_eq!(dup.latest_causal_seq, 2);

    // Same Cid with differing ciphertext fails atomically with 409 cid_conflict.
    let mut tampered = b1;
    tampered.ciphertexts[0][0] ^= 0xFF;
    let valid_b3 = make_block(vec![], "d4", "four", Hlc::new(750, 0), n2, 5);
    let conflict = svc
        .push_blocks(&RelayPushRequest {
            node_id: n2,
            blocks: vec![valid_b3, tampered],
        })
        .expect_err("cid conflict");
    assert_eq!(conflict.error.code, "cid_conflict");
    assert_eq!(conflict.http_status(), 409);
    assert_eq!(svc.status().latest_causal_seq, 2);

    // Incremental paginated pull over causal_seq.
    let page1 = svc
        .pull_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 1,
            filter: SyncFilter::Full,
        })
        .expect("pull page 1");
    assert_eq!(page1.blocks.len(), 1);
    assert!(page1.has_more);
    assert_eq!(page1.next_seq, 1);

    let page2 = svc
        .pull_blocks(&RelayPullRequest {
            after_seq: page1.next_seq,
            limit: 10,
            filter: SyncFilter::Full,
        })
        .expect("pull page 2");
    assert_eq!(page2.blocks.len(), 1);
    assert!(!page2.has_more);
    assert_eq!(page2.next_seq, 2);
}

#[test]
fn join_validation_two_stage_barrier_and_eviction_unblocking() {
    let clock = Arc::new(ManualClock::new(5_000));
    let mut svc = AuthorityService::new("auth-barrier", None, clock);
    let n1 = NodeId([0x01; 32]);
    let n2 = NodeId([0x02; 32]);

    svc.join_node(n1, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n1");
    svc.join_node(n2, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
        .expect("join n2");

    // Push b1 (hlc 1000).
    let b1 = make_block(vec![], "t1", "one", Hlc::new(1_000, 0), n1, 1);
    let cid1 = b1.meta.cid;
    svc.push_blocks(&RelayPushRequest {
        node_id: n1,
        blocks: vec![b1],
    })
    .expect("push b1");

    // Stage 1 seals 1000 at seq = 1 when n2 hasn't pulled yet.
    svc.ack(&ConsensusAckRequest {
        node_id: n1,
        pushed_hlc: Hlc::new(1_000, 0),
        pulled_seq: 1,
    })
    .expect("n1 ack");
    let stage1 = svc
        .ack(&ConsensusAckRequest {
            node_id: n2,
            pushed_hlc: Hlc::new(1_000, 0),
            pulled_seq: 0,
        })
        .expect("n2 ack stage 1");
    assert_eq!(stage1.horizon.horizon_hlc, Hlc::ZERO);
    assert_eq!(stage1.horizon.sealed_hlc, Hlc::new(1_000, 0));
    assert_eq!(stage1.horizon.sealed_seq, 1);

    // Evicting n2 unblocks Stage 2 immediately, compacts, and publishes horizon_frontier.
    let after_evict = svc.remove_node(n2).expect("evict n2");
    assert_eq!(after_evict.horizon_hlc, Hlc::new(1_000, 0));
    assert_eq!(after_evict.horizon_frontier, vec![cid1]);

    // Evicted node cannot push or ack.
    assert_eq!(
        svc.ack(&ConsensusAckRequest {
            node_id: n2,
            pushed_hlc: Hlc::new(1_000, 0),
            pulled_seq: 1,
        })
        .expect_err("evicted ack")
        .error
        .code,
        "node_evicted"
    );

    // Re-joining at stale horizon fails with 409 join_state_mismatch.
    assert_eq!(
        svc.join_node(n2, &join_req(Hlc::ZERO, Hlc::ZERO, 0))
            .expect_err("stale join")
            .error
            .code,
        "join_state_mismatch"
    );

    // Re-joining at current horizon but lagging pulled_seq < max_pruned_seq fails with 409.
    assert!(svc.status().max_pruned_seq >= 1);
    assert_eq!(
        svc.join_node(n2, &join_req(Hlc::new(1_000, 0), Hlc::new(1_000, 0), 0))
            .expect_err("lagging pulled_seq join")
            .error
            .code,
        "join_state_mismatch"
    );

    // Requiring active node for push rejects unregistered node with 404 node_not_registered.
    let mut gated = AuthorityService::new("auth-gated", None, Arc::new(ManualClock::new(5_000)))
        .with_require_active_node_for_push(true);
    let n3 = NodeId([0x03; 32]);
    let b_unreg = make_block(vec![], "t9", "unreg", Hlc::new(1_000, 0), n3, 9);
    let unreg_err = gated
        .push_blocks(&RelayPushRequest {
            node_id: n3,
            blocks: vec![b_unreg],
        })
        .expect_err("unregistered push must fail");
    assert_eq!(unreg_err.error.code, "node_not_registered");
    assert_eq!(unreg_err.http_status(), 404);
}

#[test]
fn consensus_kv_cas_tombstones_delta_sync_and_system_prefix_guard() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut svc = AuthorityService::new("auth-kv", None, clock);

    assert_eq!(
        svc.put_kv(
            "_loam/custom",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: "1".to_string(),
            },
        )
        .expect_err("reserved prefix")
        .http_status(),
        400
    );

    let r1 = svc
        .put_kv(
            "cfg/a",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: r#"{"v":1}"#.to_string(),
            },
        )
        .expect("put cfg/a");
    let conflict = svc
        .put_kv(
            "cfg/a",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: r#"{"v":2}"#.to_string(),
            },
        )
        .expect_err("version conflict");
    assert_eq!(conflict.http_status(), 409);

    let del = svc.delete_kv("cfg/a", r1.version).expect("delete cfg/a");
    assert!(del.deleted);

    let delta = svc.list_kv(Some("cfg/"), Some(r1.version));
    assert_eq!(delta.records, vec![del]);
    assert!(svc.get_kv(AUTHORITY_HORIZON_KEY).is_ok());
}
