use std::collections::BTreeMap;
use std::sync::Arc;

use loam_authority::CausalRouter;
use loam_core::{
    Cid, CollectionFilter, CoreError, DocOp, EncryptedRelayBlock, EncryptedRelayPushRequest,
    EncryptionContext, EventBlock, Hlc, Id, ManualClock, MapKey, NodeId, PayloadCipher,
    RelayPullRequest, SyncFilter, Value,
};
use sha2::{Digest, Sha256};

/// Deterministic test-only cipher fixture (Loam ships no built-in production cipher).
struct TestCipher;

impl PayloadCipher for TestCipher {
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let mut hasher = Sha256::new();
        hasher.update(ctx.block_nonce);
        hasher.update(ctx.doc_index.to_be_bytes());
        hasher.update(ctx.domain_tag.to_be_bytes());
        hasher.update(aad);
        let keystream: [u8; 32] = hasher.finalize().into();
        Ok(plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ keystream[i % 32])
            .collect())
    }

    fn decrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        self.encrypt_doc(ctx, ciphertext, aad)
    }

    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError> {
        let mut hasher = Sha256::new();
        hasher.update(collection.as_bytes());
        hasher.update(scope.unwrap_or("").as_bytes());
        hasher.update(doc_id.as_bytes());
        hasher.update(field_name.as_bytes());
        for seg in path {
            hasher.update(format!("{seg:?}").as_bytes());
        }
        let digest: [u8; 32] = hasher.finalize().into();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Ok(out)
    }
}

fn task_block(
    parents: Vec<Cid>,
    doc_id: &str,
    scope: &str,
    title: &str,
    hlc_ms: u64,
    node: NodeId,
) -> EventBlock {
    let id = Id::raw("tasks", doc_id);
    EventBlock::new_scoped(
        parents,
        BTreeMap::from([(
            id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text(scope.to_string())),
                ("title".to_string(), Value::Text(title.to_string())),
            ])),
        )]),
        BTreeMap::from([(id, scope.to_string())]),
        Hlc::new(hlc_ms, 0),
        node,
    )
    .expect("task block")
}

fn note_block(
    parents: Vec<Cid>,
    doc_id: &str,
    body: &str,
    hlc_ms: u64,
    node: NodeId,
) -> EventBlock {
    let id = Id::raw("notes", doc_id);
    EventBlock::new(
        parents,
        BTreeMap::from([(
            id,
            DocOp::Upsert(BTreeMap::from([(
                "body".to_string(),
                Value::Text(body.to_string()),
            )])),
        )]),
        Hlc::new(hlc_ms, 0),
        node,
    )
    .expect("note block")
}

fn encrypt(block: &EventBlock, nonce_byte: u8) -> EncryptedRelayBlock {
    EncryptedRelayBlock::from_event_block(block, [nonce_byte; 16], &TestCipher).expect("encrypt")
}

fn partial_filter_a() -> SyncFilter {
    SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("filter"),
    ])
    .expect("sync filter")
}

#[test]
fn out_of_order_multi_peer_pushes_stage_and_drain_in_strict_causal_seq_order() {
    let clock = Arc::new(ManualClock::new(10_000));
    let mut router = CausalRouter::new(Some(5_000), clock);
    let n1 = NodeId([0x01; 32]);
    let n2 = NodeId([0x02; 32]);
    let n3 = NodeId([0x03; 32]);

    let e1 = task_block(vec![], "t1", "proj:A", "root", 100, n1);
    let e2 = task_block(vec![e1.cid], "t2", "proj:A", "mid", 200, n2);
    let e3 = task_block(vec![e2.cid], "t3", "proj:A", "leaf", 300, n3);

    // Push leaf first, then mid, then root.
    let r3 = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: n3,
            blocks: vec![encrypt(&e3, 3)],
        })
        .expect("stage e3");
    assert_eq!(r3.accepted_count, 0);
    assert_eq!(r3.staged_count, 1);
    assert_eq!(r3.latest_causal_seq, 0);
    assert_eq!(router.staged_count(), 1);

    let r2 = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: n2,
            blocks: vec![encrypt(&e2, 2)],
        })
        .expect("stage e2");
    assert_eq!(r2.accepted_count, 0);
    assert_eq!(r2.staged_count, 1);
    assert_eq!(router.staged_count(), 2);

    let r1 = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: n1,
            blocks: vec![encrypt(&e1, 1)],
        })
        .expect("drain all");
    assert_eq!(r1.accepted_count, 3);
    assert_eq!(r1.staged_count, 0);
    assert_eq!(r1.latest_causal_seq, 3);
    assert_eq!(router.staged_count(), 0);

    let pull = router
        .pull_encrypted_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: SyncFilter::Full,
        })
        .expect("pull full");
    let cids: Vec<Cid> = pull.blocks.iter().map(|b| b.meta.cid).collect();
    let seqs: Vec<u64> = pull.blocks.iter().map(|b| b.causal_seq).collect();
    assert_eq!(cids, vec![e1.cid, e2.cid, e3.cid]);
    assert_eq!(seqs, vec![1, 2, 3]);
    assert!(!pull.has_more);
}

#[test]
fn partial_pull_skips_out_of_scope_blocks_and_emits_projected_parents() {
    let clock = Arc::new(ManualClock::new(10_000));
    let mut router = CausalRouter::new(None, clock);
    let node = NodeId([0x0A; 32]);

    let e1 = task_block(vec![], "t1", "proj:A", "a1", 100, node);
    let e2 = task_block(vec![e1.cid], "t2", "proj:B", "secret-b", 200, node);
    let e3 = task_block(vec![e2.cid], "t3", "proj:A", "a3", 300, node);

    router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&e1, 1), encrypt(&e2, 2), encrypt(&e3, 3)],
        })
        .expect("push chain");

    let pull = router
        .pull_encrypted_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: partial_filter_a(),
        })
        .expect("pull proj:A");

    assert_eq!(pull.blocks.len(), 2);
    assert_eq!(pull.blocks[0].meta.cid, e1.cid);
    assert!(pull.blocks[0].projected_parents.is_empty());
    assert_eq!(pull.blocks[1].meta.cid, e3.cid);
    assert_eq!(pull.blocks[1].projected_parents, vec![e1.cid]);
    assert_eq!(pull.blocks[1].meta.parents, vec![e2.cid]);
    assert!(pull.blocks[1].merkle_proof.is_none());
    assert_eq!(pull.next_seq, 3);
    assert!(!pull.has_more);

    // Neither E2 nor any proj:B metadata appears in the response payload.
    let wire = serde_json::to_string(&pull).expect("serialize pull");
    assert!(!wire.contains("proj:B"));
    assert!(!wire.contains("\"t2\""));
    assert_eq!(
        pull.blocks[1]
            .decrypt_event_block(&TestCipher)
            .expect("decrypt e3"),
        e3
    );
}

#[test]
fn multi_doc_slicing_attaches_compact_merkle_proof_and_leaks_zero_unsubscribed_metadata() {
    let clock = Arc::new(ManualClock::new(10_000));
    let mut router = CausalRouter::new(None, clock);
    let node = NodeId([0x0B; 32]);

    let id_a = Id::raw("tasks", "t_a");
    let id_b = Id::raw("tasks", "t_b");
    let id_audit = Id::raw("audit_logs", "a_secret");
    let full_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([
            (
                id_a.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:A".to_string())),
                    ("title".to_string(), Value::Text("visible".to_string())),
                ])),
            ),
            (
                id_b.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:B".to_string())),
                    ("title".to_string(), Value::Text("hidden-b".to_string())),
                ])),
            ),
            (
                id_audit,
                DocOp::Upsert(BTreeMap::from([(
                    "msg".to_string(),
                    Value::Text("hidden-audit".to_string()),
                )])),
            ),
        ]),
        BTreeMap::from([
            (id_a.clone(), "proj:A".to_string()),
            (id_b, "proj:B".to_string()),
        ]),
        Hlc::new(150, 0),
        node,
    )
    .expect("multi-doc block");

    router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&full_block, 7)],
        })
        .expect("push multi-doc");

    let pull = router
        .pull_encrypted_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: partial_filter_a(),
        })
        .expect("pull sliced");
    assert_eq!(pull.blocks.len(), 1);
    let sliced = &pull.blocks[0];
    assert_eq!(sliced.meta.cid, full_block.cid);
    assert_eq!(sliced.meta.doc_count, 3);
    assert_eq!(sliced.meta.docs.len(), 1);
    assert_eq!(sliced.meta.docs[0].doc_id, "t_a");
    assert_eq!(sliced.ciphertexts.len(), 1);
    assert!(sliced.merkle_proof.is_some());

    // Serialized pull leaks zero unsubscribed collection or doc_id metadata.
    let wire = serde_json::to_string(&pull).expect("serialize");
    assert!(!wire.contains("audit_logs"));
    assert!(!wire.contains("a_secret"));
    assert!(!wire.contains("proj:B"));
    assert!(!wire.contains("t_b"));

    // Client cryptographically verifies Merkle root + exact global Cid + payload decryption.
    let decrypted = sliced
        .decrypt_event_block(&TestCipher)
        .expect("verify and decrypt sliced block");
    assert_eq!(decrypted.cid, full_block.cid);
    assert!(decrypted.is_sliced());
    assert_eq!(decrypted.mutations.len(), 1);
    assert!(decrypted.mutations.contains_key(&id_a));
}

#[test]
fn zero_match_partial_pull_advances_next_seq_to_latest_causal_seq() {
    let clock = Arc::new(ManualClock::new(10_000));
    let mut router = CausalRouter::new(None, clock);
    let node = NodeId([0x0C; 32]);

    let b1 = task_block(vec![], "b1", "proj:B", "only-b1", 100, node);
    let b2 = task_block(vec![b1.cid], "b2", "proj:B", "only-b2", 200, node);
    router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&b1, 1), encrypt(&b2, 2)],
        })
        .expect("push proj:B blocks");

    let pull = router
        .pull_encrypted_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: partial_filter_a(),
        })
        .expect("pull proj:A");
    assert!(pull.blocks.is_empty());
    assert_eq!(pull.next_seq, 2);
    assert_eq!(pull.latest_causal_seq, 2);
    assert!(!pull.has_more);
}

#[test]
fn push_and_pull_validation_rejects_scope_causal_cid_stale_skew_and_unscoped_filter_errors() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut router = CausalRouter::new(Some(200), clock);
    let node = NodeId([0x0D; 32]);

    let t1 = task_block(vec![], "t1", "proj:A", "init", 500, node);
    let n1 = note_block(vec![], "n1", "hello", 510, node);
    router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&t1, 1), encrypt(&n1, 2)],
        })
        .expect("seed t1 and n1");

    // 1. Immutable scope conflict on existing doc (409 scope_conflict).
    let t1_wrong_scope = task_block(vec![t1.cid], "t1", "proj:B", "steal", 600, node);
    let err = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&t1_wrong_scope, 3)],
        })
        .expect_err("scope mutation must fail");
    assert_eq!(err.error.code, "scope_conflict");
    assert_eq!(err.http_status(), 409);

    // 2. Mixed scoped/unscoped writes to the same collection (409 scope_conflict).
    let t_unscoped = EventBlock::new(
        vec![],
        BTreeMap::from([(
            Id::raw("tasks", "t_unscoped"),
            DocOp::Upsert(BTreeMap::from([(
                "title".to_string(),
                Value::Text("no scope".to_string()),
            )])),
        )]),
        Hlc::new(605, 0),
        node,
    )
    .expect("unscoped task");
    let err = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&t_unscoped, 4)],
        })
        .expect_err("mixed scope presence must fail");
    assert_eq!(err.error.code, "scope_conflict");
    assert_eq!(err.http_status(), 409);

    // 3. Causal monotonicity violation (400 causal_violation).
    let t_bad_hlc = task_block(vec![t1.cid], "t2", "proj:A", "backwards", 500, node);
    let err = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&t_bad_hlc, 5)],
        })
        .expect_err("equal parent HLC must fail");
    assert_eq!(err.error.code, "causal_violation");
    assert_eq!(err.http_status(), 400);

    // 4. Duplicate with differing nonce/ciphertext (409 cid_conflict) vs idempotent duplicate.
    let dup_ok = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&t1, 1)],
        })
        .expect("idempotent duplicate");
    assert_eq!(dup_ok.duplicate_count, 1);
    assert_eq!(dup_ok.accepted_count, 0);

    let err = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&t1, 99)],
        })
        .expect_err("differing nonce for same cid must fail");
    assert_eq!(err.error.code, "cid_conflict");
    assert_eq!(err.http_status(), 409);

    // 5. Clock skew violation (400 clock_skew_too_large).
    let too_future = task_block(vec![], "t_future", "proj:A", "future", 1_201, node);
    let err = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&too_future, 6)],
        })
        .expect_err("skew must fail");
    assert_eq!(err.error.code, "clock_skew_too_large");
    assert_eq!(err.http_status(), 400);

    // 6. Stale write at or below horizon (409 stale_write_rejected).
    router.prune_up_to_horizon(Hlc::new(505, 0)).expect("prune");
    let stale = task_block(vec![], "t_stale", "proj:A", "old", 505, node);
    let err = router
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: node,
            blocks: vec![encrypt(&stale, 7)],
        })
        .expect_err("stale write must fail");
    assert_eq!(err.error.code, "stale_write_rejected");
    assert_eq!(err.http_status(), 409);

    // 7. Pull with scopes: Some(_) targeting known unscoped collection (400 invalid_request).
    let bad_filter = SyncFilter::partial(vec![
        CollectionFilter::scoped("notes", ["s1".to_string()]).expect("filter"),
    ])
    .expect("sync filter");
    let err = router
        .pull_encrypted_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: bad_filter,
        })
        .expect_err("scoped filter on unscoped collection must fail");
    assert_eq!(err.error.code, "invalid_request");
    assert_eq!(err.http_status(), 400);
}
