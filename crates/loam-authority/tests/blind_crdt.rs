use std::collections::BTreeMap;
use std::sync::Arc;

use loam_authority::{BlindCrdtEngine, ChunkId, compute_chunk_set_hash};
use loam_core::{
    BootstrapRequest, Cid, CollectionFilter, CompactedDocCheckpointRequest, CoreError,
    DOMAIN_TAG_CHECKPOINT, DocOp, DocOpMeta, EncryptedRelayBlock, EncryptedRelayPushRequest,
    EncryptionContext, EventBlock, Hlc, Id, ManualClock, MapKey, NodeId, PayloadCipher, SyncFilter,
    Value, compute_checkpoint_cid, compute_payload_commitment, encode_doc_op_bytes,
    seal_doc_payload,
};
use sha2::{Digest, Sha256};

/// Deterministic test-only cipher fixture.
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
        let mask: [u8; 32] = hasher.finalize().into();
        Ok(plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 32])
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
    fields: BTreeMap<String, Value>,
    hlc_ms: u64,
    node: NodeId,
) -> EventBlock {
    let id = Id::raw("tasks", doc_id);
    EventBlock::new_scoped(
        parents,
        BTreeMap::from([(id.clone(), DocOp::Upsert(fields))]),
        BTreeMap::from([(id, scope.to_string())]),
        Hlc::new(hlc_ms, 0),
        node,
    )
    .expect("task block")
}

fn delete_block(
    parents: Vec<Cid>,
    doc_id: &str,
    scope: &str,
    hlc_ms: u64,
    node: NodeId,
) -> EventBlock {
    let id = Id::raw("tasks", doc_id);
    EventBlock::new_scoped(
        parents,
        BTreeMap::from([(id.clone(), DocOp::DeleteDoc)]),
        BTreeMap::from([(id, scope.to_string())]),
        Hlc::new(hlc_ms, 0),
        node,
    )
    .expect("delete block")
}

fn push(engine: &mut BlindCrdtEngine, block: &EventBlock, nonce_byte: u8) {
    let enc = EncryptedRelayBlock::from_event_block(block, [nonce_byte; 16], &TestCipher)
        .expect("encrypt");
    engine
        .push_encrypted_blocks(&EncryptedRelayPushRequest {
            node_id: block.node_id,
            blocks: vec![enc],
        })
        .expect("push");
}

#[test]
fn blind_compaction_reclaims_superseded_scalar_chunks_and_flattened_doc_tombstones() {
    let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
    let node = NodeId([0x01; 32]);

    let t1_v1 = task_block(
        vec![],
        "t1",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("v1".to_string())),
        ]),
        100,
        node,
    );
    let t1_v2 = task_block(
        vec![t1_v1.cid],
        "t1",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("v2".to_string())),
        ]),
        150,
        node,
    );
    let t2_v1 = task_block(
        vec![],
        "t2",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("gone".to_string())),
        ]),
        110,
        node,
    );
    let t2_del = delete_block(vec![t2_v1.cid], "t2", "proj:A", 160, node);

    push(&mut engine, &t1_v1, 1);
    push(&mut engine, &t1_v2, 2);
    push(&mut engine, &t2_v1, 3);
    push(&mut engine, &t2_del, 4);

    assert_eq!(engine.live_doc_count(), 2);
    assert_eq!(engine.live_chunk_count(), 3);

    // Compact past all pre-horizon writes without decrypting any payload.
    let summary = engine
        .compact_to_horizon(Hlc::new(200, 0))
        .expect("compact 200");
    assert_eq!(summary.reclaimed_chunks, 2);
    assert!(summary.reclaimed_bytes > 0);
    assert_eq!(summary.flattened_docs, 1);
    assert_eq!(engine.live_doc_count(), 1);
    assert_eq!(engine.live_chunk_count(), 1);
    assert_eq!(summary.prune.max_pruned_seq, 4);
    assert!(!summary.prune.horizon_frontier.is_empty());

    // Bootstrapping now returns only live t1_v2 and zero flattened t2 metadata.
    let page = engine
        .bootstrap(&BootstrapRequest {
            filter: SyncFilter::Full,
            cut_seq: None,
            cursor: None,
            limit: 10,
        })
        .expect("bootstrap after compaction");
    assert_eq!(page.docs.len(), 1);
    assert_eq!(page.docs[0].doc_id, "t1");
    assert_eq!(page.chunks.len(), 1);
    assert_eq!(page.chunks[0].cid, t1_v2.cid);
    assert_eq!(page.horizon_frontier, summary.prune.horizon_frontier);
    page.chunks[0]
        .decrypt(&TestCipher)
        .expect("surviving chunk decrypts cleanly");
}

#[test]
fn paginated_bootstrap_full_partial_empty_and_cut_seq_isolation_under_concurrent_pushes() {
    let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
    let node = NodeId([0x02; 32]);

    // 1. Empty cut_seq = 0 bootstrap succeeds cleanly.
    let empty = engine
        .bootstrap(&BootstrapRequest {
            filter: SyncFilter::Full,
            cut_seq: None,
            cursor: None,
            limit: 10,
        })
        .expect("empty bootstrap");
    assert_eq!(empty.cut_seq, 0);
    assert_eq!(empty.cut_hlc, Hlc::ZERO);
    assert!(empty.chunks.is_empty());
    assert!(empty.docs.is_empty());
    assert!(empty.frontier.is_empty());
    assert!(empty.next_cursor.is_none());

    // 2. Seed 3 proj:A docs and 1 proj:B doc.
    let a1 = task_block(
        vec![],
        "a1",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("1".to_string())),
        ]),
        100,
        node,
    );
    let a2 = task_block(
        vec![a1.cid],
        "a2",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("2".to_string())),
        ]),
        120,
        node,
    );
    let b1 = task_block(
        vec![a2.cid],
        "b1",
        "proj:B",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:B".to_string())),
            ("title".to_string(), Value::Text("hidden".to_string())),
        ]),
        500,
        node,
    );
    let a3 = task_block(
        vec![a2.cid],
        "a3",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("3".to_string())),
        ]),
        140,
        node,
    );
    push(&mut engine, &a1, 1);
    push(&mut engine, &a2, 2);
    push(&mut engine, &b1, 3);
    push(&mut engine, &a3, 4);

    let filter_a = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("filter"),
    ])
    .expect("sync filter");

    // Start paginated partial bootstrap (limit = 2) -> pins cut_seq = 4.
    let page1 = engine
        .bootstrap(&BootstrapRequest {
            filter: filter_a.clone(),
            cut_seq: None,
            cursor: None,
            limit: 2,
        })
        .expect("page 1");
    assert_eq!(page1.cut_seq, 4);
    assert!(page1.cut_hlc >= Hlc::new(500, 0));
    assert_eq!(page1.docs.len(), 2);
    assert_eq!(page1.docs[0].doc_id, "a1");
    assert_eq!(page1.docs[1].doc_id, "a2");
    assert!(page1.next_cursor.is_some());

    // Concurrent push arrives modifying a1 and adding a4 AFTER cut_seq = 4 was pinned.
    let a4 = task_block(
        vec![a3.cid],
        "a4",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("post-cut".to_string())),
        ]),
        600,
        node,
    );
    push(&mut engine, &a4, 5);

    // Fetch continuation page anchored to cut_seq = 4: must contain only a3 (never a4).
    let page2 = engine
        .bootstrap(&BootstrapRequest {
            filter: filter_a,
            cut_seq: Some(page1.cut_seq),
            cursor: page1.next_cursor,
            limit: 2,
        })
        .expect("page 2");
    assert_eq!(page2.cut_seq, 4);
    assert_eq!(page2.cut_hlc, page1.cut_hlc);
    assert_eq!(page2.docs.len(), 1);
    assert_eq!(page2.docs[0].doc_id, "a3");
    assert!(page2.next_cursor.is_none());

    // Cursor without pinned cut_seq is rejected with 400 invalid_request.
    let err = engine
        .bootstrap(&BootstrapRequest {
            filter: SyncFilter::Full,
            cut_seq: None,
            cursor: Some(loam_core::BootstrapCursor {
                after_collection: "tasks".to_string(),
                after_doc_id: "a1".to_string(),
            }),
            limit: 2,
        })
        .expect_err("cursor without cut_seq must fail");
    assert_eq!(err.error.code, "invalid_request");
    assert_eq!(err.http_status(), 400);
}

#[test]
fn compacted_doc_checkpoint_cas_swap_and_conflict_rejections() {
    let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
    let node = NodeId([0x03; 32]);

    let b1 = task_block(
        vec![],
        "hot",
        "proj:A",
        BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("v1".to_string())),
            ("notes".to_string(), Value::Text("n1".to_string())),
        ]),
        100,
        node,
    );
    let b2 = task_block(
        vec![b1.cid],
        "hot",
        "proj:A",
        BTreeMap::from([("title".to_string(), Value::Text("v2".to_string()))]),
        150,
        node,
    );
    push(&mut engine, &b1, 1);
    push(&mut engine, &b2, 2);
    engine
        .compact_to_horizon(Hlc::new(200, 0))
        .expect("compact");

    let valid_hash = engine
        .doc_pre_horizon_chunk_set_hash("tasks", "hot", Hlc::new(200, 0))
        .expect("chunk set hash");
    assert_eq!(
        valid_hash,
        compute_chunk_set_hash(&[
            ChunkId {
                cid: b1.cid,
                doc_index: 0
            },
            ChunkId {
                cid: b2.cid,
                doc_index: 0
            },
        ])
    );

    let make_cp = |horizon: Hlc, scope: &str, expected_hash: [u8; 32]| {
        let op = DocOp::Upsert(BTreeMap::from([
            ("project_id".to_string(), Value::Text(scope.to_string())),
            ("title".to_string(), Value::Text("v2".to_string())),
            ("notes".to_string(), Value::Text("n1".to_string())),
        ]));
        let op_bytes = encode_doc_op_bytes(&op).expect("encode");
        let salt = [0x88; 16];
        let commit = compute_payload_commitment(salt, &op_bytes);
        let doc_meta = DocOpMeta::from_doc_op(
            &Id::raw("tasks", "hot"),
            Some(scope.to_string()),
            &op,
            commit,
        )
        .expect("doc meta");
        let checkpoint_cid =
            compute_checkpoint_cid(horizon, node, expected_hash, &doc_meta).expect("cp cid");
        let nonce = [0x99; 16];
        let ctx = EncryptionContext {
            cid: checkpoint_cid,
            hlc_ts: horizon,
            node_id: node,
            collection: "tasks",
            doc_id: "hot",
            scope: Some(scope),
            block_nonce: nonce,
            doc_index: 0,
            domain_tag: DOMAIN_TAG_CHECKPOINT,
        };
        let ciphertext =
            seal_doc_payload(&TestCipher, &ctx, &doc_meta, salt, &op_bytes).expect("seal");
        CompactedDocCheckpointRequest {
            checkpoint_cid,
            horizon_hlc: horizon,
            node_id: node,
            expected_chunk_set_hash: expected_hash,
            block_nonce: nonce,
            doc_meta,
            ciphertext,
        }
    };

    // 1. horizon_hlc > current_horizon -> 409 checkpoint_conflict.
    let too_high = make_cp(Hlc::new(250, 0), "proj:A", valid_hash);
    let err = engine
        .apply_checkpoint(&too_high)
        .expect_err("future horizon must fail");
    assert_eq!(err.error.code, "checkpoint_conflict");
    assert_eq!(err.http_status(), 409);

    // 2. Mismatched expected_chunk_set_hash -> 409 checkpoint_conflict.
    let bad_hash = make_cp(Hlc::new(200, 0), "proj:A", [0xFF; 32]);
    let err = engine
        .apply_checkpoint(&bad_hash)
        .expect_err("wrong chunk set hash must fail");
    assert_eq!(err.error.code, "checkpoint_conflict");
    assert_eq!(err.http_status(), 409);

    // 3. Mismatched scope -> 409 scope_conflict.
    let bad_scope = make_cp(Hlc::new(200, 0), "proj:B", valid_hash);
    let err = engine
        .apply_checkpoint(&bad_scope)
        .expect_err("scope mismatch must fail");
    assert_eq!(err.error.code, "scope_conflict");
    assert_eq!(err.http_status(), 409);

    // 4. Matching CAS swap replaces both chunks atomically with one decryptable checkpoint chunk.
    let valid_cp = make_cp(Hlc::new(200, 0), "proj:A", valid_hash);
    let replaced = engine.apply_checkpoint(&valid_cp).expect("apply valid cp");
    assert_eq!(replaced, 2);
    assert_eq!(engine.live_chunk_count(), 1);

    let page = engine
        .bootstrap(&BootstrapRequest {
            filter: SyncFilter::Full,
            cut_seq: None,
            cursor: None,
            limit: 10,
        })
        .expect("bootstrap checkpoint");
    assert_eq!(page.chunks.len(), 1);
    assert_eq!(page.chunks[0].cid, valid_cp.checkpoint_cid);
    assert_eq!(page.chunks[0].domain_tag, DOMAIN_TAG_CHECKPOINT);
    let (_salt, decoded_op) = page.chunks[0]
        .decrypt(&TestCipher)
        .expect("checkpoint decrypts and verifies");
    assert!(matches!(decoded_op, DocOp::Upsert(_)));
}
