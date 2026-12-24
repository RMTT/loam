use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::{
    AuthorityApiError, AuthorityRecord, AuthorityStatusResponse, BootstrapDocChunk,
    BootstrapRequest, BootstrapResponse, ChunkSetHashResponse, CollectionFilter,
    CompactedDocCheckpointRequest, CompactedDocCheckpointResponse, ConsensusAckRequest,
    ConsensusAckResponse, ConsensusKvListResponse, ConsensusKvPutRequest, CoreError,
    DOMAIN_TAG_CHECKPOINT, DOMAIN_TAG_DOC, DocOp, DocOpKindMeta, DocOpMeta, EncryptionContext,
    EventBlock, FieldType, Fields, Hlc, HorizonState, Id, JoinNodeRequest, JoinNodeResponse,
    ManualClock, MapKey, NodeId, PayloadCipher, RelayPullRequest, RelayPullResponse,
    RelayPushRequest, RelayPushResponse, SlicedRelayBlock, SyncFilter, SyncMode, Value,
    build_docs_merkle_proof, compute_payload_commitment, encode_doc_op_bytes,
    generate_random_nonce, open_doc_payload, seal_doc_payload,
};
use loam_db::{Authority, CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};

struct MockCipher {
    secret: u64,
}

impl MockCipher {
    const fn new(secret: u64) -> Self {
        Self { secret }
    }

    fn tag_for(&self, ctx: &EncryptionContext<'_>, aad: &[u8], pt: &[u8]) -> [u8; 16] {
        let mut h1 = 0xcbf2_9ce4_8422_2325u64 ^ self.secret;
        let mut h2 = 0x8422_2325_cbf2_9ce4u64 ^ self.secret.rotate_left(17);
        let feed = |h1: &mut u64, h2: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h1 ^= u64::from(b);
                *h1 = h1.wrapping_mul(0x100_0000_01b3);
                *h2 ^= u64::from(b).wrapping_add(0x9e);
                *h2 = h2.wrapping_mul(0x100_0000_01b3).rotate_left(3);
            }
        };
        feed(&mut h1, &mut h2, &ctx.block_nonce);
        feed(&mut h1, &mut h2, &ctx.doc_index.to_be_bytes());
        feed(&mut h1, &mut h2, &ctx.domain_tag.to_be_bytes());
        feed(&mut h1, &mut h2, aad);
        feed(&mut h1, &mut h2, pt);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&h1.to_be_bytes());
        out[8..].copy_from_slice(&h2.to_be_bytes());
        out
    }

    fn mask_byte(&self, ctx: &EncryptionContext<'_>, idx: usize) -> u8 {
        let mut v = self.secret ^ u64::from(ctx.block_nonce[idx % 16]);
        v ^= u64::from(ctx.doc_index).wrapping_mul(0x9e37_79b9);
        v ^= u64::from(ctx.domain_tag).wrapping_mul(0x517c_c1b7);
        v ^= (idx as u64).wrapping_mul(0x27d4_eb2f);
        v = v.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        (v >> 24) as u8
    }
}

impl PayloadCipher for MockCipher {
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let tag = self.tag_for(ctx, aad, plaintext);
        let mut out = Vec::with_capacity(plaintext.len() + 16);
        for (i, &b) in plaintext.iter().enumerate() {
            out.push(b ^ self.mask_byte(ctx, i));
        }
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if ciphertext.len() < 16 {
            return Err(CoreError::Crypto("truncated ciphertext".to_string()));
        }
        let (body, tag) = ciphertext.split_at(ciphertext.len() - 16);
        let mut pt = Vec::with_capacity(body.len());
        for (i, &b) in body.iter().enumerate() {
            pt.push(b ^ self.mask_byte(ctx, i));
        }
        let expected = self.tag_for(ctx, aad, &pt);
        if tag != expected {
            return Err(CoreError::Crypto("AAD or tag mismatch".to_string()));
        }
        Ok(pt)
    }

    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError> {
        let mut h1 = 0xcbf2_9ce4_8422_2325u64 ^ self.secret;
        let mut h2 = 0x517c_c1b7_2722_0a95u64 ^ self.secret;
        for b in collection
            .bytes()
            .chain(b"|".iter().copied())
            .chain(scope.unwrap_or("").bytes())
            .chain(b"|".iter().copied())
            .chain(doc_id.bytes())
            .chain(b"|".iter().copied())
            .chain(field_name.bytes())
            .chain(path.iter().flat_map(|k| format!("{k:?}").into_bytes()))
        {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x100_0000_01b3);
            h2 ^= u64::from(b);
            h2 = h2.wrapping_mul(0x100_0000_01b3).rotate_left(5);
        }
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&h1.to_be_bytes());
        out[8..].copy_from_slice(&h2.to_be_bytes());
        Ok(out)
    }
}

fn tasks_schema() -> CollectionSchema {
    CollectionSchema::new("tasks")
        .field(FieldDef::new("project_id", FieldType::Text, false))
        .field(FieldDef::new("title", FieldType::Text, false))
        .scope_field("project_id")
}

fn local_prefs_schema() -> CollectionSchema {
    CollectionSchema::new("local_prefs")
        .field(FieldDef::new("val", FieldType::Text, false))
        .with_replicated(false)
}

fn partial_filter_tasks(scopes: &[&str]) -> SyncFilter {
    SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", scopes.iter().map(|s| (*s).to_string()))
            .expect("valid filter"),
    ])
    .expect("valid partial filter")
}

fn empty_bootstrap_page(cut_seq: u64, cut_hlc: Hlc, horizon_hlc: Hlc) -> BootstrapResponse {
    BootstrapResponse {
        cut_seq,
        cut_hlc,
        horizon_hlc,
        horizon_frontier: vec![],
        frontier: vec![],
        boundary_anchors: vec![],
        chunks: vec![],
        docs: vec![],
        next_cursor: None,
    }
}

fn open_partial_db(
    node: u8,
    clock_ms: u64,
    scopes: &[&str],
    cipher: Option<Arc<MockCipher>>,
) -> LoamDb {
    let mut cfg = LoamConfig::new(NodeId([node; 32]))
        .with_clock(Arc::new(ManualClock::new(clock_ms)))
        .with_sync_mode(SyncMode::partial(partial_filter_tasks(scopes)).expect("partial mode"));
    if let Some(c) = cipher {
        cfg = cfg.with_cipher(c);
    }
    let mut db = LoamDb::open_in_memory_with_config(cfg).expect("open partial db");
    db.register_collection(&tasks_schema())
        .expect("register tasks");
    db
}

fn make_chunk(
    block: &EventBlock,
    doc_index: u32,
    doc_key: &Id,
    op: &DocOp,
    scope: Option<&str>,
    cipher: &dyn PayloadCipher,
) -> BootstrapDocChunk {
    let op_bytes = encode_doc_op_bytes(op).expect("encode op");
    let salt = generate_random_nonce();
    let block_nonce = generate_random_nonce();
    let payload_commitment = compute_payload_commitment(salt, &op_bytes);
    let doc_meta =
        DocOpMeta::from_doc_op(doc_key, scope.map(str::to_string), op, payload_commitment)
            .expect("meta");
    let ctx = EncryptionContext {
        cid: block.cid,
        hlc_ts: block.hlc_ts,
        node_id: block.node_id,
        collection: &doc_meta.collection,
        doc_id: &doc_meta.doc_id,
        scope: doc_meta.scope.as_deref(),
        block_nonce,
        doc_index,
        domain_tag: DOMAIN_TAG_DOC,
    };
    let ciphertext = seal_doc_payload(cipher, &ctx, &doc_meta, salt, &op_bytes).expect("seal");
    BootstrapDocChunk {
        cid: block.cid,
        hlc_ts: block.hlc_ts,
        node_id: block.node_id,
        block_nonce,
        doc_index,
        domain_tag: DOMAIN_TAG_DOC,
        doc_meta,
        ciphertext,
    }
}

fn slice_block_for_scope(
    block: &EventBlock,
    target_scope: &str,
    causal_seq: u64,
    cipher: &dyn PayloadCipher,
) -> SlicedRelayBlock {
    let block_nonce = generate_random_nonce();
    let (full_meta, full_cts) = block
        .to_encrypted_parts(cipher, block_nonce)
        .expect("encrypt full");
    let mut keep_indices = Vec::new();
    let mut sliced_docs = Vec::new();
    let mut sliced_cts = Vec::new();
    let mut ct_idx = 0usize;
    for (idx, doc_meta) in full_meta.docs.iter().enumerate() {
        let is_delete = matches!(doc_meta.op_kind, DocOpKindMeta::DeleteDoc);
        if doc_meta.scope.as_deref() == Some(target_scope) {
            keep_indices.push(idx as u32);
            sliced_docs.push(doc_meta.clone());
            if !is_delete {
                sliced_cts.push(full_cts[ct_idx].clone());
            }
        }
        if !is_delete {
            ct_idx += 1;
        }
    }
    let merkle_proof = if sliced_docs.len() < full_meta.docs.len() {
        let leaf_hashes: Vec<[u8; 32]> = full_meta
            .docs
            .iter()
            .map(|d| d.compute_leaf_hash().expect("leaf hash"))
            .collect();
        Some(build_docs_merkle_proof(&leaf_hashes, &keep_indices).expect("proof"))
    } else {
        None
    };
    let mut sliced_meta = full_meta;
    sliced_meta.docs = sliced_docs;
    SlicedRelayBlock {
        causal_seq,
        meta: sliced_meta,
        block_nonce,
        ciphertexts: sliced_cts,
        merkle_proof,
        projected_parents: block.parents.clone(),
        compacted_anchors: vec![],
    }
}

#[test]
fn encrypted_push_pull_round_trip_and_missing_cipher_fail_fast() {
    let cipher = Arc::new(MockCipher::new(42));
    let mut no_cipher_db = open_partial_db(1, 100, &["proj:A"], None);
    let empty_page = empty_bootstrap_page(0, Hlc::ZERO, Hlc::ZERO);
    let empty_pull = RelayPullResponse {
        blocks: vec![],
        next_seq: 5,
        latest_causal_seq: 5,
        max_pruned_seq: 0,
        has_more: false,
    };

    // Every encrypted Authority operation fails fast when cipher == None without mutating state.
    assert!(matches!(
        no_cipher_db
            .authority()
            .cold_start_from_bootstrap(std::slice::from_ref(&empty_page)),
        Err(LoamError::Authority(_))
    ));
    assert!(!no_cipher_db.is_partial_bootstrapped());
    assert!(matches!(
        no_cipher_db.authority().prepare_push(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        no_cipher_db.authority().prepare_push_batch(None, 8, 4096),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        no_cipher_db.authority().apply_relay_blocks(&empty_pull),
        Err(LoamError::Authority(_))
    ));
    assert_eq!(no_cipher_db.authority().last_pulled_seq().expect("seq"), 0);
    assert!(matches!(
        no_cipher_db
            .authority()
            .fast_forward_to_bootstrap(std::slice::from_ref(&empty_page)),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        no_cipher_db.authority().prepare_doc_checkpoint(
            &Id::raw("tasks", "t1"),
            Hlc::new(10, 0),
            [0u8; 32]
        ),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        no_cipher_db.authority().expand_filter(
            partial_filter_tasks(&["proj:B"]),
            std::slice::from_ref(&empty_page),
            &[]
        ),
        Err(LoamError::Authority(_))
    ));

    // Round-trip push -> pull between two partial replicas sharing MockCipher.
    let mut alice = open_partial_db(2, 100, &["proj:A"], Some(Arc::clone(&cipher)));
    let mut bob = open_partial_db(3, 100, &["proj:A"], Some(Arc::clone(&cipher)));
    alice
        .authority()
        .cold_start_from_bootstrap(std::slice::from_ref(&empty_page))
        .expect("alice bootstrap");
    bob.authority()
        .cold_start_from_bootstrap(&[empty_page])
        .expect("bob bootstrap");

    let task_id = alice
        .create_raw(
            "tasks",
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "ship"),
        )
        .expect("alice create");
    let push_req = alice
        .authority()
        .prepare_push()
        .expect("prepare push")
        .expect("non-empty push");
    assert_eq!(push_req.blocks.len(), 1);
    let pushed_hlc = push_req.blocks[0].meta.hlc_ts;
    alice
        .authority()
        .record_pushed_hlc(pushed_hlc)
        .expect("record pushed");

    let pull_resp = RelayPullResponse {
        blocks: vec![SlicedRelayBlock {
            causal_seq: 1,
            meta: push_req.blocks[0].meta.clone(),
            block_nonce: push_req.blocks[0].block_nonce,
            ciphertexts: push_req.blocks[0].ciphertexts.clone(),
            merkle_proof: None,
            projected_parents: push_req.blocks[0].meta.parents.clone(),
            compacted_anchors: vec![],
        }],
        next_seq: 1,
        latest_causal_seq: 1,
        max_pruned_seq: 0,
        has_more: false,
    };
    let report = bob
        .authority()
        .apply_relay_blocks(&pull_resp)
        .expect("bob apply encrypted pull");
    assert_eq!(report.applied, 1);
    assert_eq!(bob.authority().last_pulled_seq().expect("bob seq"), 1);
    let doc = bob.get(&task_id).expect("get").expect("task exists");
    assert_eq!(doc.get("title"), Some(&Value::Text("ship".to_string())));

    // Tampered ciphertext is rejected cleanly.
    let mut tampered = pull_resp;
    tampered.blocks[0].ciphertexts[0][0] ^= 0xFF;
    tampered.next_seq = 2;
    assert!(bob.authority().apply_relay_blocks(&tampered).is_err());
    assert_eq!(bob.authority().last_pulled_seq().expect("seq unchanged"), 1);

    // Out-of-filter SlicedRelayBlock is rejected cleanly without mutating Bob or advancing cursor.
    let out_of_scope_id = Id::raw("tasks", "leak-b");
    let out_of_scope_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([(
            out_of_scope_id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:B".to_string())),
                ("title".to_string(), Value::Text("must-reject".to_string())),
            ])),
        )]),
        BTreeMap::from([(out_of_scope_id.clone(), "proj:B".to_string())]),
        Hlc::new(300, 0),
        NodeId([99u8; 32]),
    )
    .expect("out of scope block");
    let bad_pull = RelayPullResponse {
        blocks: vec![slice_block_for_scope(
            &out_of_scope_block,
            "proj:B",
            2,
            cipher.as_ref(),
        )],
        next_seq: 2,
        latest_causal_seq: 2,
        max_pruned_seq: 0,
        has_more: false,
    };
    assert!(matches!(
        bob.authority().apply_relay_blocks(&bad_pull),
        Err(LoamError::Authority(_))
    ));
    assert!(bob.get(&out_of_scope_id).expect("get").is_none());
    assert_eq!(
        bob.authority()
            .last_pulled_seq()
            .expect("seq unchanged after filter reject"),
        1
    );
}

#[test]
fn encrypted_push_emits_only_unpushed_local_blocks_and_never_repushes_sliced_remotes() {
    let cipher = Arc::new(MockCipher::new(9));
    let mut partial = open_partial_db(10, 200, &["proj:A"], Some(Arc::clone(&cipher)));
    partial
        .authority()
        .cold_start_from_bootstrap(&[empty_bootstrap_page(0, Hlc::ZERO, Hlc::ZERO)])
        .expect("bootstrap");

    // Multi-doc remote block spanning proj:A and proj:B, delivered sliced to proj:A.
    let remote_id_a = Id::raw("tasks", "ra");
    let remote_id_b = Id::raw("tasks", "rb");
    let remote_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([
            (
                remote_id_a.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:A".to_string())),
                    ("title".to_string(), Value::Text("from-full".to_string())),
                ])),
            ),
            (
                remote_id_b.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:B".to_string())),
                    ("title".to_string(), Value::Text("secret-b".to_string())),
                ])),
            ),
        ]),
        BTreeMap::from([
            (remote_id_a, "proj:A".to_string()),
            (remote_id_b, "proj:B".to_string()),
        ]),
        Hlc::new(250, 0),
        NodeId([99u8; 32]),
    )
    .expect("remote block");

    let sliced = slice_block_for_scope(&remote_block, "proj:A", 1, cipher.as_ref());
    assert!(sliced.merkle_proof.is_some());
    partial
        .authority()
        .apply_relay_blocks(&RelayPullResponse {
            blocks: vec![sliced],
            next_seq: 1,
            latest_causal_seq: 1,
            max_pruned_seq: 0,
            has_more: false,
        })
        .expect("apply sliced remote");

    // No local blocks exist yet -> push must emit None (never re-push sliced remote block).
    assert!(
        partial
            .authority()
            .prepare_push()
            .expect("prepare push")
            .is_none()
    );

    // Local write emits only the local block.
    partial
        .create_raw(
            "tasks",
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "local-1"),
        )
        .expect("local 1");
    let first_push = partial
        .authority()
        .prepare_push_batch(None, 10, 65_536)
        .expect("batch push")
        .expect("has local");
    assert_eq!(first_push.blocks.len(), 1);
    assert_eq!(first_push.blocks[0].meta.node_id, NodeId([10u8; 32]));
    partial
        .authority()
        .record_pushed_hlc(first_push.blocks[0].meta.hlc_ts)
        .expect("record pushed");

    assert!(
        partial
            .authority()
            .prepare_push()
            .expect("prepare push after record")
            .is_none()
    );
}

#[test]
fn prepare_ack_holds_pushed_hlc_at_horizon_while_unpushed_local_blocks_exist() {
    let cipher = Arc::new(MockCipher::new(11));
    let mut db = open_partial_db(20, 500, &["proj:A"], Some(cipher));
    let horizon_hlc = Hlc::new(100, 0);
    db.authority()
        .cold_start_from_bootstrap(&[empty_bootstrap_page(1, horizon_hlc, horizon_hlc)])
        .expect("bootstrap");

    // Clean replica with no unpushed local blocks reports current_hlc.max(horizon_hlc).
    let ack_clean = db.authority().prepare_ack().expect("ack clean");
    assert_eq!(ack_clean.pushed_hlc, horizon_hlc);
    assert_eq!(
        db.authority()
            .prepare_join()
            .expect("join clean")
            .pushed_hlc,
        horizon_hlc
    );

    // Local write advances current_hlc above horizon_hlc but remains unpushed.
    db.create_raw(
        "tasks",
        &Fields::new()
            .set("project_id", "proj:A")
            .set("title", "offline"),
    )
    .expect("local write");
    let ack_unpushed = db.authority().prepare_ack().expect("ack unpushed");
    assert_eq!(
        ack_unpushed.pushed_hlc, horizon_hlc,
        "prepare_ack must hold pushed_hlc at horizon_hlc while unpushed local blocks exist"
    );
    assert_eq!(
        db.authority()
            .prepare_join()
            .expect("join unpushed")
            .pushed_hlc,
        horizon_hlc,
        "prepare_join must also hold pushed_hlc at horizon_hlc while unpushed local blocks exist"
    );

    // Push and record cursor -> prepare_ack and prepare_join advance to current_hlc.max(horizon_hlc).
    let push = db
        .authority()
        .prepare_push()
        .expect("push")
        .expect("non-empty");
    let pushed_hlc = push.blocks[0].meta.hlc_ts;
    assert!(pushed_hlc > horizon_hlc);
    db.authority()
        .record_pushed_hlc(pushed_hlc)
        .expect("record pushed");
    let ack_after_push = db.authority().prepare_ack().expect("ack after push");
    assert_eq!(ack_after_push.pushed_hlc, pushed_hlc);
    assert_eq!(
        db.authority()
            .prepare_join()
            .expect("join after push")
            .pushed_hlc,
        pushed_hlc
    );
}

#[test]
fn cold_start_and_fast_forward_from_bootstrap_handle_empty_cut_and_scope_conflict_recovery() {
    let cipher = Arc::new(MockCipher::new(13));
    let mut db = open_partial_db(30, 100, &["proj:A"], Some(Arc::clone(&cipher)));
    db.register_collection(&local_prefs_schema())
        .expect("register local prefs");
    let pref_id = db
        .create_raw("local_prefs", &Fields::new().set("val", "dark"))
        .expect("local pref write");

    // Empty cut_seq = 0 cold start sets partial_bootstrapped.
    db.authority()
        .cold_start_from_bootstrap(&[empty_bootstrap_page(0, Hlc::ZERO, Hlc::ZERO)])
        .expect("empty cold start");
    assert!(db.is_partial_bootstrapped());

    // Seed an app record in `_loam_authority` that must survive fast_forward_to_bootstrap.
    let app_rec = AuthorityRecord::live("app/config", 3, r#"{"mode":"strict"}"#).expect("rec");
    db.authority()
        .apply_records(std::slice::from_ref(&app_rec))
        .expect("apply app record");

    // Local conflicting write (simulating permanent push rejection such as cross-scope conflict).
    let local_id = db
        .create_raw(
            "tasks",
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "conflicting-local"),
        )
        .expect("local conflicting write");

    // Authority canonical state at cut_seq = 2 holds the same doc id with authoritative content.
    let auth_op = DocOp::Upsert(BTreeMap::from([
        ("project_id".to_string(), Value::Text("proj:A".to_string())),
        (
            "title".to_string(),
            Value::Text("authoritative".to_string()),
        ),
    ]));
    let auth_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([(local_id.clone(), auth_op.clone())]),
        BTreeMap::from([(local_id.clone(), "proj:A".to_string())]),
        Hlc::new(200, 0),
        NodeId([77u8; 32]),
    )
    .expect("auth block");
    let ff_page = BootstrapResponse {
        cut_seq: 2,
        cut_hlc: Hlc::new(200, 0),
        horizon_hlc: Hlc::new(150, 0),
        horizon_frontier: vec![],
        frontier: vec![auth_block.cid],
        boundary_anchors: vec![],
        chunks: vec![make_chunk(
            &auth_block,
            0,
            &local_id,
            &auth_op,
            Some("proj:A"),
            cipher.as_ref(),
        )],
        docs: vec![],
        next_cursor: None,
    };

    let report = db
        .authority()
        .fast_forward_to_bootstrap(&[ff_page])
        .expect("fast forward");
    assert_eq!(report.horizon_hlc, Hlc::new(150, 0));
    assert_eq!(report.evicted_blocks.len(), 1);
    assert_eq!(db.authority().rejected_blocks().expect("rejected").len(), 1);
    assert_eq!(db.authority().last_pulled_seq().expect("seq"), 2);
    assert_eq!(
        db.get(&local_id)
            .expect("get")
            .expect("present")
            .get("title"),
        Some(&Value::Text("authoritative".to_string()))
    );
    // Local-only collection and `_loam_authority` app KV preserved across fast_forward_to_bootstrap.
    assert_eq!(
        db.get(&pref_id)
            .expect("get pref")
            .expect("pref exists")
            .get("val"),
        Some(&Value::Text("dark".to_string()))
    );
    assert_eq!(
        db.authority()
            .consensus_get("app/config")
            .expect("get app kv"),
        Some(app_rec)
    );
}

#[test]
fn prepare_doc_checkpoint_produces_valid_single_ciphertext_checkpoint() {
    let cipher = Arc::new(MockCipher::new(17));
    let clock = Arc::new(ManualClock::new(100));
    let cfg = LoamConfig::new(NodeId([40u8; 32]))
        .with_clock(Arc::clone(&clock))
        .with_sync_mode(SyncMode::partial(partial_filter_tasks(&["proj:A"])).expect("mode"))
        .with_cipher(Arc::clone(&cipher) as Arc<dyn PayloadCipher>);
    let mut db = LoamDb::open_in_memory_with_config(cfg).expect("open");
    db.register_collection(&tasks_schema().field(FieldDef::new("notes", FieldType::Text, true)))
        .expect("register");
    db.authority()
        .cold_start_from_bootstrap(&[empty_bootstrap_page(0, Hlc::ZERO, Hlc::ZERO)])
        .expect("bootstrap");

    let doc_id = db
        .create_raw(
            "tasks",
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "v1")
                .set("notes", "pre-horizon"),
        )
        .expect("create v1");
    let v1_hlc = db.meta(&doc_id).expect("meta").expect("exists").updated_hlc;

    // Post-horizon remote full upsert rewrites `project_id` and `title` at HLC > v1_hlc while
    // `notes` retains its pre-horizon stamp.
    clock.set_ms(1_000);
    let post_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([(
            doc_id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                (
                    "title".to_string(),
                    Value::Text("v2-post-horizon".to_string()),
                ),
            ])),
        )]),
        BTreeMap::from([(doc_id.clone(), "proj:A".to_string())]),
        Hlc::new(1_000, 0),
        NodeId([91u8; 32]),
    )
    .expect("post block");
    db.authority()
        .apply_relay_blocks(&RelayPullResponse {
            blocks: vec![slice_block_for_scope(
                &post_block,
                "proj:A",
                1,
                cipher.as_ref(),
            )],
            next_seq: 1,
            latest_causal_seq: 1,
            max_pruned_seq: 0,
            has_more: false,
        })
        .expect("apply post-horizon full upsert");

    let horizon_hlc = v1_hlc;
    let expected_hash = [0xCD; 32];
    let cp = db
        .authority()
        .prepare_doc_checkpoint(&doc_id, horizon_hlc, expected_hash)
        .expect("prepare checkpoint");

    assert_eq!(cp.horizon_hlc, horizon_hlc);
    assert_eq!(cp.expected_chunk_set_hash, expected_hash);
    assert_eq!(cp.doc_meta.collection, "tasks");
    assert_eq!(cp.doc_meta.doc_id, doc_id.as_str());
    assert_eq!(cp.doc_meta.scope.as_deref(), Some("proj:A"));

    let ctx = cp.encryption_context();
    assert_eq!(ctx.domain_tag, DOMAIN_TAG_CHECKPOINT);
    let (_salt, decoded_op) =
        open_doc_payload(cipher.as_ref(), &ctx, &cp.doc_meta, &cp.ciphertext).expect("decrypt cp");
    assert_eq!(
        decoded_op,
        DocOp::Upsert(BTreeMap::from([(
            "notes".to_string(),
            Value::Text("pre-horizon".to_string()),
        )]))
    );
}

#[test]
fn expand_filter_overlays_delta_bootstrap_preserving_unpushed_writes_and_recovering_stripped_docs()
{
    let cipher = Arc::new(MockCipher::new(19));
    let mut db = open_partial_db(50, 100, &["proj:A"], Some(Arc::clone(&cipher)));
    db.authority()
        .cold_start_from_bootstrap(&[empty_bootstrap_page(0, Hlc::ZERO, Hlc::ZERO)])
        .expect("bootstrap");

    // Replica pulls a sliced multi-doc block (only proj:A delivered; proj:B stripped).
    let id_a = Id::raw("tasks", "shared-a");
    let id_b = Id::raw("tasks", "shared-b");
    let multi_op_a = DocOp::Upsert(BTreeMap::from([
        ("project_id".to_string(), Value::Text("proj:A".to_string())),
        ("title".to_string(), Value::Text("alpha".to_string())),
    ]));
    let multi_op_b = DocOp::Upsert(BTreeMap::from([
        ("project_id".to_string(), Value::Text("proj:B".to_string())),
        (
            "title".to_string(),
            Value::Text("beta-from-multi".to_string()),
        ),
    ]));
    let multi_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([(id_a.clone(), multi_op_a), (id_b.clone(), multi_op_b)]),
        BTreeMap::from([
            (id_a.clone(), "proj:A".to_string()),
            (id_b.clone(), "proj:B".to_string()),
        ]),
        Hlc::new(150, 0),
        NodeId([88u8; 32]),
    )
    .expect("multi block");
    let initial_slice = slice_block_for_scope(&multi_block, "proj:A", 1, cipher.as_ref());
    db.authority()
        .apply_relay_blocks(&RelayPullResponse {
            blocks: vec![initial_slice],
            next_seq: 1,
            latest_causal_seq: 1,
            max_pruned_seq: 0,
            has_more: false,
        })
        .expect("apply initial slice");
    assert!(db.get(&id_a).expect("get a").is_some());
    assert!(db.get(&id_b).expect("get b").is_none());

    // Local unpushed write updates shared-a to a newer title.
    db.patch(&id_a, Fields::new().set("title", "alpha-local-unpushed"))
        .expect("local unpushed patch");

    // Re-fetched multi-doc block carrying the previously stripped proj:B entry (same block CID).
    let recovered_slice = slice_block_for_scope(&multi_block, "proj:B", 1, cipher.as_ref());
    let delta_id = Id::raw("tasks", "delta-b");
    let delta_op = DocOp::Upsert(BTreeMap::from([
        ("project_id".to_string(), Value::Text("proj:B".to_string())),
        ("title".to_string(), Value::Text("delta-beta".to_string())),
    ]));
    let delta_block = EventBlock::new_scoped(
        vec![multi_block.cid],
        BTreeMap::from([(delta_id.clone(), delta_op.clone())]),
        BTreeMap::from([(delta_id.clone(), "proj:B".to_string())]),
        Hlc::new(200, 0),
        NodeId([88u8; 32]),
    )
    .expect("delta block");
    let delta_page = BootstrapResponse {
        cut_seq: 2,
        cut_hlc: Hlc::new(200, 0),
        horizon_hlc: Hlc::new(100, 0),
        horizon_frontier: vec![],
        frontier: vec![delta_block.cid],
        boundary_anchors: vec![],
        chunks: vec![make_chunk(
            &delta_block,
            0,
            &delta_id,
            &delta_op,
            Some("proj:B"),
            cipher.as_ref(),
        )],
        docs: vec![],
        next_cursor: None,
    };

    // Rewind guard: cut_seq < last_pulled_seq (1) must fail.
    assert!(matches!(
        db.authority().expand_filter(
            partial_filter_tasks(&["proj:B"]),
            &[empty_bootstrap_page(0, Hlc::ZERO, Hlc::ZERO)],
            &[]
        ),
        Err(LoamError::Authority(_))
    ));

    // Out-of-filter guard on existing_slice_pulls (proj:C not in merged filter {A, B}).
    let out_id = Id::raw("tasks", "leak-c");
    let out_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([(
            out_id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:C".to_string())),
                ("title".to_string(), Value::Text("leak".to_string())),
            ])),
        )]),
        BTreeMap::from([(out_id.clone(), "proj:C".to_string())]),
        Hlc::new(160, 0),
        NodeId([88u8; 32]),
    )
    .expect("out block");
    assert!(matches!(
        db.authority().expand_filter(
            partial_filter_tasks(&["proj:B"]),
            std::slice::from_ref(&delta_page),
            &[RelayPullResponse {
                blocks: vec![slice_block_for_scope(
                    &out_block,
                    "proj:C",
                    2,
                    cipher.as_ref(),
                )],
                next_seq: 2,
                latest_causal_seq: 2,
                max_pruned_seq: 0,
                has_more: false,
            }],
        ),
        Err(LoamError::Authority(_))
    ));
    assert!(db.get(&out_id).expect("get out").is_none());

    // Scope-conflict guard against an existing live document (`shared-a` is live in proj:A).
    let conflict_op = DocOp::Upsert(BTreeMap::from([
        ("project_id".to_string(), Value::Text("proj:B".to_string())),
        ("title".to_string(), Value::Text("evil".to_string())),
    ]));
    let conflict_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([(id_a.clone(), conflict_op.clone())]),
        BTreeMap::from([(id_a.clone(), "proj:B".to_string())]),
        Hlc::new(210, 0),
        NodeId([88u8; 32]),
    )
    .expect("conflict block");
    let conflict_page = BootstrapResponse {
        cut_seq: 2,
        cut_hlc: Hlc::new(210, 0),
        horizon_hlc: Hlc::new(100, 0),
        horizon_frontier: vec![],
        frontier: vec![conflict_block.cid],
        boundary_anchors: vec![],
        chunks: vec![make_chunk(
            &conflict_block,
            0,
            &id_a,
            &conflict_op,
            Some("proj:B"),
            cipher.as_ref(),
        )],
        docs: vec![],
        next_cursor: None,
    };
    assert!(matches!(
        db.authority()
            .expand_filter(partial_filter_tasks(&["proj:B"]), &[conflict_page], &[]),
        Err(LoamError::ImmutableScope(_))
    ));

    // A brand-new block inserted via existing_slice_pulls must immediately be registered in
    // `db.reactor` so a subsequent pulled child referencing it materializes without reopening.
    let new_slice_id = Id::raw("tasks", "new-slice-b");
    let new_slice_block = EventBlock::new_scoped(
        vec![],
        BTreeMap::from([(
            new_slice_id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:B".to_string())),
                ("title".to_string(), Value::Text("from-expand".to_string())),
            ])),
        )]),
        BTreeMap::from([(new_slice_id, "proj:B".to_string())]),
        Hlc::new(175, 0),
        NodeId([88u8; 32]),
    )
    .expect("new slice block");

    db.authority()
        .expand_filter(
            partial_filter_tasks(&["proj:B"]),
            &[delta_page],
            &[RelayPullResponse {
                blocks: vec![
                    recovered_slice,
                    slice_block_for_scope(&new_slice_block, "proj:B", 2, cipher.as_ref()),
                ],
                next_seq: 2,
                latest_causal_seq: 2,
                max_pruned_seq: 0,
                has_more: false,
            }],
        )
        .expect("expand_filter");

    // Unpushed local write on shared-a is preserved.
    assert_eq!(
        db.get(&id_a)
            .expect("get a")
            .expect("a exists")
            .get("title"),
        Some(&Value::Text("alpha-local-unpushed".to_string()))
    );
    // Previously stripped multi-doc entry shared-b AND delta-b are both recovered.
    assert_eq!(
        db.get(&id_b)
            .expect("get b")
            .expect("b exists")
            .get("title"),
        Some(&Value::Text("beta-from-multi".to_string()))
    );
    assert_eq!(
        db.get(&delta_id)
            .expect("get delta")
            .expect("delta exists")
            .get("title"),
        Some(&Value::Text("delta-beta".to_string()))
    );
    // Combined frontier contains both cut_seq frontier and unpushed local tip.
    assert!(db.sync().frontier().contains(&delta_block.cid));
    assert!(db.sync().frontier().len() >= 2);

    // Pull a child block whose parent is `new_slice_block` (inserted by expand_filter).
    let child_id = Id::raw("tasks", "child-of-expand");
    let child_block = EventBlock::new_scoped(
        vec![new_slice_block.cid],
        BTreeMap::from([(
            child_id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:B".to_string())),
                ("title".to_string(), Value::Text("child-ok".to_string())),
            ])),
        )]),
        BTreeMap::from([(child_id.clone(), "proj:B".to_string())]),
        Hlc::new(250, 0),
        NodeId([88u8; 32]),
    )
    .expect("child block");
    let child_report = db
        .authority()
        .apply_relay_blocks(&RelayPullResponse {
            blocks: vec![slice_block_for_scope(
                &child_block,
                "proj:B",
                3,
                cipher.as_ref(),
            )],
            next_seq: 3,
            latest_causal_seq: 3,
            max_pruned_seq: 0,
            has_more: false,
        })
        .expect("apply child block");
    assert_eq!(child_report.applied, 1);
    assert_eq!(child_report.pending, 0);
    assert_eq!(
        db.get(&child_id)
            .expect("get child")
            .expect("child materialized")
            .get("title"),
        Some(&Value::Text("child-ok".to_string()))
    );
}

#[test]
fn shrink_filter_blocks_on_unpushed_writes_and_drops_offline_without_tombstones() {
    let cipher = Arc::new(MockCipher::new(23));
    let mut db = open_partial_db(60, 100, &["proj:A", "proj:B"], Some(cipher));
    db.authority()
        .cold_start_from_bootstrap(&[empty_bootstrap_page(0, Hlc::ZERO, Hlc::ZERO)])
        .expect("bootstrap");

    let id_a = db
        .create_raw(
            "tasks",
            &Fields::new().set("project_id", "proj:A").set("title", "a1"),
        )
        .expect("create a1");
    let id_b = db
        .create_raw(
            "tasks",
            &Fields::new().set("project_id", "proj:B").set("title", "b1"),
        )
        .expect("create b1");

    // Blocked while unpushed local write touches proj:B.
    let err = db
        .authority()
        .shrink_filter(partial_filter_tasks(&["proj:B"]))
        .expect_err("must block on unpushed local write");
    assert!(matches!(err, LoamError::UnpushedLocalWrites(_)));

    // Push -> shrink proj:B succeeds offline with zero DeleteDoc tombstones.
    let push = db
        .authority()
        .prepare_push()
        .expect("push")
        .expect("non-empty");
    let max_hlc = push
        .blocks
        .iter()
        .map(|b| b.meta.hlc_ts)
        .max()
        .expect("max");
    db.authority().record_pushed_hlc(max_hlc).expect("record");

    let remaining = db
        .authority()
        .shrink_filter(partial_filter_tasks(&["proj:B"]))
        .expect("shrink B");
    assert!(remaining.matches("tasks", Some("proj:A")));
    assert!(!remaining.matches("tasks", Some("proj:B")));
    assert!(db.get(&id_a).expect("get a").is_some());
    assert!(db.get(&id_b).expect("get b").is_none());
    // No CRDT tombstone was generated for id_b.
    assert!(db.meta(&id_b).expect("meta b").is_none());

    // Shrinking the last remaining slice yields an empty valid SyncFilter::Partial(vec![]).
    let empty_filter = db
        .authority()
        .shrink_filter(partial_filter_tasks(&["proj:A"]))
        .expect("shrink A to empty");
    assert_eq!(empty_filter, SyncFilter::Partial(vec![]));
    assert!(db.get(&id_a).expect("get a after empty").is_none());
}

#[test]
fn leave_rejects_partial_while_leave_and_reset_to_full_preserves_local_only_collections() {
    let cipher = Arc::new(MockCipher::new(29));
    let mut partial = open_partial_db(70, 100, &["proj:A"], Some(cipher));
    partial
        .register_collection(&local_prefs_schema())
        .expect("register local_prefs");
    let pref_id = partial
        .create_raw("local_prefs", &Fields::new().set("val", "keep-me"))
        .expect("write local pref");
    partial
        .authority()
        .cold_start_from_bootstrap(&[empty_bootstrap_page(1, Hlc::new(50, 0), Hlc::new(50, 0))])
        .expect("bootstrap");
    partial.authority().pin_authority_id("auth-1").expect("pin");
    let task_id = partial
        .create_raw(
            "tasks",
            &Fields::new()
                .set("project_id", "proj:A")
                .set("title", "gone"),
        )
        .expect("create task");

    // leave() rejects SyncMode::Partial.
    assert!(matches!(
        partial.authority().leave(),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));

    // leave_and_reset_to_full() clears Authority metadata, partial_bootstrapped, and replicated
    // tables while preserving local-only collections and switching back to SyncMode::Full.
    partial
        .authority()
        .leave_and_reset_to_full()
        .expect("leave_and_reset_to_full");
    assert_eq!(partial.sync_mode(), &SyncMode::Full);
    assert!(!partial.is_partial_bootstrapped());
    assert!(partial.authority().authority_id().expect("id").is_none());
    assert!(partial.authority().horizon().expect("horizon").is_none());
    assert_eq!(partial.authority().last_pulled_seq().expect("seq"), 0);
    assert!(partial.get(&task_id).expect("get task").is_none());
    assert_eq!(
        partial
            .get(&pref_id)
            .expect("get pref")
            .expect("pref kept")
            .get("val"),
        Some(&Value::Text("keep-me".to_string()))
    );

    // leave() succeeds in SyncMode::Full.
    partial
        .authority()
        .pin_authority_id("auth-2")
        .expect("re-pin in full mode");
    partial.authority().leave().expect("leave in full mode");
    assert!(partial.authority().authority_id().expect("id").is_none());
}

struct FailingAuthority {
    err: AuthorityApiError,
}

impl Authority for FailingAuthority {
    fn status(&self) -> Result<AuthorityStatusResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn push_blocks(&self, _req: &RelayPushRequest) -> Result<RelayPushResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn pull_blocks(&self, _req: &RelayPullRequest) -> Result<RelayPullResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn bootstrap(&self, _req: &BootstrapRequest) -> Result<BootstrapResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn apply_checkpoint(
        &self,
        _req: &CompactedDocCheckpointRequest,
    ) -> Result<CompactedDocCheckpointResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn doc_pre_horizon_chunk_set_hash(
        &self,
        _collection: &str,
        _doc_id: &str,
        _horizon_hlc: Hlc,
    ) -> Result<ChunkSetHashResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn join_node(
        &self,
        _node_id: NodeId,
        _req: &JoinNodeRequest,
    ) -> Result<JoinNodeResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn remove_node(&self, _node_id: NodeId) -> Result<HorizonState, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn ack(&self, _req: &ConsensusAckRequest) -> Result<ConsensusAckResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn list_kv(
        &self,
        _prefix: Option<&str>,
        _since_version: Option<u64>,
    ) -> Result<ConsensusKvListResponse, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn get_kv(&self, _key: &str) -> Result<AuthorityRecord, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn put_kv(
        &self,
        _key: &str,
        _req: &ConsensusKvPutRequest,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        Err(self.err.clone())
    }

    fn delete_kv(
        &self,
        _key: &str,
        _expected_version: u64,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        Err(self.err.clone())
    }
}

#[test]
fn bound_authority_methods_require_configuration_and_preserve_api_errors() {
    let mut unbound = LoamDb::open_in_memory(NodeId([90; 32])).expect("open unbound");
    assert!(matches!(
        unbound.authority().status(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().join(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().leave_node(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().cold_start(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().fast_forward(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().push(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().pull(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().ack(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().sync_kv(),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().put_kv("k", 0, "1"),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().delete_kv("k", 1),
        Err(LoamError::Authority(_))
    ));
    assert!(matches!(
        unbound.authority().sync(),
        Err(LoamError::Authority(_))
    ));

    let auth = Arc::new(FailingAuthority {
        err: AuthorityApiError::scope_conflict("immutable scope mismatch"),
    });
    let mut bound = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([91; 32]))
            .with_authority(auth)
            .with_cipher(Arc::new(MockCipher::new(91))),
    )
    .expect("open bound");
    match bound.authority().status().expect_err("must surface error") {
        LoamError::AuthorityApi(api_err) => {
            assert_eq!(api_err.error.code, "scope_conflict");
            assert_eq!(api_err.http_status(), 409);
        }
        other => panic!("expected AuthorityApi, got {other:?}"),
    }
    assert!(matches!(
        bound
            .authority()
            .expand_filter_from_authority(SyncFilter::Partial(vec![])),
        Err(LoamError::Authority(_))
    ));
}
