use std::collections::{BTreeMap, BTreeSet};

use loam_core::codec::{BinaryReader, encode_map_key};
use loam_core::{
    AuthorityApiError, BootstrapCursor, BootstrapDocChunk, BootstrapDocMeta, BootstrapRequest,
    BootstrapResponse, ChunkSetHashResponse, Cid, CollectionFilter, CompactedDocCheckpointRequest,
    CompactedDocCheckpointResponse, CoreError, DOMAIN_TAG_CHECKPOINT, DOMAIN_TAG_DOC, DocOp,
    EncryptedRelayBlock, EncryptionContext, EventBlock, Hlc, Id, LwwStamp, MapDelta, MapKey,
    NodeId, PayloadCipher, RelayPullRequest, RelayPullResponse, RelayPushRequest,
    RelayPushResponse, SlicedRelayBlock, SyncFilter, SyncMode, Value, compute_checkpoint_cid,
    compute_payload_commitment, decode_doc_op_meta, decode_event_block_meta, decode_hash16_hex,
    decode_merkle_proof, decode_nonce_hex, encode_doc_op_bytes, encode_doc_op_meta,
    encode_event_block_meta, encode_hash16_hex, encode_merkle_proof, encode_nonce_hex,
    generate_random_nonce, seal_doc_payload,
};
use sha2::{Digest, Sha256};

/// Minimal test-only `PayloadCipher` using SHA-256 keystream XOR + SHA-256 MAC tag.
struct FixtureCipher {
    key: [u8; 32],
}

impl FixtureCipher {
    fn new(seed: u8) -> Self {
        Self { key: [seed; 32] }
    }

    fn keystream(&self, nonce: [u8; 16], doc_index: u32, domain_tag: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut counter = 0u64;
        while out.len() < len {
            let mut h = Sha256::new();
            h.update(b"dto-fixture:ks:");
            h.update(self.key);
            h.update(nonce);
            h.update(doc_index.to_be_bytes());
            h.update(domain_tag.to_be_bytes());
            h.update(counter.to_be_bytes());
            let block = h.finalize();
            let take = (len - out.len()).min(block.len());
            out.extend_from_slice(&block[..take]);
            counter += 1;
        }
        out
    }

    fn mac(&self, ctx: &EncryptionContext<'_>, aad: &[u8], body: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"dto-fixture:mac:");
        h.update(self.key);
        h.update(ctx.block_nonce);
        h.update(ctx.doc_index.to_be_bytes());
        h.update(ctx.domain_tag.to_be_bytes());
        h.update((aad.len() as u64).to_be_bytes());
        h.update(aad);
        h.update(body);
        h.finalize().into()
    }
}

impl PayloadCipher for FixtureCipher {
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let ks = self.keystream(
            ctx.block_nonce,
            ctx.doc_index,
            ctx.domain_tag,
            plaintext.len(),
        );
        let mut out: Vec<u8> = plaintext.iter().zip(ks).map(|(p, k)| p ^ k).collect();
        let tag = self.mac(ctx, aad, &out);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if ciphertext.len() < 32 {
            return Err(CoreError::Crypto("ciphertext truncated".to_string()));
        }
        let split = ciphertext.len() - 32;
        let (body, tag) = ciphertext.split_at(split);
        if self.mac(ctx, aad, body) != tag {
            return Err(CoreError::Crypto("MAC mismatch".to_string()));
        }
        let ks = self.keystream(ctx.block_nonce, ctx.doc_index, ctx.domain_tag, body.len());
        Ok(body.iter().zip(ks).map(|(c, k)| c ^ k).collect())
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
        h.update(b"dto-fixture:maphash:");
        h.update(self.key);
        h.update(collection.as_bytes());
        h.update([0]);
        if let Some(s) = scope {
            h.update(s.as_bytes());
        }
        h.update([0]);
        h.update(doc_id.as_bytes());
        h.update([0]);
        h.update(field_name.as_bytes());
        h.update([0]);
        for seg in path {
            let mut encoded = Vec::new();
            encode_map_key(&mut encoded, seg)?;
            h.update((encoded.len() as u32).to_be_bytes());
            h.update(encoded);
        }
        let digest = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Ok(out)
    }
}

fn sample_multi_doc_block() -> EventBlock {
    let nested = MapDelta::new().set("priority", 1_i64);
    let labels = MapDelta::new()
        .with_ensure_map(true)
        .patch("meta", nested)
        .set("submap", loam_core::LoamMap::<MapKey, Value>::new())
        .remove("old");

    let t1 = Id::raw("tasks", "t1");
    let t2 = Id::raw("tasks", "t2");
    let a1 = Id::raw("audit_logs", "a1");
    let mutations = BTreeMap::from([
        (
            a1.clone(),
            DocOp::Upsert(BTreeMap::from([(
                "msg".to_string(),
                Value::Text("created".to_string()),
            )])),
        ),
        (
            t1.clone(),
            DocOp::Patch {
                fields: BTreeMap::from([(
                    "title".to_string(),
                    Value::Text("ship partial sync".to_string()),
                )]),
                maps: BTreeMap::from([("labels".to_string(), labels)]),
            },
        ),
        (t2.clone(), DocOp::DeleteDoc),
    ]);
    let scopes = BTreeMap::from([(t1, "proj:A".to_string()), (t2, "proj:B".to_string())]);
    EventBlock::new_scoped(
        vec![Cid([0xAA; 32])],
        mutations,
        scopes,
        Hlc::new(1_700_000_000_123, 4),
        NodeId([0x11; 32]),
    )
    .expect("build multi-doc block")
}

#[test]
fn partial_authority_v1_dtos_round_trip_json_and_binary_codecs() {
    let cipher = FixtureCipher::new(0x42);
    let block = sample_multi_doc_block();
    let block_nonce = generate_random_nonce();

    // 1. EncryptedRelayBlock + RelayPushRequest / Response.
    let enc_block = EncryptedRelayBlock::from_event_block(&block, block_nonce, &cipher)
        .expect("encrypt relay block");
    let enc_json = serde_json::to_string(&enc_block).expect("serialize EncryptedRelayBlock");
    let enc_val: serde_json::Value =
        serde_json::from_str(&enc_json).expect("parse EncryptedRelayBlock JSON");
    assert_eq!(enc_val["meta"]["docs"][0]["op_kind"]["type"], "upsert");
    assert!(enc_val["meta"]["docs"][0]["op_kind"]["fields"].is_array());
    assert_eq!(
        enc_val["meta"]["docs"][0]["op_kind"]["fields"][0]["type"],
        "scalar"
    );
    assert_eq!(enc_val["meta"]["docs"][1]["op_kind"]["type"], "patch");
    let labels_meta = &enc_val["meta"]["docs"][1]["op_kind"]["fields"][0];
    assert_eq!(labels_meta["type"], "map_delta");
    let map_kinds: BTreeSet<&str> = labels_meta["ops"]
        .as_array()
        .expect("ops array")
        .iter()
        .map(|op| op["kind"].as_str().expect("kind string"))
        .collect();
    assert!(map_kinds.contains("set_scalar"));
    assert!(map_kinds.contains("set_map"));
    assert!(map_kinds.contains("remove"));
    assert_eq!(enc_val["meta"]["docs"][2]["op_kind"]["type"], "delete_doc");
    let enc_rt: EncryptedRelayBlock =
        serde_json::from_str(&enc_json).expect("deserialize EncryptedRelayBlock");
    assert_eq!(enc_rt, enc_block);
    assert_eq!(enc_rt.decrypt_event_block(&cipher).expect("decrypt"), block);

    // Binary codecs round-trip embedded metadata.
    let meta_bytes = encode_event_block_meta(&enc_rt.meta).expect("encode meta");
    assert_eq!(
        decode_event_block_meta(&meta_bytes).expect("decode meta"),
        enc_rt.meta
    );
    for doc_meta in &enc_rt.meta.docs {
        let mut doc_bytes = Vec::new();
        encode_doc_op_meta(&mut doc_bytes, doc_meta).expect("encode doc_meta");
        let mut reader = BinaryReader::new(&doc_bytes);
        assert_eq!(
            decode_doc_op_meta(&mut reader).expect("decode doc_meta"),
            *doc_meta
        );
    }

    let push_req = RelayPushRequest {
        node_id: NodeId([0x11; 32]),
        blocks: vec![enc_block.clone()],
    };
    let push_req_json = serde_json::to_string(&push_req).expect("serialize push req");
    assert_eq!(
        serde_json::from_str::<RelayPushRequest>(&push_req_json).expect("deser push req"),
        push_req
    );

    let push_resp = RelayPushResponse {
        accepted_count: 1,
        duplicate_count: 2,
        staged_count: 3,
        latest_causal_seq: 10,
        horizon_hlc: Hlc::new(1_700_000_000_000, 0),
    };
    let push_resp_json = serde_json::to_string(&push_resp).expect("serialize push resp");
    assert_eq!(
        serde_json::from_str::<RelayPushResponse>(&push_resp_json).expect("deser push resp"),
        push_resp
    );

    // 2. RelayPullRequest, SlicedRelayBlock (unsliced & sliced), RelayPullResponse.
    let filter = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("scoped filter"),
    ])
    .expect("partial filter");
    let pull_req = RelayPullRequest {
        after_seq: 5,
        limit: 64,
        filter: filter.clone(),
    };
    let pull_req_json = serde_json::to_string(&pull_req).expect("serialize pull req");
    let pull_req_val: serde_json::Value =
        serde_json::from_str(&pull_req_json).expect("parse pull req JSON");
    assert_eq!(pull_req_val["filter"]["type"], "partial");
    assert!(pull_req_val["filter"]["collections"].is_array());
    assert_eq!(
        serde_json::to_string(&SyncFilter::Full).unwrap(),
        r#"{"type":"full"}"#
    );
    assert_eq!(
        serde_json::from_str::<RelayPullRequest>(&pull_req_json).expect("deser pull req"),
        pull_req
    );

    let unsliced = SlicedRelayBlock {
        causal_seq: 6,
        meta: enc_block.meta.clone(),
        block_nonce,
        ciphertexts: enc_block.ciphertexts.clone(),
        merkle_proof: None,
        projected_parents: vec![Cid([0xAA; 32])],
        compacted_anchors: vec![Cid([0xAA; 32])],
    };
    let unsliced_json = serde_json::to_string(&unsliced).expect("serialize unsliced");
    assert!(!unsliced_json.contains("merkle_proof"));
    let unsliced_rt: SlicedRelayBlock =
        serde_json::from_str(&unsliced_json).expect("deser unsliced");
    assert_eq!(unsliced_rt, unsliced);
    assert_eq!(
        unsliced_rt
            .decrypt_event_block(&cipher)
            .expect("decrypt unsliced"),
        block
    );

    let t1_id = Id::raw("tasks", "t1");
    let sliced_local = block
        .slice(|id, _scope| id == &t1_id)
        .expect("slice single doc");
    let proof = sliced_local.merkle_proof.clone().expect("merkle proof");
    let mut proof_bytes = Vec::new();
    encode_merkle_proof(&mut proof_bytes, &proof).expect("encode proof");
    let mut proof_reader = BinaryReader::new(&proof_bytes);
    assert_eq!(
        decode_merkle_proof(&mut proof_reader).expect("decode proof"),
        proof
    );

    // `t1` is original index 1 inside `block` (order: audit_logs:a1=0, tasks:t1=1, tasks:t2=2).
    let sliced_meta = sliced_local.to_meta(Some(&cipher)).expect("sliced meta");
    let sliced_wire = SlicedRelayBlock {
        causal_seq: 7,
        meta: sliced_meta,
        block_nonce,
        ciphertexts: vec![enc_block.ciphertexts[1].clone()],
        merkle_proof: Some(proof),
        projected_parents: vec![Cid([0xBB; 32])],
        compacted_anchors: vec![Cid([0xBB; 32])],
    };
    let sliced_json = serde_json::to_string(&sliced_wire).expect("serialize sliced");
    let sliced_rt: SlicedRelayBlock = serde_json::from_str(&sliced_json).expect("deser sliced");
    assert_eq!(sliced_rt, sliced_wire);
    assert_eq!(
        sliced_rt
            .decrypt_event_block(&cipher)
            .expect("decrypt sliced"),
        sliced_local
    );

    let pull_resp = RelayPullResponse {
        blocks: vec![unsliced_rt, sliced_rt],
        next_seq: 7,
        latest_causal_seq: 9,
        max_pruned_seq: 2,
        has_more: true,
    };
    let pull_resp_json = serde_json::to_string(&pull_resp).expect("serialize pull resp");
    assert_eq!(
        serde_json::from_str::<RelayPullResponse>(&pull_resp_json).expect("deser pull resp"),
        pull_resp
    );

    // 3. BootstrapCursor, BootstrapRequest, BootstrapDocChunk, BootstrapDocMeta, BootstrapResponse.
    let cursor = BootstrapCursor {
        after_collection: "tasks".to_string(),
        after_doc_id: "t1".to_string(),
    };
    let boot_req = BootstrapRequest {
        filter,
        cut_seq: Some(9),
        cursor: Some(cursor.clone()),
        limit: 100,
    };
    let boot_req_json = serde_json::to_string(&boot_req).expect("serialize boot req");
    assert_eq!(
        serde_json::from_str::<BootstrapRequest>(&boot_req_json).expect("deser boot req"),
        boot_req
    );

    let chunk_meta = enc_block.meta.docs[1].clone();
    let chunk = BootstrapDocChunk {
        cid: enc_block.meta.cid,
        hlc_ts: enc_block.meta.hlc_ts,
        node_id: enc_block.meta.node_id,
        block_nonce,
        doc_index: 1,
        domain_tag: DOMAIN_TAG_DOC,
        doc_meta: chunk_meta.clone(),
        ciphertext: enc_block.ciphertexts[1].clone(),
    };
    let chunk_json = serde_json::to_string(&chunk).expect("serialize chunk");
    let chunk_rt: BootstrapDocChunk = serde_json::from_str(&chunk_json).expect("deser chunk");
    assert_eq!(chunk_rt, chunk);
    let (_salt, decoded_op) = chunk_rt.decrypt(&cipher).expect("decrypt chunk");
    assert_eq!(decoded_op, block.mutations[&Id::raw("tasks", "t1")]);

    let doc_meta_entry = BootstrapDocMeta {
        collection: "tasks".to_string(),
        doc_id: "t2".to_string(),
        scope: Some("proj:A".to_string()),
        tombstone: Some(LwwStamp::new(
            Hlc::new(1_700_000_000_120, 2),
            NodeId([0x22; 32]),
        )),
    };
    let boot_resp = BootstrapResponse {
        cut_seq: 9,
        cut_hlc: Hlc::new(1_700_000_000_500, 1),
        horizon_hlc: Hlc::new(1_700_000_000_000, 0),
        horizon_frontier: vec![Cid([0xCC; 32])],
        frontier: vec![Cid([0xDD; 32]), Cid([0xEE; 32])],
        boundary_anchors: vec![Cid([0xFF; 32])],
        chunks: vec![chunk_rt],
        docs: vec![doc_meta_entry],
        next_cursor: Some(cursor),
    };
    let boot_resp_json = serde_json::to_string(&boot_resp).expect("serialize boot resp");
    assert_eq!(
        serde_json::from_str::<BootstrapResponse>(&boot_resp_json).expect("deser boot resp"),
        boot_resp
    );

    // 4. CompactedDocCheckpointRequest.
    let cp_horizon = Hlc::new(1_700_000_000_000, 0);
    let cp_node = NodeId([0x33; 32]);
    let expected_chunk_set_hash = [0x77; 32];
    let cp_nonce = [0x88; 16];
    let cp_salt = [0x99; 16];
    let cp_op = block.mutations[&Id::raw("tasks", "t1")].clone();
    let cp_op_bytes = encode_doc_op_bytes(&cp_op).expect("encode cp op");
    let mut cp_doc_meta = chunk_meta;
    cp_doc_meta.payload_commitment = compute_payload_commitment(cp_salt, &cp_op_bytes);
    let cp_cid = compute_checkpoint_cid(cp_horizon, cp_node, expected_chunk_set_hash, &cp_doc_meta)
        .expect("compute checkpoint cid");
    let cp_ctx = EncryptionContext {
        cid: cp_cid,
        hlc_ts: cp_horizon,
        node_id: cp_node,
        collection: &cp_doc_meta.collection,
        doc_id: &cp_doc_meta.doc_id,
        scope: cp_doc_meta.scope.as_deref(),
        block_nonce: cp_nonce,
        doc_index: 0,
        domain_tag: DOMAIN_TAG_CHECKPOINT,
    };
    let cp_ct = seal_doc_payload(&cipher, &cp_ctx, &cp_doc_meta, cp_salt, &cp_op_bytes)
        .expect("seal checkpoint");
    let cp_req = CompactedDocCheckpointRequest {
        checkpoint_cid: cp_cid,
        horizon_hlc: cp_horizon,
        node_id: cp_node,
        expected_chunk_set_hash,
        block_nonce: cp_nonce,
        doc_meta: cp_doc_meta,
        ciphertext: cp_ct,
    };
    assert_eq!(
        cp_req.encryption_context().domain_tag,
        DOMAIN_TAG_CHECKPOINT
    );
    let cp_json = serde_json::to_string(&cp_req).expect("serialize checkpoint");
    assert_eq!(
        serde_json::from_str::<CompactedDocCheckpointRequest>(&cp_json).expect("deser checkpoint"),
        cp_req
    );

    // 5. CompactedDocCheckpointResponse & ChunkSetHashResponse.
    let cp_resp = CompactedDocCheckpointResponse { replaced_chunks: 3 };
    let cp_resp_json = serde_json::to_string(&cp_resp).expect("serialize cp resp");
    assert_eq!(
        serde_json::from_str::<CompactedDocCheckpointResponse>(&cp_resp_json)
            .expect("deser cp resp"),
        cp_resp
    );

    let hash_some = ChunkSetHashResponse {
        expected_chunk_set_hash: Some([0x55; 32]),
    };
    let hash_some_json = serde_json::to_string(&hash_some).expect("serialize hash some");
    assert_eq!(
        serde_json::from_str::<ChunkSetHashResponse>(&hash_some_json).expect("deser hash some"),
        hash_some
    );

    let hash_none = ChunkSetHashResponse {
        expected_chunk_set_hash: None,
    };
    assert_eq!(
        serde_json::to_string(&hash_none).expect("serialize hash none"),
        "{}"
    );
    assert_eq!(
        serde_json::from_str::<ChunkSetHashResponse>("{}").expect("deser hash none"),
        hash_none
    );
}

#[test]
fn partial_authority_v1_dtos_reject_malformed_hex_and_base64() {
    let nonce = [0xAB; 16];
    let nonce_hex = encode_nonce_hex(nonce);
    assert_eq!(decode_nonce_hex(&nonce_hex).expect("valid nonce"), nonce);
    assert_eq!(
        decode_hash16_hex(&encode_hash16_hex(nonce)).expect("valid hash16"),
        nonce
    );

    let upper_32 = "A".repeat(32);
    let short_31 = "a".repeat(31);
    let non_hex_32 = "g".repeat(32);
    for bad in [&upper_32, &short_31, &non_hex_32] {
        assert!(decode_nonce_hex(bad).is_err());
        assert!(decode_hash16_hex(bad).is_err());
    }

    let valid_cid = "a".repeat(64);
    let valid_hlc = "00000000000000000001";
    let valid_node = "b".repeat(64);
    let valid_nonce = "c".repeat(32);
    let valid_commit = "d".repeat(64);
    let valid_hash16 = "e".repeat(32);

    // Malformed nested MapKeyOpMeta key_hash / parent_hashes, payload_commitment, cid, hlc, node_id,
    // block_nonce, ciphertexts, and sibling_hashes.
    let bad_key_hash = format!(
        r#"{{"cid":"{valid_cid}","hlc_ts":"{valid_hlc}","node_id":"{valid_node}","parents":[],"doc_count":1,"docs":[{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"patch","fields":[{{"type":"map_delta","name":"m","ensure_map":false,"ops":[{{"key_hash":"{upper_32}","parent_hashes":[],"kind":"set_scalar"}}]}}]}},"payload_commitment":"{valid_commit}"}}]}}"#
    );
    let bad_parent_hash = format!(
        r#"{{"cid":"{valid_cid}","hlc_ts":"{valid_hlc}","node_id":"{valid_node}","parents":[],"doc_count":1,"docs":[{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"patch","fields":[{{"type":"map_delta","name":"m","ensure_map":false,"ops":[{{"key_hash":"{valid_hash16}","parent_hashes":["{short_31}"],"kind":"set_scalar"}}]}}]}},"payload_commitment":"{valid_commit}"}}]}}"#
    );
    let bad_commit = format!(
        r#"{{"cid":"{valid_cid}","hlc_ts":"{valid_hlc}","node_id":"{valid_node}","parents":[],"doc_count":1,"docs":[{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"upsert","fields":[{{"type":"scalar","name":"x"}}]}},"payload_commitment":"{}"}}]}}"#,
        "D".repeat(64)
    );
    let bad_cid_meta = format!(
        r#"{{"cid":"{}","hlc_ts":"{valid_hlc}","node_id":"{valid_node}","parents":[],"doc_count":1,"docs":[]}}"#,
        "A".repeat(64)
    );
    let bad_hlc_meta = format!(
        r#"{{"cid":"{valid_cid}","hlc_ts":"0000000000000000000","node_id":"{valid_node}","parents":[],"doc_count":1,"docs":[]}}"#
    );
    let bad_node_meta = format!(
        r#"{{"cid":"{valid_cid}","hlc_ts":"{valid_hlc}","node_id":"{}","parents":[],"doc_count":1,"docs":[]}}"#,
        "B".repeat(64)
    );
    let bad_parents_meta = format!(
        r#"{{"cid":"{valid_cid}","hlc_ts":"{valid_hlc}","node_id":"{valid_node}","parents":["{}"],"doc_count":1,"docs":[]}}"#,
        "a".repeat(63)
    );
    for bad_meta in [
        bad_key_hash,
        bad_parent_hash,
        bad_commit,
        bad_cid_meta,
        bad_hlc_meta,
        bad_node_meta,
        bad_parents_meta,
    ] {
        let json = format!(
            r#"{{"meta":{bad_meta},"block_nonce":"{valid_nonce}","ciphertexts":["AQ=="]}}"#
        );
        assert!(serde_json::from_str::<EncryptedRelayBlock>(&json).is_err());
    }

    // Bad node_id in RelayPushRequest.
    let bad_push_node = format!(r#"{{"node_id":"{}","blocks":[]}}"#, "B".repeat(64));
    assert!(serde_json::from_str::<RelayPushRequest>(&bad_push_node).is_err());

    let ok_meta = format!(
        r#"{{"cid":"{valid_cid}","hlc_ts":"{valid_hlc}","node_id":"{valid_node}","parents":[],"doc_count":1,"docs":[{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"upsert","fields":[{{"type":"scalar","name":"x"}}]}},"payload_commitment":"{valid_commit}"}}]}}"#
    );
    // Bad nonce & unpadded base64 ciphertext.
    let bad_nonce_json =
        format!(r#"{{"meta":{ok_meta},"block_nonce":"{short_31}","ciphertexts":["AQ=="]}}"#);
    assert!(serde_json::from_str::<EncryptedRelayBlock>(&bad_nonce_json).is_err());
    let bad_ct_json =
        format!(r#"{{"meta":{ok_meta},"block_nonce":"{valid_nonce}","ciphertexts":["AQ"]}}"#);
    assert!(serde_json::from_str::<EncryptedRelayBlock>(&bad_ct_json).is_err());

    // Bad sibling_hashes, projected_parents, and compacted_anchors in SlicedRelayBlock.
    let bad_sib_json = format!(
        r#"{{"causal_seq":1,"meta":{ok_meta},"block_nonce":"{valid_nonce}","ciphertexts":["AQ=="],"merkle_proof":{{"leaf_indices":[0],"sibling_hashes":["{}"]}},"projected_parents":[],"compacted_anchors":[]}}"#,
        "F".repeat(64)
    );
    assert!(serde_json::from_str::<SlicedRelayBlock>(&bad_sib_json).is_err());
    let bad_proj_json = format!(
        r#"{{"causal_seq":1,"meta":{ok_meta},"block_nonce":"{valid_nonce}","ciphertexts":["AQ=="],"projected_parents":["{}"],"compacted_anchors":[]}}"#,
        "a".repeat(63)
    );
    assert!(serde_json::from_str::<SlicedRelayBlock>(&bad_proj_json).is_err());
    let bad_anchor_json = format!(
        r#"{{"causal_seq":1,"meta":{ok_meta},"block_nonce":"{valid_nonce}","ciphertexts":["AQ=="],"projected_parents":[],"compacted_anchors":["{}"]}}"#,
        "A".repeat(64)
    );
    assert!(serde_json::from_str::<SlicedRelayBlock>(&bad_anchor_json).is_err());

    // Bad expected_chunk_set_hash in CompactedDocCheckpointRequest.
    let bad_cp_hash = format!(
        r#"{{"checkpoint_cid":"{valid_cid}","horizon_hlc":"{valid_hlc}","node_id":"{valid_node}","expected_chunk_set_hash":"{}","block_nonce":"{valid_nonce}","doc_meta":{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"upsert","fields":[{{"type":"scalar","name":"x"}}]}},"payload_commitment":"{valid_commit}"}},"ciphertext":"AQ=="}}"#,
        "C".repeat(64)
    );
    assert!(serde_json::from_str::<CompactedDocCheckpointRequest>(&bad_cp_hash).is_err());
}

#[test]
fn authority_api_error_maps_partial_sync_status_codes() {
    let cases = [
        (
            AuthorityApiError::scope_conflict("scope mismatch"),
            "scope_conflict",
            409,
        ),
        (
            AuthorityApiError::causal_violation("parent >= child"),
            "causal_violation",
            400,
        ),
        (
            AuthorityApiError::checkpoint_conflict("stale chunk hash"),
            "checkpoint_conflict",
            409,
        ),
        (
            AuthorityApiError::transport("connection refused"),
            "transport_error",
            503,
        ),
    ];
    for (err, expected_code, expected_status) in cases {
        assert_eq!(err.error.code, expected_code);
        assert_eq!(err.http_status(), expected_status);
        let json = serde_json::to_string(&err).expect("serialize error");
        let rt: AuthorityApiError = serde_json::from_str(&json).expect("deserialize error");
        assert_eq!(rt, err);
        assert_eq!(rt.http_status(), expected_status);
    }
}

#[test]
fn sync_filter_and_sync_mode_accept_empty_partial_and_empty_scopes() {
    let empty_filter = SyncFilter::partial(vec![]).expect("empty partial filter is valid");
    assert!(empty_filter.is_partial());
    assert!(!empty_filter.is_full());
    assert!(!empty_filter.matches("tasks", Some("proj:A")));
    let empty_mode = SyncMode::partial(empty_filter.clone()).expect("empty partial mode is valid");
    assert!(empty_mode.is_partial());
    assert_eq!(empty_mode.filter(), &empty_filter);

    let mode_json = serde_json::to_string(&empty_mode).expect("serialize empty mode");
    assert_eq!(
        serde_json::from_str::<SyncMode>(&mode_json).expect("deser"),
        empty_mode
    );

    let empty_scopes_cf = CollectionFilter {
        collection: "tasks".to_string(),
        scopes: Some(BTreeSet::new()),
    };
    empty_scopes_cf
        .validate()
        .expect("empty scopes set is valid");
    let filter_with_empty_scopes =
        SyncFilter::partial(vec![empty_scopes_cf]).expect("filter valid");
    assert!(!filter_with_empty_scopes.matches("tasks", Some("proj:A")));
    assert!(!filter_with_empty_scopes.matches("tasks", None));
    let rt_json = serde_json::to_string(&filter_with_empty_scopes).expect("serialize filter");
    assert_eq!(
        serde_json::from_str::<SyncFilter>(&rt_json).expect("deser filter"),
        filter_with_empty_scopes
    );
}
