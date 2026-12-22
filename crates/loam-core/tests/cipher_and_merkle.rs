use std::collections::BTreeMap;

use loam_core::codec::{BinaryReader, encode_map_key};
use loam_core::{
    CoreError, DocOp, DocOpKindMeta, DocOpMeta, DocPayload, DocsMerkleProof, EncryptionContext,
    EventBlock, EventBlockMeta, FieldOpMeta, Hlc, Id, LoamMap, MapDelta, MapKey, MapKeyOpKind,
    NodeId, PayloadCipher, Value, build_docs_merkle_proof, decode_doc_op, decode_doc_op_meta,
    decode_event_block, decode_event_block_meta, decode_merkle_proof, encode_doc_op,
    encode_doc_op_meta, encode_event_block, encode_event_block_meta, encode_merkle_proof,
    generate_random_nonce, verify_event_block_envelope_header,
};
use sha2::{Digest, Sha256};

/// Test-only mock `PayloadCipher` using SHA-256 keystream XOR + SHA-256 MAC tag.
///
/// Supports per-`(collection, scope)` keys and key rotation without pulling any external crypto
/// crates into Loam.
struct FixtureCipher {
    default_key: [u8; 32],
    scoped_keys: BTreeMap<(String, Option<String>), [u8; 32]>,
}

impl FixtureCipher {
    fn new(seed: u8) -> Self {
        Self {
            default_key: [seed; 32],
            scoped_keys: BTreeMap::new(),
        }
    }

    fn with_key(mut self, collection: &str, scope: Option<&str>, seed: u8) -> Self {
        self.scoped_keys.insert(
            (collection.to_string(), scope.map(str::to_owned)),
            [seed; 32],
        );
        self
    }

    fn key_for(&self, collection: &str, scope: Option<&str>) -> [u8; 32] {
        self.scoped_keys
            .get(&(collection.to_string(), scope.map(str::to_owned)))
            .copied()
            .unwrap_or(self.default_key)
    }

    fn keystream(
        key: [u8; 32],
        nonce: [u8; 16],
        doc_index: u32,
        domain_tag: u32,
        len: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut counter = 0u64;
        while out.len() < len {
            let mut h = Sha256::new();
            h.update(b"fixture:ks:");
            h.update(key);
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

    fn mac(
        key: [u8; 32],
        ctx: &EncryptionContext<'_>,
        aad: &[u8],
        ciphertext_body: &[u8],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"fixture:mac:");
        h.update(key);
        h.update(ctx.block_nonce);
        h.update(ctx.doc_index.to_be_bytes());
        h.update(ctx.domain_tag.to_be_bytes());
        h.update((aad.len() as u64).to_be_bytes());
        h.update(aad);
        h.update(ciphertext_body);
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
        let key = self.key_for(ctx.collection, ctx.scope);
        let ks = Self::keystream(
            key,
            ctx.block_nonce,
            ctx.doc_index,
            ctx.domain_tag,
            plaintext.len(),
        );
        let mut out: Vec<u8> = plaintext.iter().zip(ks).map(|(p, k)| p ^ k).collect();
        let tag = Self::mac(key, ctx, aad, &out);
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
            return Err(CoreError::Crypto("ciphertext too short".to_string()));
        }
        let (body, tag) = ciphertext.split_at(ciphertext.len() - 32);
        let key = self.key_for(ctx.collection, ctx.scope);
        let expected = Self::mac(key, ctx, aad, body);
        if tag != expected {
            return Err(CoreError::Crypto(
                "AAD or ciphertext MAC mismatch".to_string(),
            ));
        }
        let ks = Self::keystream(
            key,
            ctx.block_nonce,
            ctx.doc_index,
            ctx.domain_tag,
            body.len(),
        );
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
        let key = self.key_for(collection, scope);
        let mut h = Sha256::new();
        h.update(b"fixture:mappath:");
        h.update(key);
        h.update((collection.len() as u32).to_be_bytes());
        h.update(collection.as_bytes());
        h.update((scope.unwrap_or("").len() as u32).to_be_bytes());
        h.update(scope.unwrap_or("").as_bytes());
        h.update((doc_id.len() as u32).to_be_bytes());
        h.update(doc_id.as_bytes());
        h.update((field_name.len() as u32).to_be_bytes());
        h.update(field_name.as_bytes());
        for seg in path {
            let mut seg_buf = Vec::new();
            encode_map_key(&mut seg_buf, seg)?;
            h.update((seg_buf.len() as u32).to_be_bytes());
            h.update(seg_buf);
        }
        let digest = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Ok(out)
    }
}

fn sample_multi_doc_block() -> EventBlock {
    let mut nested = MapDelta::new();
    nested = nested.set("theme", "dark");
    let map_delta = MapDelta::new().patch("ui", nested).remove("legacy");

    let mut full_map = LoamMap::new();
    full_map.insert(MapKey::from("role"), Value::from("admin"));

    let mutations = BTreeMap::from([
        (
            Id::raw("projects", "p1"),
            DocOp::Upsert(BTreeMap::from([
                ("name".to_string(), Value::from("Core")),
                ("meta".to_string(), Value::Map(full_map)),
            ])),
        ),
        (
            Id::raw("tasks", "t1"),
            DocOp::Patch {
                fields: BTreeMap::from([("done".to_string(), Value::Bool(true))]),
                maps: BTreeMap::from([("prefs".to_string(), map_delta)]),
            },
        ),
        (Id::raw("tasks", "t2"), DocOp::DeleteDoc),
        (
            Id::raw("tasks", "t3"),
            DocOp::Upsert(BTreeMap::from([("title".to_string(), Value::from("Ship"))])),
        ),
        (
            Id::raw("tasks", "t4"),
            DocOp::Upsert(BTreeMap::from([("title".to_string(), Value::from("Plan"))])),
        ),
    ]);
    let scopes = BTreeMap::from([
        (Id::raw("tasks", "t1"), "proj:A".to_string()),
        (Id::raw("tasks", "t2"), "proj:B".to_string()),
        (Id::raw("tasks", "t3"), "proj:A".to_string()),
        (Id::raw("tasks", "t4"), "proj:B".to_string()),
    ]);
    EventBlock::new_scoped(
        vec![loam_core::Cid([0x01; 32])],
        mutations,
        scopes,
        Hlc::new(1_700_000_000_000, 3),
        NodeId([0x09; 32]),
    )
    .expect("sample multi-doc block")
}

#[test]
fn cid_is_identical_across_plaintext_encrypted_and_key_rotation() {
    let block = sample_multi_doc_block();
    let cipher_v1 = FixtureCipher::new(0x10)
        .with_key("tasks", Some("proj:A"), 0x20)
        .with_key("tasks", Some("proj:B"), 0x30);
    let cipher_v2 = FixtureCipher::new(0x90)
        .with_key("tasks", Some("proj:A"), 0xA0)
        .with_key("tasks", Some("proj:B"), 0xB0);

    let nonce_v1 = generate_random_nonce();
    let (meta_v1, cts_v1) = block.to_encrypted_parts(&cipher_v1, nonce_v1).unwrap();
    assert_eq!(meta_v1.cid, block.cid);
    assert_eq!(cts_v1.len(), 4, "DeleteDoc emits no ciphertext");

    // Reconstruct from encrypted envelope with v1 keys.
    let decrypted_v1 =
        EventBlock::from_encrypted_parts(&meta_v1, None, nonce_v1, &cts_v1, &cipher_v1).unwrap();
    assert_eq!(decrypted_v1, block);

    // Re-encrypt under rotated v2 keys: CID stays identical while ciphertexts and map key hashes rotate.
    let nonce_v2 = generate_random_nonce();
    let (meta_v2, cts_v2) = decrypted_v1
        .to_encrypted_parts(&cipher_v2, nonce_v2)
        .unwrap();
    assert_eq!(meta_v2.cid, block.cid);
    assert_ne!(cts_v1[0], cts_v2[0]);

    // Check MapKeyOpMeta key hashes rotated and nested parent_hashes are populated.
    let patch_v1 = &meta_v1.docs[1];
    let patch_v2 = &meta_v2.docs[1];
    if let (DocOpKindMeta::Patch(f1), DocOpKindMeta::Patch(f2)) =
        (&patch_v1.op_kind, &patch_v2.op_kind)
        && let (FieldOpMeta::MapDelta { ops: o1, .. }, FieldOpMeta::MapDelta { ops: o2, .. }) =
            (&f1[1], &f2[1])
    {
        assert_eq!(o1.len(), 2);
        assert_ne!(o1[0].key_hash, o2[0].key_hash);
        assert!(o1.iter().any(|op| !op.parent_hashes.is_empty()));
        assert!(o1.iter().any(|op| op.kind == MapKeyOpKind::Remove));
    } else {
        panic!("expected Patch with MapDelta metadata");
    }

    let decrypted_v2 =
        EventBlock::from_encrypted_parts(&meta_v2, None, nonce_v2, &cts_v2, &cipher_v2).unwrap();
    assert_eq!(decrypted_v2, block);

    // Wrong key fails decryption cleanly.
    assert!(matches!(
        EventBlock::from_encrypted_parts(&meta_v2, None, nonce_v2, &cts_v2, &cipher_v1),
        Err(CoreError::Crypto(_))
    ));
}

#[test]
fn full_and_sliced_merkle_multiproofs_verify_without_metadata_leakage() {
    // 0-doc block: 0 proof hashes.
    let empty = EventBlock::new(
        Vec::new(),
        BTreeMap::new(),
        Hlc::new(10, 0),
        NodeId([1u8; 32]),
    )
    .unwrap();
    let empty_meta = empty.to_meta(None).unwrap();
    empty_meta.verify_full().unwrap();
    let empty_proof = build_docs_merkle_proof(&[], &[]).unwrap();
    assert!(empty_proof.sibling_hashes.is_empty());
    empty_meta.verify_sliced(&empty_proof).unwrap();

    // 1-doc block: 0 proof hashes.
    let single = EventBlock::new(
        Vec::new(),
        BTreeMap::from([(Id::raw("notes", "n1"), DocOp::DeleteDoc)]),
        Hlc::new(20, 0),
        NodeId([1u8; 32]),
    )
    .unwrap();
    assert_eq!(single.slice(|_, _| true).unwrap(), single);
    assert!(single.merkle_proof.is_none());

    // 2-doc block: slicing 1 doc needs exactly 1 sibling hash (32B).
    let two_doc = EventBlock::new(
        Vec::new(),
        BTreeMap::from([
            (
                Id::raw("tasks", "t1"),
                DocOp::Upsert(BTreeMap::from([("title".to_string(), Value::from("A"))])),
            ),
            (
                Id::raw("tasks", "t2"),
                DocOp::Upsert(BTreeMap::from([("title".to_string(), Value::from("B"))])),
            ),
        ]),
        Hlc::new(30, 0),
        NodeId([1u8; 32]),
    )
    .unwrap();
    let two_slice = two_doc.slice(|id, _| id.as_str() == "t1").unwrap();
    assert_eq!(two_slice.cid, two_doc.cid);
    assert_eq!(
        two_slice
            .merkle_proof
            .as_ref()
            .unwrap()
            .sibling_hashes
            .len(),
        1
    );
    assert_eq!(two_slice.mutations.len(), 1);

    // 5-doc odd-count block sliced to {projects:p1, tasks:t1, tasks:t3} (indices [0, 1, 3]).
    let block = sample_multi_doc_block();
    let cipher = FixtureCipher::new(0x10)
        .with_key("tasks", Some("proj:A"), 0x20)
        .with_key("tasks", Some("proj:B"), 0x30);
    let partial_cipher = FixtureCipher::new(0x10).with_key("tasks", Some("proj:A"), 0x20);
    let block_nonce = generate_random_nonce();
    let (full_meta, full_cts) = block.to_encrypted_parts(&cipher, block_nonce).unwrap();

    // Verify encrypted slicing uses original doc_index and requires NO key for proj:B.
    let all_leaves: Vec<[u8; 32]> = full_meta
        .docs
        .iter()
        .map(|d| d.compute_leaf_hash().unwrap())
        .collect();
    let selected_indices = [0u32, 1u32, 3u32];
    let proof = build_docs_merkle_proof(&all_leaves, &selected_indices).unwrap();
    let sliced_meta = EventBlockMeta {
        cid: full_meta.cid,
        hlc_ts: full_meta.hlc_ts,
        node_id: full_meta.node_id,
        parents: full_meta.parents.clone(),
        doc_count: full_meta.doc_count,
        docs: vec![
            full_meta.docs[0].clone(),
            full_meta.docs[1].clone(),
            full_meta.docs[3].clone(),
        ],
    };
    let sliced_cts = vec![
        full_cts[0].clone(),
        full_cts[1].clone(),
        full_cts[2].clone(),
    ];
    // Verify no proj:B metadata appears in sliced_meta.
    assert!(
        sliced_meta
            .docs
            .iter()
            .all(|d| d.scope.as_deref() != Some("proj:B"))
    );
    assert!(
        sliced_meta
            .docs
            .iter()
            .all(|d| d.doc_id != "t2" && d.doc_id != "t4")
    );

    let reconstructed = EventBlock::from_encrypted_parts(
        &sliced_meta,
        Some(proof),
        block_nonce,
        &sliced_cts,
        &partial_cipher,
    )
    .unwrap();
    assert_eq!(reconstructed.cid, block.cid);
    assert!(reconstructed.is_sliced());
    assert_eq!(reconstructed.mutations.len(), 3);

    // Sliced block cannot be re-encrypted for push.
    assert!(matches!(
        reconstructed.to_encrypted_parts(&partial_cipher, block_nonce),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Sliced plaintext block round-trips through wire codec and verify_event_block_envelope_header.
    let wire = encode_event_block(&reconstructed).unwrap();
    verify_event_block_envelope_header(reconstructed.cid, reconstructed.hlc_ts, &wire).unwrap();
    assert_eq!(decode_event_block(&wire).unwrap(), reconstructed);
}

#[test]
fn tamper_rejection_for_aad_ciphertext_salt_and_doc_op_meta() {
    let block = sample_multi_doc_block();
    let cipher = FixtureCipher::new(0x42);
    let nonce = generate_random_nonce();
    let (meta, cts) = block.to_encrypted_parts(&cipher, nonce).unwrap();

    // 1. Flip ciphertext byte.
    let mut bad_cts = cts.clone();
    bad_cts[0][0] ^= 0x01;
    assert!(matches!(
        EventBlock::from_encrypted_parts(&meta, None, nonce, &bad_cts, &cipher),
        Err(CoreError::Crypto(_))
    ));

    // 2. Tamper directly with every AAD field and assert AEAD authentication fails with CoreError::Crypto.
    let target_meta = &meta.docs[1];
    let target_ct = &cts[1];
    let base_ctx = EncryptionContext {
        cid: meta.cid,
        hlc_ts: meta.hlc_ts,
        node_id: meta.node_id,
        collection: &target_meta.collection,
        doc_id: &target_meta.doc_id,
        scope: target_meta.scope.as_deref(),
        block_nonce: nonce,
        doc_index: 1,
        domain_tag: loam_core::DOMAIN_TAG_DOC,
    };

    // cid
    let mut bad_ctx = base_ctx;
    bad_ctx.cid = loam_core::Cid([0xEE; 32]);
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &bad_ctx, target_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));
    // hlc_ts
    let mut bad_ctx = base_ctx;
    bad_ctx.hlc_ts = Hlc::new(meta.hlc_ts.physical_ms, meta.hlc_ts.counter + 1);
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &bad_ctx, target_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));
    // node_id
    let mut bad_ctx = base_ctx;
    bad_ctx.node_id = NodeId([0xFF; 32]);
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &bad_ctx, target_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));
    // collection
    let mut bad_doc_meta = target_meta.clone();
    bad_doc_meta.collection = "other_col".to_string();
    let mut bad_ctx = base_ctx;
    bad_ctx.collection = "other_col";
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &bad_ctx, &bad_doc_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));
    // doc_id
    let mut bad_doc_meta = target_meta.clone();
    bad_doc_meta.doc_id = "other_doc".to_string();
    let mut bad_ctx = base_ctx;
    bad_ctx.doc_id = "other_doc";
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &bad_ctx, &bad_doc_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));
    // scope
    let mut bad_doc_meta = target_meta.clone();
    bad_doc_meta.scope = Some("proj:OTHER".to_string());
    let mut bad_ctx = base_ctx;
    bad_ctx.scope = Some("proj:OTHER");
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &bad_ctx, &bad_doc_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));
    // op_kind (Patch -> Upsert with same field names)
    let mut bad_doc_meta = target_meta.clone();
    if let DocOpKindMeta::Patch(fields) = bad_doc_meta.op_kind {
        let stripped = fields
            .into_iter()
            .map(|f| FieldOpMeta::Scalar {
                name: f.name().to_string(),
            })
            .collect();
        bad_doc_meta.op_kind = DocOpKindMeta::Upsert(stripped);
    }
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &base_ctx, &bad_doc_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));
    // field name
    let mut bad_doc_meta = target_meta.clone();
    if let DocOpKindMeta::Patch(ref mut fields) = bad_doc_meta.op_kind
        && let FieldOpMeta::Scalar { ref mut name } = fields[0]
    {
        *name = "renamed".to_string();
        fields.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    }
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &base_ctx, &bad_doc_meta, target_ct),
        Err(CoreError::Crypto(_))
    ));

    // MapKeyOpMeta (outside Cid Merkle root, so verify_full passes while AAD decrypt MUST fail!)
    let mut bad_meta = meta.clone();
    if let DocOpKindMeta::Patch(ref mut fields) = bad_meta.docs[1].op_kind
        && let FieldOpMeta::MapDelta { ref mut ops, .. } = fields[1]
    {
        ops[0].key_hash[0] ^= 0xAA;
        ops.sort_unstable_by_key(|m| m.key_hash);
    }
    bad_meta.verify_full().unwrap();
    assert!(matches!(
        EventBlock::from_encrypted_parts(&bad_meta, None, nonce, &cts, &cipher),
        Err(CoreError::Crypto(_))
    ));

    // 3. Re-encrypt mismatched payload_salt (fails payload_commitment check inside open_doc_payload).
    let mut bad_salt_meta = meta.clone();
    bad_salt_meta.docs[0].payload_commitment[0] ^= 0x01;
    let fake_ctx = EncryptionContext {
        cid: bad_salt_meta.cid,
        hlc_ts: bad_salt_meta.hlc_ts,
        node_id: bad_salt_meta.node_id,
        collection: &bad_salt_meta.docs[0].collection,
        doc_id: &bad_salt_meta.docs[0].doc_id,
        scope: bad_salt_meta.docs[0].scope.as_deref(),
        block_nonce: nonce,
        doc_index: 0,
        domain_tag: loam_core::DOMAIN_TAG_DOC,
    };
    let fake_aad = loam_core::canonical_doc_aad(
        fake_ctx.cid,
        fake_ctx.hlc_ts,
        fake_ctx.node_id,
        &bad_salt_meta.docs[0],
    )
    .unwrap();
    let mut bad_salt_pt = vec![0x77u8; 16];
    encode_doc_op(
        &mut bad_salt_pt,
        &block.mutations[&Id::raw("projects", "p1")],
    )
    .unwrap();
    let forged_ct = cipher
        .encrypt_doc(&fake_ctx, &bad_salt_pt, &fake_aad)
        .unwrap();
    // Manually check open_doc_payload rejects mismatched commitment even with valid AEAD tag.
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &fake_ctx, &bad_salt_meta.docs[0], &forged_ct),
        Err(CoreError::CidMismatch)
    ));

    // 4. Structural DocOp vs DocOpMeta mismatch (valid AEAD + valid commitment, wrong op_kind).
    let wrong_op = DocOp::Upsert(BTreeMap::from([("other".to_string(), Value::Bool(false))]));
    let wrong_op_bytes = loam_core::encode_doc_op_bytes(&wrong_op).unwrap();
    let salt = [0x33u8; 16];
    let mismatched_meta = DocOpMeta {
        collection: "tasks".to_string(),
        doc_id: "t9".to_string(),
        scope: Some("proj:A".to_string()),
        op_kind: DocOpKindMeta::Upsert(vec![FieldOpMeta::Scalar {
            name: "title".to_string(),
        }]),
        payload_commitment: loam_core::compute_payload_commitment(salt, &wrong_op_bytes),
    };
    let ctx = EncryptionContext {
        cid: meta.cid,
        hlc_ts: meta.hlc_ts,
        node_id: meta.node_id,
        collection: "tasks",
        doc_id: "t9",
        scope: Some("proj:A"),
        block_nonce: nonce,
        doc_index: 0,
        domain_tag: loam_core::DOMAIN_TAG_DOC,
    };
    let aad =
        loam_core::canonical_doc_aad(ctx.cid, ctx.hlc_ts, ctx.node_id, &mismatched_meta).unwrap();
    let mut pt = salt.to_vec();
    pt.extend_from_slice(&wrong_op_bytes);
    let ct = cipher.encrypt_doc(&ctx, &pt, &aad).unwrap();
    assert!(matches!(
        loam_core::open_doc_payload(&cipher, &ctx, &mismatched_meta, &ct),
        Err(CoreError::InvalidEncoding(_))
    ));
}

#[test]
fn v1_binary_codecs_round_trip_meta_doc_op_and_merkle_proof() {
    let block = sample_multi_doc_block();
    let cipher = FixtureCipher::new(0x55);
    let meta = block.to_meta(Some(&cipher)).unwrap();

    // EventBlockMeta round-trip.
    let meta_bytes = encode_event_block_meta(&meta).unwrap();
    let decoded_meta = decode_event_block_meta(&meta_bytes).unwrap();
    assert_eq!(decoded_meta, meta);

    // Individual DocOpMeta round-trip.
    let mut doc_meta_buf = Vec::new();
    encode_doc_op_meta(&mut doc_meta_buf, &meta.docs[1]).unwrap();
    let mut reader = BinaryReader::new(&doc_meta_buf);
    assert_eq!(decode_doc_op_meta(&mut reader).unwrap(), meta.docs[1]);
    assert!(reader.is_empty());

    // Individual DocOp round-trip.
    let op = &block.mutations[&Id::raw("tasks", "t1")];
    let mut op_buf = Vec::new();
    encode_doc_op(&mut op_buf, op).unwrap();
    assert_eq!(&decode_doc_op(&op_buf).unwrap(), op);

    // DocsMerkleProof round-trip.
    let proof = DocsMerkleProof {
        leaf_indices: vec![0, 2, 4],
        sibling_hashes: vec![[0x11; 32], [0x22; 32]],
    };
    let mut proof_buf = Vec::new();
    encode_merkle_proof(&mut proof_buf, &proof).unwrap();
    let mut reader = BinaryReader::new(&proof_buf);
    assert_eq!(decode_merkle_proof(&mut reader).unwrap(), proof);
    assert!(reader.is_empty());

    // DocPayload (Plaintext and Encrypted) round-trip via serde_json.
    let plaintext = DocPayload::Plaintext {
        payload_salt: [0x44; 16],
        doc_op_bytes: op_buf,
    };
    let pt_json = serde_json::to_string(&plaintext).unwrap();
    assert_eq!(
        serde_json::from_str::<DocPayload>(&pt_json).unwrap(),
        plaintext
    );

    let encrypted = DocPayload::Encrypted {
        block_nonce: [0x55; 16],
        ciphertext: vec![1, 2, 3, 4, 5],
    };
    let enc_json = serde_json::to_string(&encrypted).unwrap();
    assert_eq!(
        serde_json::from_str::<DocPayload>(&enc_json).unwrap(),
        encrypted
    );
}
