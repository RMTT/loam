//! Trait-only [`PayloadCipher`] seam, [`EncryptionContext`], and canonical metadata-bound AAD
//! helpers for **Authority** payload encryption.
//!
//! Loam ships no built-in encryption algorithm, key provider, or crypto crate dependencies. Host
//! applications implement [`PayloadCipher`] to choose their own AEAD scheme, nonce derivation, and
//! key management (single workspace key or per-`(collection, scope)` keys).

use rand::RngCore;
use rand::rngs::OsRng;

use crate::clock::{Hlc, NodeId};
use crate::codec::{decode_doc_op, put_len, put_str};
use crate::error::CoreError;
use crate::map::{MapDelta, MapKey, MapOp, check_map_depth};
use crate::merkle::{
    DocOpKindMeta, DocOpMeta, FieldOpMeta, MapKeyOpKind, MapKeyOpMeta, compute_payload_commitment,
};
use crate::model::{Cid, DocOp, Value};

/// Domain separation tag for regular **EventBlock** per-**Document** payload encryption.
pub const DOMAIN_TAG_DOC: u32 = 1;

/// Domain separation tag for optional `CompactedDocCheckpoint` payload encryption.
pub const DOMAIN_TAG_CHECKPOINT: u32 = 2;

const AAD_DOMAIN_PREFIX: &[u8] = b"loam:aad:v1:";

/// Context supplied by Loam to [`PayloadCipher::encrypt_doc`] and [`PayloadCipher::decrypt_doc`]
/// so host applications can derive unique nonces and select keys per `(collection, scope)`.
///
/// # Examples
///
/// ```
/// use loam_core::{Cid, DOMAIN_TAG_DOC, EncryptionContext, Hlc, NodeId};
///
/// let ctx = EncryptionContext {
///     cid: Cid([1u8; 32]),
///     hlc_ts: Hlc::new(1_000, 0),
///     node_id: NodeId([2u8; 32]),
///     collection: "tasks",
///     doc_id: "t1",
///     scope: Some("proj:A"),
///     block_nonce: [3u8; 16],
///     doc_index: 0,
///     domain_tag: DOMAIN_TAG_DOC,
/// };
/// assert_eq!(ctx.domain_tag, DOMAIN_TAG_DOC);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionContext<'a> {
    /// Global canonical content identifier of the enclosing **EventBlock**.
    pub cid: Cid,
    /// Hybrid Logical Clock timestamp of the **EventBlock**.
    pub hlc_ts: Hlc,
    /// Originating replica identity of the **EventBlock**.
    pub node_id: NodeId,
    /// Target **Collection** name.
    pub collection: &'a str,
    /// Target **Document** primary key (`_id`).
    pub doc_id: &'a str,
    /// Immutable routing **Scope** value when the **Collection** is scoped.
    pub scope: Option<&'a str>,
    /// Fresh 16-byte CSPRNG nonce shared across documents in one **EventBlock**.
    pub block_nonce: [u8; 16],
    /// Zero-based original index of this **Document** inside `EventBlockMeta::docs`.
    pub doc_index: u32,
    /// Domain separation tag ([`DOMAIN_TAG_DOC`] or [`DOMAIN_TAG_CHECKPOINT`]).
    pub domain_tag: u32,
}

/// Application-supplied cryptographic seam for transforming per-**Document** payloads and hashing
/// `LoamMap` delta key paths before **Authority** transit.
///
/// Implementations must ensure unique `(key, nonce)` pairs per encryption (e.g., deriving nonces
/// from `(ctx.block_nonce, ctx.doc_index, ctx.domain_tag)`) and authenticate `aad`.
pub trait PayloadCipher: Send + Sync {
    /// Encrypts `plaintext` (`payload_salt || doc_op_bytes`) binding `aad` (e.g., via AEAD).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Crypto`] if encryption fails or no key is available for `ctx`.
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError>;

    /// Decrypts and authenticates `ciphertext` against `aad`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Crypto`] if authentication, key lookup, or decryption fails.
    fn decrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError>;

    /// Computes a deterministic 16-byte keyed hash for a `LoamMap` key path within
    /// `(collection, scope)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Crypto`] if key lookup or PRF computation fails.
    // TODO: Consider removing `hash_map_path` (plus `MapKeyOpMeta` / `MapKeyOpKind` and nested
    // `parent_hashes` dominance in `BlindCrdtEngine`): it is unused by `Collection + Scope` partial
    // sync and only supports automatic per-key GC of `MapDelta` chunks. Treat `MapDelta` chunks as
    // opaque on the Authority and reclaim them via `MapFull` / `Null` overwrite, `DeleteDoc`, or
    // client-uploaded `CompactedDocCheckpoint` to simplify `PayloadCipher`, codecs, OpenAPI, and
    // `BlindCrdtEngine` while keeping full map-key confidentiality (trade-off: repeated `MapDelta`
    // edits to the same key accumulate until folded by a checkpoint or full overwrite).
    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError>;

    // TODO: Design note — evaluate per-Document vs. per-`(collection, scope)` encryption:
    // - Per-Document + batch `encrypt_docs`/`decrypt_docs` (replacing `encrypt_doc`/`decrypt_doc`)
    //   captures `(collection, scope)` locality, KMS/HSM batching, and parallelism while keeping
    //   fine-grained Authority Blind CRDT GC, Merkle slicing, and OpenAPI v1 intact.
    // - Per-`(collection, scope)` encryption yields 1 AEAD/ciphertext per `(collection, scope)`
    //   slice per EventBlock and smaller Merkle trees (since `SyncFilter` never slices inside a
    //   scope), at the cost of Blind CRDT GC pinning: 1 live doc pins an uncompacted multi-doc
    //   slice on the Authority until overwritten or folded by a checkpoint.
}

/// Generates a fresh 16-byte random salt or `block_nonce` using the OS CSPRNG.
#[must_use]
pub fn generate_random_nonce() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Builds canonical AEAD Associated Data binding all plaintext **Document** metadata (including
/// `cid`, `hlc_ts`, `node_id`, `collection`, `doc_id`, `scope`, `op_kind`, `FieldOpMeta`,
/// `MapKeyOpMeta`, and `payload_commitment`).
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if any string or metadata list exceeds `u32::MAX`.
pub fn canonical_doc_aad(
    cid: Cid,
    hlc_ts: Hlc,
    node_id: NodeId,
    doc_meta: &DocOpMeta,
) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(AAD_DOMAIN_PREFIX);
    buf.extend_from_slice(&cid.0);
    buf.extend_from_slice(&hlc_ts.to_bytes());
    buf.extend_from_slice(&node_id.0);
    put_str(&mut buf, &doc_meta.collection)?;
    put_str(&mut buf, &doc_meta.doc_id)?;
    match &doc_meta.scope {
        None => buf.push(0),
        Some(scope) => {
            buf.push(1);
            put_str(&mut buf, scope)?;
        }
    }
    buf.push(doc_meta.op_kind.tag());
    encode_field_op_metas_for_aad(&mut buf, doc_meta.op_kind.fields())?;
    buf.extend_from_slice(&doc_meta.payload_commitment);
    Ok(buf)
}

fn encode_field_op_metas_for_aad(
    buf: &mut Vec<u8>,
    fields: &[FieldOpMeta],
) -> Result<(), CoreError> {
    put_len(buf, fields.len())?;
    for field in fields {
        put_str(buf, field.name())?;
        buf.push(field.kind_tag());
        if let FieldOpMeta::MapDelta {
            ensure_map, ops, ..
        } = field
        {
            buf.push(u8::from(*ensure_map));
            put_len(buf, ops.len())?;
            for op in ops {
                buf.extend_from_slice(&op.key_hash);
                put_len(buf, op.parent_hashes.len())?;
                for parent in &op.parent_hashes {
                    buf.extend_from_slice(parent);
                }
                buf.push(op.kind.tag());
            }
        }
    }
    Ok(())
}

/// Computes strictly sorted, opaque 16-byte [`MapKeyOpMeta`] entries for a [`MapDelta`] via
/// [`PayloadCipher::hash_map_path`].
///
/// # Errors
///
/// Returns [`CoreError::Crypto`] if `cipher.hash_map_path` fails, or
/// [`CoreError::InvalidEncoding`] if two distinct key paths collide on the same 16-byte hash.
pub fn build_map_key_op_metas(
    cipher: &dyn PayloadCipher,
    collection: &str,
    scope: Option<&str>,
    doc_id: &str,
    field_name: &str,
    delta: &MapDelta,
) -> Result<Vec<MapKeyOpMeta>, CoreError> {
    let mut out = Vec::new();
    let mut path = Vec::new();
    let mut parent_hashes = Vec::new();
    collect_map_key_op_metas(
        cipher,
        collection,
        scope,
        doc_id,
        field_name,
        delta,
        &mut path,
        &mut parent_hashes,
        &mut out,
    )?;
    out.sort_unstable_by_key(|m| m.key_hash);
    if out.windows(2).any(|w| w[0].key_hash == w[1].key_hash) {
        return Err(CoreError::InvalidEncoding(format!(
            "duplicate 16-byte map key_hash in '{collection}.{doc_id}.{field_name}'"
        )));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn collect_map_key_op_metas<'a>(
    cipher: &dyn PayloadCipher,
    collection: &str,
    scope: Option<&str>,
    doc_id: &str,
    field_name: &str,
    delta: &'a MapDelta,
    path: &mut Vec<&'a MapKey>,
    parent_hashes: &mut Vec<[u8; 16]>,
    out: &mut Vec<MapKeyOpMeta>,
) -> Result<(), CoreError> {
    check_map_depth(parent_hashes.len(), "MapDelta")?;
    for (key, op) in &delta.ops {
        path.push(key);
        let key_hash = cipher.hash_map_path(collection, scope, doc_id, field_name, path)?;
        match op {
            MapOp::Remove => {
                out.push(MapKeyOpMeta {
                    key_hash,
                    parent_hashes: parent_hashes.clone(),
                    kind: MapKeyOpKind::Remove,
                });
            }
            MapOp::Set(Value::Map(_)) => {
                out.push(MapKeyOpMeta {
                    key_hash,
                    parent_hashes: parent_hashes.clone(),
                    kind: MapKeyOpKind::SetMap,
                });
            }
            MapOp::Set(_) => {
                out.push(MapKeyOpMeta {
                    key_hash,
                    parent_hashes: parent_hashes.clone(),
                    kind: MapKeyOpKind::SetScalar,
                });
            }
            MapOp::Patch(child) => {
                if child.ensure_map || child.ops.is_empty() {
                    out.push(MapKeyOpMeta {
                        key_hash,
                        parent_hashes: parent_hashes.clone(),
                        kind: MapKeyOpKind::SetMap,
                    });
                }
                parent_hashes.push(key_hash);
                collect_map_key_op_metas(
                    cipher,
                    collection,
                    scope,
                    doc_id,
                    field_name,
                    child,
                    path,
                    parent_hashes,
                    out,
                )?;
                parent_hashes.pop();
            }
        }
        path.pop();
    }
    Ok(())
}

/// Validates commitment integrity and encrypts `payload_salt || doc_op_bytes` with canonical
/// metadata-bound AAD via [`PayloadCipher::encrypt_doc`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `doc_meta` is `DeleteDoc` or context mismatches,
/// [`CoreError::CidMismatch`] if `payload_commitment` disagrees with `payload_salt || doc_op_bytes`,
/// or [`CoreError::Crypto`] if encryption fails.
pub fn seal_doc_payload(
    cipher: &dyn PayloadCipher,
    ctx: &EncryptionContext<'_>,
    doc_meta: &DocOpMeta,
    payload_salt: [u8; 16],
    doc_op_bytes: &[u8],
) -> Result<Vec<u8>, CoreError> {
    validate_ctx_matches_meta(ctx, doc_meta)?;
    if matches!(doc_meta.op_kind, DocOpKindMeta::DeleteDoc) {
        return Err(CoreError::InvalidEncoding(
            "DeleteDoc has no encryptable payload".to_string(),
        ));
    }
    if compute_payload_commitment(payload_salt, doc_op_bytes) != doc_meta.payload_commitment {
        return Err(CoreError::CidMismatch);
    }
    let aad = canonical_doc_aad(ctx.cid, ctx.hlc_ts, ctx.node_id, doc_meta)?;
    let mut plaintext = Vec::with_capacity(16usize.saturating_add(doc_op_bytes.len()));
    plaintext.extend_from_slice(&payload_salt);
    plaintext.extend_from_slice(doc_op_bytes);
    cipher.encrypt_doc(ctx, &plaintext, &aad)
}

/// Decrypts, authenticates, verifies `payload_commitment`, decodes [`DocOp`], and checks full
/// structural consistency against `doc_meta` (including `MapKeyOpMeta` digests when present).
///
/// # Errors
///
/// Returns [`CoreError::Crypto`] if decryption/AAD verification fails,
/// [`CoreError::CidMismatch`] if the decrypted commitment disagrees with `doc_meta`, or
/// [`CoreError::InvalidEncoding`] if the decoded `DocOp` does not match `doc_meta`.
pub fn open_doc_payload(
    cipher: &dyn PayloadCipher,
    ctx: &EncryptionContext<'_>,
    doc_meta: &DocOpMeta,
    ciphertext: &[u8],
) -> Result<([u8; 16], DocOp), CoreError> {
    validate_ctx_matches_meta(ctx, doc_meta)?;
    if matches!(doc_meta.op_kind, DocOpKindMeta::DeleteDoc) {
        return Err(CoreError::InvalidEncoding(
            "DeleteDoc has no decryptable payload".to_string(),
        ));
    }
    let aad = canonical_doc_aad(ctx.cid, ctx.hlc_ts, ctx.node_id, doc_meta)?;
    let plaintext = cipher.decrypt_doc(ctx, ciphertext, &aad)?;
    if plaintext.len() < 16 {
        return Err(CoreError::InvalidEncoding(format!(
            "decrypted payload shorter than 16-byte salt ({} bytes)",
            plaintext.len()
        )));
    }
    let mut payload_salt = [0u8; 16];
    payload_salt.copy_from_slice(&plaintext[..16]);
    let doc_op_bytes = &plaintext[16..];
    if compute_payload_commitment(payload_salt, doc_op_bytes) != doc_meta.payload_commitment {
        return Err(CoreError::CidMismatch);
    }
    let op = decode_doc_op(doc_op_bytes)?;
    verify_doc_op_matches_meta(cipher, doc_meta, &op)?;
    Ok((payload_salt, op))
}

fn validate_ctx_matches_meta(
    ctx: &EncryptionContext<'_>,
    doc_meta: &DocOpMeta,
) -> Result<(), CoreError> {
    if ctx.collection != doc_meta.collection
        || ctx.doc_id != doc_meta.doc_id
        || ctx.scope != doc_meta.scope.as_deref()
    {
        return Err(CoreError::InvalidEncoding(
            "EncryptionContext does not match DocOpMeta identity".to_string(),
        ));
    }
    Ok(())
}

/// Verifies that a decoded [`DocOp`] matches `doc_meta`'s operation kind, sorted field names,
/// field kinds, `ensure_map` flags, and `MapKeyOpMeta` hashes (when populated in `doc_meta`).
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if any structural field or hash mismatches, or
/// [`CoreError::Crypto`] if `cipher.hash_map_path` fails.
pub fn verify_doc_op_matches_meta(
    cipher: &dyn PayloadCipher,
    doc_meta: &DocOpMeta,
    op: &DocOp,
) -> Result<(), CoreError> {
    match (&doc_meta.op_kind, op) {
        (DocOpKindMeta::DeleteDoc, DocOp::DeleteDoc) => Ok(()),
        (DocOpKindMeta::Upsert(meta_fields), DocOp::Upsert(fields)) => {
            let expected = DocOpMeta::field_metas_for_upsert(fields);
            if meta_fields != &expected {
                return Err(CoreError::InvalidEncoding(
                    "decrypted DocOp::Upsert fields do not match DocOpMeta".to_string(),
                ));
            }
            Ok(())
        }
        (DocOpKindMeta::Patch(meta_fields), DocOp::Patch { fields, maps }) => {
            let mut actual = DocOpMeta::field_metas_for_upsert(fields);
            for (name, delta) in maps {
                let ops = build_map_key_op_metas(
                    cipher,
                    &doc_meta.collection,
                    doc_meta.scope.as_deref(),
                    &doc_meta.doc_id,
                    name,
                    delta,
                )?;
                actual.push(FieldOpMeta::MapDelta {
                    name: name.clone(),
                    ensure_map: delta.ensure_map,
                    ops,
                });
            }
            actual.sort_unstable_by(|a, b| a.name().cmp(b.name()));
            if meta_fields != &actual {
                return Err(CoreError::InvalidEncoding(
                    "decrypted DocOp::Patch fields or MapKeyOpMeta do not match DocOpMeta"
                        .to_string(),
                ));
            }
            Ok(())
        }
        _ => Err(CoreError::InvalidEncoding(
            "decrypted DocOp variant does not match DocOpMeta op_kind".to_string(),
        )),
    }
}

/// Utility helper for encoding a single [`DocOp`] payload for commitment verification.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if encoding fails.
pub fn encode_doc_op_bytes(op: &DocOp) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::new();
    crate::codec::encode_doc_op(&mut buf, op)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::map::MAX_MAP_DEPTH;
    use crate::merkle::MapKeyOpKind;

    struct DummyHashCipher {
        secret: u8,
    }

    impl PayloadCipher for DummyHashCipher {
        fn encrypt_doc(
            &self,
            ctx: &EncryptionContext<'_>,
            plaintext: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            let mut h = Sha256::new();
            h.update([self.secret]);
            h.update(ctx.block_nonce);
            h.update(ctx.doc_index.to_be_bytes());
            h.update(ctx.domain_tag.to_be_bytes());
            h.update(aad);
            let tag: [u8; 32] = h.finalize().into();
            let mut out = Vec::with_capacity(plaintext.len() + 32);
            out.extend_from_slice(plaintext);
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
                return Err(CoreError::Crypto("truncated".to_string()));
            }
            let (pt, tag) = ciphertext.split_at(ciphertext.len() - 32);
            let mut h = Sha256::new();
            h.update([self.secret]);
            h.update(ctx.block_nonce);
            h.update(ctx.doc_index.to_be_bytes());
            h.update(ctx.domain_tag.to_be_bytes());
            h.update(aad);
            let expected: [u8; 32] = h.finalize().into();
            if tag != expected {
                return Err(CoreError::Crypto("tag mismatch".to_string()));
            }
            Ok(pt.to_vec())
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
            h.update([self.secret]);
            h.update(collection.as_bytes());
            h.update(scope.unwrap_or("").as_bytes());
            h.update(doc_id.as_bytes());
            h.update(field_name.as_bytes());
            for seg in path {
                let mut seg_buf = Vec::new();
                crate::codec::encode_map_key(&mut seg_buf, seg)?;
                h.update(seg_buf);
            }
            let digest = h.finalize();
            let mut out = [0u8; 16];
            out.copy_from_slice(&digest[..16]);
            Ok(out)
        }
    }

    struct CollidingCipher;

    impl PayloadCipher for CollidingCipher {
        fn encrypt_doc(
            &self,
            _ctx: &EncryptionContext<'_>,
            plaintext: &[u8],
            _aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            Ok(plaintext.to_vec())
        }

        fn decrypt_doc(
            &self,
            _ctx: &EncryptionContext<'_>,
            ciphertext: &[u8],
            _aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            Ok(ciphertext.to_vec())
        }

        fn hash_map_path(
            &self,
            _collection: &str,
            _scope: Option<&str>,
            _doc_id: &str,
            _field_name: &str,
            _path: &[&MapKey],
        ) -> Result<[u8; 16], CoreError> {
            Ok([0xAA; 16])
        }
    }

    #[test]
    fn domain_tags_produce_distinct_ciphertexts_and_delete_doc_is_rejected() {
        let cipher = DummyHashCipher { secret: 7 };
        let delete_meta = DocOpMeta {
            collection: "tasks".to_string(),
            doc_id: "t1".to_string(),
            scope: Some("proj:A".to_string()),
            op_kind: DocOpKindMeta::DeleteDoc,
            payload_commitment: [0u8; 32],
        };
        let del_ctx = EncryptionContext {
            cid: Cid([1u8; 32]),
            hlc_ts: Hlc::new(100, 0),
            node_id: NodeId([2u8; 32]),
            collection: "tasks",
            doc_id: "t1",
            scope: Some("proj:A"),
            block_nonce: [3u8; 16],
            doc_index: 0,
            domain_tag: DOMAIN_TAG_DOC,
        };
        assert!(matches!(
            seal_doc_payload(&cipher, &del_ctx, &delete_meta, [4u8; 16], &[]),
            Err(CoreError::InvalidEncoding(_))
        ));
        assert!(matches!(
            open_doc_payload(&cipher, &del_ctx, &delete_meta, &[]),
            Err(CoreError::InvalidEncoding(_))
        ));

        let op = DocOp::Upsert(std::collections::BTreeMap::from([(
            "done".to_string(),
            Value::Bool(true),
        )]));
        let op_bytes = encode_doc_op_bytes(&op).unwrap();
        let salt = [9u8; 16];
        let meta = DocOpMeta {
            collection: "tasks".to_string(),
            doc_id: "t1".to_string(),
            scope: Some("proj:A".to_string()),
            op_kind: DocOpKindMeta::Upsert(vec![FieldOpMeta::Scalar {
                name: "done".to_string(),
            }]),
            payload_commitment: compute_payload_commitment(salt, &op_bytes),
        };
        let ct_doc = seal_doc_payload(&cipher, &del_ctx, &meta, salt, &op_bytes).unwrap();
        let mut ckpt_ctx = del_ctx;
        ckpt_ctx.domain_tag = DOMAIN_TAG_CHECKPOINT;
        let ct_ckpt = seal_doc_payload(&cipher, &ckpt_ctx, &meta, salt, &op_bytes).unwrap();
        assert_ne!(ct_doc, ct_ckpt);
        assert!(matches!(
            open_doc_payload(&cipher, &ckpt_ctx, &meta, &ct_doc),
            Err(CoreError::Crypto(_))
        ));
    }

    #[test]
    fn canonical_aad_changes_for_every_metadata_field() {
        let base_meta = DocOpMeta {
            collection: "tasks".to_string(),
            doc_id: "t1".to_string(),
            scope: Some("proj:A".to_string()),
            op_kind: DocOpKindMeta::Patch(vec![FieldOpMeta::MapDelta {
                name: "attrs".to_string(),
                ensure_map: false,
                ops: vec![MapKeyOpMeta {
                    key_hash: [1u8; 16],
                    parent_hashes: vec![[2u8; 16]],
                    kind: MapKeyOpKind::SetScalar,
                }],
            }]),
            payload_commitment: [5u8; 32],
        };
        let base_cid = Cid([10u8; 32]);
        let base_hlc = Hlc::new(1_000, 1);
        let base_node = NodeId([20u8; 32]);
        let base_aad = canonical_doc_aad(base_cid, base_hlc, base_node, &base_meta).unwrap();

        assert_ne!(
            base_aad,
            canonical_doc_aad(Cid([11u8; 32]), base_hlc, base_node, &base_meta).unwrap()
        );
        assert_ne!(
            base_aad,
            canonical_doc_aad(base_cid, Hlc::new(1_000, 2), base_node, &base_meta).unwrap()
        );
        assert_ne!(
            base_aad,
            canonical_doc_aad(base_cid, base_hlc, NodeId([21u8; 32]), &base_meta).unwrap()
        );

        let mut changed = base_meta.clone();
        changed.scope = Some("proj:B".to_string());
        assert_ne!(
            base_aad,
            canonical_doc_aad(base_cid, base_hlc, base_node, &changed).unwrap()
        );

        let mut changed = base_meta.clone();
        changed.payload_commitment = [6u8; 32];
        assert_ne!(
            base_aad,
            canonical_doc_aad(base_cid, base_hlc, base_node, &changed).unwrap()
        );

        let mut changed = base_meta;
        if let DocOpKindMeta::Patch(ref mut fields) = changed.op_kind
            && let FieldOpMeta::MapDelta { ref mut ops, .. } = fields[0]
        {
            ops[0].kind = MapKeyOpKind::Remove;
        }
        assert_ne!(
            base_aad,
            canonical_doc_aad(base_cid, base_hlc, base_node, &changed).unwrap()
        );
    }

    #[test]
    fn build_map_key_op_metas_rejects_duplicate_key_hashes() {
        let delta = MapDelta::new().set("a", 1_i64).set("b", 2_i64);
        let err = build_map_key_op_metas(&CollidingCipher, "tasks", None, "t1", "meta", &delta)
            .expect_err("colliding 16-byte key hashes must fail");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));
    }

    #[test]
    fn build_map_key_op_metas_rejects_nesting_beyond_max_map_depth() {
        let mut delta = MapDelta::new().set("leaf", 1_i64);
        for depth in 0..MAX_MAP_DEPTH {
            delta = MapDelta::new().patch(format!("lvl{depth}"), delta);
        }
        let err = build_map_key_op_metas(
            &DummyHashCipher { secret: 3 },
            "tasks",
            None,
            "t1",
            "meta",
            &delta,
        )
        .expect_err("MapDelta nested past MAX_MAP_DEPTH must fail");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));
    }
}
