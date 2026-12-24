//! Plaintext **EventBlock** metadata, salted per-**Document** payload commitments,
//! `docs_merkle_root`, and compact `O(log m)` Merkle multiproof verification.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::clock::{Hlc, NodeId};
use crate::codec::{encode_parents, put_len, put_str};
use crate::error::CoreError;
use crate::model::{Cid, DocOp, Id, Value};

/// Operation kind for an opaque 16-byte keyed `LoamMap` delta key hash in [`MapKeyOpMeta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapKeyOpKind {
    /// Assigned a scalar (or `Null`) value.
    SetScalar,
    /// Assigned or asserted a nested `LoamMap`.
    SetMap,
    /// Removed via a deletion tombstone.
    Remove,
}

impl MapKeyOpKind {
    /// Returns the canonical wire tag byte for this operation kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SetScalar => 0,
            Self::SetMap => 1,
            Self::Remove => 2,
        }
    }

    /// Parses a wire tag byte into a [`MapKeyOpKind`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `tag` is unknown.
    pub fn from_tag(tag: u8) -> Result<Self, CoreError> {
        match tag {
            0 => Ok(Self::SetScalar),
            1 => Ok(Self::SetMap),
            2 => Ok(Self::Remove),
            other => Err(CoreError::InvalidEncoding(format!(
                "unknown MapKeyOpKind tag {other}"
            ))),
        }
    }
}

/// Plaintext keyed-hash metadata for a single mutated key path inside a `LoamMap` delta.
///
/// Carried in **Authority** push/pull envelopes (outside [`crate::EventBlock::cid`], inside AEAD
/// AAD) so the **Authority** can apply ADR 0007 nested-map dominance rules without reading key
/// names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapKeyOpMeta {
    /// Truncated 16-byte keyed PRF over canonical `(collection, scope, doc_id, field_name, path)`.
    pub key_hash: [u8; 16],
    /// Direct ancestor `key_hash`es from root down to this key's parent (empty for top-level).
    pub parent_hashes: Vec<[u8; 16]>,
    /// Key-level mutation kind.
    pub kind: MapKeyOpKind,
}

/// Plaintext field-level metadata carried inside [`DocOpMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldOpMeta {
    /// Scalar field assignment (or `Value::Null` overwrite on any field including maps).
    Scalar {
        /// Domain field name.
        name: String,
    },
    /// Full `LoamMap` replacement (zero per-key metadata exposed).
    MapFull {
        /// Domain field name.
        name: String,
    },
    /// Incremental `LoamMap` delta (`DocOp::Patch`).
    MapDelta {
        /// Domain field name.
        name: String,
        /// Mirrors [`crate::MapDelta::ensure_map`].
        ensure_map: bool,
        /// Sorted strictly ascending by [`MapKeyOpMeta::key_hash`] in **Authority** envelopes;
        /// may be empty in key-independent local metadata.
        ops: Vec<MapKeyOpMeta>,
    },
}

impl FieldOpMeta {
    /// Returns the domain field name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Scalar { name } | Self::MapFull { name } | Self::MapDelta { name, .. } => name,
        }
    }

    /// Returns the canonical wire kind tag (`0 = Scalar`, `1 = MapFull`, `2 = MapDelta`).
    #[must_use]
    pub const fn kind_tag(&self) -> u8 {
        match self {
            Self::Scalar { .. } => 0,
            Self::MapFull { .. } => 1,
            Self::MapDelta { .. } => 2,
        }
    }
}

/// Plaintext operation summary carried inside [`DocOpMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocOpKindMeta {
    /// Full **Document** deletion tombstone.
    DeleteDoc,
    /// Field upsert with field metadata sorted strictly by name.
    Upsert(Vec<FieldOpMeta>),
    /// Field patch with field and `LoamMap` metadata sorted strictly by name.
    Patch(Vec<FieldOpMeta>),
}

impl DocOpKindMeta {
    /// Returns the canonical wire tag (`0 = DeleteDoc`, `1 = Upsert`, `2 = Patch`).
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::DeleteDoc => 0,
            Self::Upsert(_) => 1,
            Self::Patch(_) => 2,
        }
    }

    /// Returns the sorted slice of field metadata entries (`&[]` for `DeleteDoc`).
    #[must_use]
    pub fn fields(&self) -> &[FieldOpMeta] {
        match self {
            Self::DeleteDoc => &[],
            Self::Upsert(fields) | Self::Patch(fields) => fields,
        }
    }
}

/// Plaintext per-**Document** metadata shared with the **Authority** and hashed into
/// `docs_merkle_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocOpMeta {
    /// Target **Collection** name.
    pub collection: String,
    /// Target **Document** primary key (`_id`).
    pub doc_id: String,
    /// Immutable plaintext routing **Scope** (`Some` iff the **Collection** is scoped).
    pub scope: Option<String>,
    /// Operation kind and sorted field metadata.
    pub op_kind: DocOpKindMeta,
    /// All-zero for `DeleteDoc`; `SHA-256("loam:doc:v1:" || payload_salt || doc_op_bytes)` otherwise.
    pub payload_commitment: [u8; 32],
}

impl DocOpMeta {
    pub(crate) fn field_metas_for_upsert(fields: &BTreeMap<String, Value>) -> Vec<FieldOpMeta> {
        fields
            .iter()
            .map(|(name, val)| match val {
                Value::Map(_) => FieldOpMeta::MapFull { name: name.clone() },
                _ => FieldOpMeta::Scalar { name: name.clone() },
            })
            .collect()
    }

    /// Builds key-independent [`DocOpMeta`] from a [`DocOp`] and its precomputed
    /// `payload_commitment` (leaving `MapDelta.ops` empty unless populated by a cipher).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `scope` is `Some("")` or `DocOp::Patch` has
    /// overlapping keys in `fields` and `maps`.
    pub fn from_doc_op(
        id: &Id,
        scope: Option<String>,
        op: &DocOp,
        payload_commitment: [u8; 32],
    ) -> Result<Self, CoreError> {
        if scope.as_deref() == Some("") {
            return Err(CoreError::InvalidEncoding(format!(
                "scope for '{}:{}' cannot be empty",
                id.collection(),
                id.as_str()
            )));
        }
        let op_kind = match op {
            DocOp::DeleteDoc => DocOpKindMeta::DeleteDoc,
            DocOp::Upsert(fields) => DocOpKindMeta::Upsert(Self::field_metas_for_upsert(fields)),
            DocOp::Patch { fields, maps } => {
                let mut metas = Self::field_metas_for_upsert(fields);
                for (name, delta) in maps {
                    if fields.contains_key(name) {
                        return Err(CoreError::InvalidEncoding(format!(
                            "DocOp::Patch field '{name}' cannot appear in both fields and maps"
                        )));
                    }
                    metas.push(FieldOpMeta::MapDelta {
                        name: name.clone(),
                        ensure_map: delta.ensure_map,
                        ops: Vec::new(),
                    });
                }
                metas.sort_unstable_by(|a, b| a.name().cmp(b.name()));
                DocOpKindMeta::Patch(metas)
            }
        };
        Ok(Self {
            collection: id.collection().to_owned(),
            doc_id: id.as_str().to_owned(),
            scope,
            op_kind,
            payload_commitment,
        })
    }

    /// Validates all structural metadata invariants before encoding or hashing.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `scope` is `Some("")`, `DeleteDoc` carries a
    /// non-zero `payload_commitment`, `MapDelta` appears inside `Upsert`, field names are not
    /// strictly sorted and deduplicated, or `MapDelta.ops` is not strictly sorted by `key_hash`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.scope.as_deref() == Some("") {
            return Err(CoreError::InvalidEncoding(format!(
                "scope for '{}:{}' cannot be empty",
                self.collection, self.doc_id
            )));
        }
        if matches!(self.op_kind, DocOpKindMeta::DeleteDoc) && self.payload_commitment != [0u8; 32]
        {
            return Err(CoreError::InvalidEncoding(
                "DeleteDoc must carry an all-zero payload_commitment".to_string(),
            ));
        }
        let fields = self.op_kind.fields();
        if !fields.windows(2).all(|w| w[0].name() < w[1].name()) {
            return Err(CoreError::InvalidEncoding(
                "DocOpMeta field names must be strictly sorted and deduplicated".to_string(),
            ));
        }
        for field in fields {
            if let FieldOpMeta::MapDelta { ops, .. } = field {
                if !matches!(self.op_kind, DocOpKindMeta::Patch(_)) {
                    return Err(CoreError::InvalidEncoding(
                        "MapDelta is only valid inside DocOpKindMeta::Patch".to_string(),
                    ));
                }
                if !ops.windows(2).all(|w| w[0].key_hash < w[1].key_hash) {
                    return Err(CoreError::InvalidEncoding(
                        "MapDelta MapKeyOpMeta entries must be strictly sorted and deduplicated"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates metadata invariants and computes the canonical Merkle leaf digest
    /// (`doc_leaf_i = SHA-256("loam:docleaf:v1:" || canonical_doc_meta)`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any invariant in [`Self::validate`] fails.
    pub fn compute_leaf_hash(&self) -> Result<[u8; 32], CoreError> {
        self.validate()?;
        let fields = self.op_kind.fields();
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(b"loam:docleaf:v1:");
        put_str(&mut buf, &self.collection)?;
        put_str(&mut buf, &self.doc_id)?;
        match &self.scope {
            None => buf.push(0),
            Some(scope) => {
                buf.push(1);
                put_str(&mut buf, scope)?;
            }
        }
        buf.push(self.op_kind.tag());
        put_len(&mut buf, fields.len())?;
        for field in fields {
            put_str(&mut buf, field.name())?;
            buf.push(field.kind_tag());
        }
        buf.extend_from_slice(&self.payload_commitment);
        Ok(Sha256::digest(&buf).into())
    }
}

/// Computes the salted SHA-256 commitment `SHA-256("loam:doc:v1:" || payload_salt || doc_op_bytes)`.
#[must_use]
pub fn compute_payload_commitment(payload_salt: [u8; 16], doc_op_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"loam:doc:v1:");
    hasher.update(payload_salt);
    hasher.update(doc_op_bytes);
    hasher.finalize().into()
}

/// Computes the binary Merkle root over sorted per-**Document** leaf digests.
///
/// - `0` leaves → `SHA-256("loam:docempty:v1:")`
/// - `1` leaf → `leaves[0]`
/// - `>1` leaves → internal node `SHA-256("loam:docnode:v1:" || left || right)`, promoting an odd
///   trailing node unchanged without duplication.
#[must_use]
pub fn compute_docs_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest(b"loam:docempty:v1:").into();
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(hash_merkle_internal(pair[0], pair[1]));
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

fn hash_merkle_internal(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"loam:docnode:v1:");
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Compact `O(log m)` Merkle multiproof for a sliced multi-**Document** [`crate::EventBlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocsMerkleProof {
    /// Original zero-based leaf indices inside `EventBlockMeta::docs` (strictly ascending).
    pub leaf_indices: Vec<u32>,
    /// Minimal sibling hashes emitted bottom-up left-to-right (`0` hashes when unsliced).
    pub sibling_hashes: Vec<[u8; 32]>,
}

/// Generates a compact [`DocsMerkleProof`] proving `selected_indices` belong to `all_leaves`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `selected_indices` is unsorted, duplicated,
/// out of range, or empty for a non-empty leaf set.
pub fn build_docs_merkle_proof(
    all_leaves: &[[u8; 32]],
    selected_indices: &[u32],
) -> Result<DocsMerkleProof, CoreError> {
    if all_leaves.is_empty() {
        if !selected_indices.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "selected_indices must be empty when doc_count is 0".to_string(),
            ));
        }
        return Ok(DocsMerkleProof {
            leaf_indices: Vec::new(),
            sibling_hashes: Vec::new(),
        });
    }
    if selected_indices.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "selected_indices cannot be empty for a non-empty EventBlock".to_string(),
        ));
    }
    if !selected_indices.windows(2).all(|w| w[0] < w[1]) {
        return Err(CoreError::InvalidEncoding(
            "Merkle proof leaf_indices must be strictly ascending and deduplicated".to_string(),
        ));
    }
    let last_idx = *selected_indices.last().unwrap_or(&0) as usize;
    if last_idx >= all_leaves.len() {
        return Err(CoreError::InvalidEncoding(format!(
            "Merkle proof leaf index {last_idx} out of bounds for doc_count {}",
            all_leaves.len()
        )));
    }

    let mut level = all_leaves.to_vec();
    let mut active: Vec<usize> = selected_indices.iter().map(|&i| i as usize).collect();
    let mut sibling_hashes = Vec::new();

    while level.len() > 1 {
        let mut next_active = Vec::with_capacity(active.len());
        let mut i = 0;
        while i < active.len() {
            let pos = active[i];
            if pos.is_multiple_of(2) {
                if pos + 1 < level.len() {
                    if i + 1 < active.len() && active[i + 1] == pos + 1 {
                        i += 1;
                    } else {
                        sibling_hashes.push(level[pos + 1]);
                    }
                }
                next_active.push(pos / 2);
            } else {
                sibling_hashes.push(level[pos - 1]);
                next_active.push(pos / 2);
            }
            i += 1;
        }
        active = next_active;

        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next_level.push(hash_merkle_internal(pair[0], pair[1]));
            } else {
                next_level.push(pair[0]);
            }
        }
        level = next_level;
    }

    Ok(DocsMerkleProof {
        leaf_indices: selected_indices.to_vec(),
        sibling_hashes,
    })
}

/// Verifies a [`DocsMerkleProof`] against `doc_count` and reconstructs `docs_merkle_root`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if indices are unsorted, duplicated, or out of range,
/// if `doc_count` disagrees with inputs, or if `sibling_hashes` has missing or trailing entries.
pub fn verify_docs_merkle_proof(
    doc_count: u32,
    included_leaves: &[(u32, [u8; 32])],
    sibling_hashes: &[[u8; 32]],
) -> Result<[u8; 32], CoreError> {
    if doc_count == 0 {
        if !included_leaves.is_empty() || !sibling_hashes.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "Merkle proof for empty EventBlock must have no leaves or siblings".to_string(),
            ));
        }
        return Ok(Sha256::digest(b"loam:docempty:v1:").into());
    }
    if included_leaves.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "Merkle proof for non-empty EventBlock must include at least one leaf".to_string(),
        ));
    }
    if !included_leaves.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(CoreError::InvalidEncoding(
            "Merkle proof leaf_indices must be strictly ascending and deduplicated".to_string(),
        ));
    }
    let last_idx = included_leaves.last().map_or(0, |(idx, _)| *idx);
    if last_idx >= doc_count {
        return Err(CoreError::InvalidEncoding(format!(
            "Merkle proof leaf index {last_idx} out of bounds for doc_count {doc_count}"
        )));
    }

    let mut level_len = doc_count as usize;
    let mut current: Vec<(usize, [u8; 32])> = included_leaves
        .iter()
        .map(|&(idx, hash)| (idx as usize, hash))
        .collect();
    let mut sib_idx = 0usize;

    while level_len > 1 {
        let mut next = Vec::with_capacity(current.len());
        let mut i = 0;
        while i < current.len() {
            let (pos, hash) = current[i];
            if pos.is_multiple_of(2) {
                if pos + 1 < level_len {
                    if i + 1 < current.len() && current[i + 1].0 == pos + 1 {
                        next.push((pos / 2, hash_merkle_internal(hash, current[i + 1].1)));
                        i += 1;
                    } else {
                        let Some(&right) = sibling_hashes.get(sib_idx) else {
                            return Err(CoreError::InvalidEncoding(
                                "Merkle proof missing required right sibling hash".to_string(),
                            ));
                        };
                        sib_idx += 1;
                        next.push((pos / 2, hash_merkle_internal(hash, right)));
                    }
                } else {
                    next.push((pos / 2, hash));
                }
            } else {
                let Some(&left) = sibling_hashes.get(sib_idx) else {
                    return Err(CoreError::InvalidEncoding(
                        "Merkle proof missing required left sibling hash".to_string(),
                    ));
                };
                sib_idx += 1;
                next.push((pos / 2, hash_merkle_internal(left, hash)));
            }
            i += 1;
        }
        current = next;
        level_len = level_len.div_ceil(2);
    }

    if sib_idx != sibling_hashes.len() {
        return Err(CoreError::InvalidEncoding(format!(
            "Merkle proof contains {} extra sibling hash(es)",
            sibling_hashes.len() - sib_idx
        )));
    }
    Ok(current[0].1)
}

/// Plaintext metadata header of an [`crate::EventBlock`] shared with the **Authority**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBlockMeta {
    /// Global canonical SHA-256 content identifier over key-independent metadata and
    /// `docs_merkle_root`.
    pub cid: Cid,
    /// Hybrid Logical Clock timestamp.
    pub hlc_ts: Hlc,
    /// Originating replica identifier.
    pub node_id: NodeId,
    /// Sorted, deduplicated global causal parents.
    pub parents: Vec<Cid>,
    /// Total number of **Document** mutations in the original unsliced **EventBlock**.
    pub doc_count: u32,
    /// Sorted strictly by `(collection, doc_id)` (full or sliced subset).
    pub docs: Vec<DocOpMeta>,
}

impl EventBlockMeta {
    /// Computes the key-independent canonical SHA-256 [`Cid`] from `docs_merkle_root`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `canonical_parents.len()` exceeds `u32::MAX`.
    pub fn compute_cid_from_root(
        canonical_parents: &[Cid],
        hlc_ts: Hlc,
        node_id: NodeId,
        doc_count: u32,
        docs_merkle_root: [u8; 32],
    ) -> Result<Cid, CoreError> {
        let mut hasher = Sha256::new();
        hasher.update(b"loam:event:v1:");
        hasher.update(encode_parents(canonical_parents)?);
        hasher.update(hlc_ts.to_bytes());
        hasher.update(node_id.0);
        hasher.update(doc_count.to_be_bytes());
        hasher.update(docs_merkle_root);
        Ok(Cid(hasher.finalize().into()))
    }

    fn validate_headers(&self) -> Result<(), CoreError> {
        if !self.parents.windows(2).all(|w| w[0] < w[1]) {
            return Err(CoreError::InvalidEncoding(
                "EventBlock parents must be strictly sorted and deduplicated".to_string(),
            ));
        }
        if !self.docs.windows(2).all(|w| {
            (w[0].collection.as_str(), w[0].doc_id.as_str())
                < (w[1].collection.as_str(), w[1].doc_id.as_str())
        }) {
            return Err(CoreError::InvalidEncoding(
                "EventBlockMeta docs must be strictly sorted by (collection, doc_id)".to_string(),
            ));
        }
        Ok(())
    }

    /// Verifies an unsliced [`EventBlockMeta`] against its canonical `Cid`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if ordering, `doc_count`, leaf metadata, or `Cid` is invalid.
    pub fn verify_full(&self) -> Result<(), CoreError> {
        self.validate_headers()?;
        if self.docs.len() != self.doc_count as usize {
            return Err(CoreError::InvalidEncoding(format!(
                "EventBlockMeta doc_count {} disagrees with docs.len() {}",
                self.doc_count,
                self.docs.len()
            )));
        }
        let mut leaves = Vec::with_capacity(self.docs.len());
        for doc in &self.docs {
            leaves.push(doc.compute_leaf_hash()?);
        }
        let root = compute_docs_merkle_root(&leaves);
        let computed = Self::compute_cid_from_root(
            &self.parents,
            self.hlc_ts,
            self.node_id,
            self.doc_count,
            root,
        )?;
        if computed != self.cid {
            return Err(CoreError::CidMismatch);
        }
        Ok(())
    }

    /// Verifies a sliced [`EventBlockMeta`] using `proof` against the exact global `Cid`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if ordering, `proof`, leaf metadata, or `Cid` is invalid.
    pub fn verify_sliced(&self, proof: &DocsMerkleProof) -> Result<(), CoreError> {
        self.validate_headers()?;
        if proof.leaf_indices.len() != self.docs.len() {
            return Err(CoreError::InvalidEncoding(format!(
                "Merkle proof leaf_indices.len() {} disagrees with docs.len() {}",
                proof.leaf_indices.len(),
                self.docs.len()
            )));
        }
        let mut included = Vec::with_capacity(self.docs.len());
        for (&idx, doc) in proof.leaf_indices.iter().zip(&self.docs) {
            included.push((idx, doc.compute_leaf_hash()?));
        }
        let root = verify_docs_merkle_proof(self.doc_count, &included, &proof.sibling_hashes)?;
        let computed = Self::compute_cid_from_root(
            &self.parents,
            self.hlc_ts,
            self.node_id,
            self.doc_count,
            root,
        )?;
        if computed != self.cid {
            return Err(CoreError::CidMismatch);
        }
        Ok(())
    }
}

/// Per-**Document** payload paired with a non-`DeleteDoc` entry in [`EventBlockMeta::docs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocPayload {
    /// Plaintext payload used locally and in P2P full sync.
    Plaintext {
        /// Random 16-byte CSPRNG salt committed inside `payload_commitment`.
        payload_salt: [u8; 16],
        /// Canonical binary encoding of [`DocOp`].
        doc_op_bytes: Vec<u8>,
    },
    /// AEAD-encrypted payload transmitted through an **Authority**.
    Encrypted {
        /// Per-**EventBlock** 16-byte CSPRNG nonce.
        block_nonce: [u8; 16],
        /// Application-produced ciphertext over `payload_salt || doc_op_bytes`.
        ciphertext: Vec<u8>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode_doc_op_meta;
    use crate::model::{EventBlock, Value};

    fn leaf(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn docs_merkle_root_handles_empty_single_power_of_two_and_odd_promotion() {
        assert_eq!(
            compute_docs_merkle_root(&[]),
            <[u8; 32]>::from(Sha256::digest(b"loam:docempty:v1:"))
        );
        assert_eq!(compute_docs_merkle_root(&[leaf(1)]), leaf(1));

        let l0 = leaf(1);
        let l1 = leaf(2);
        let l2 = leaf(3);
        let l3 = leaf(4);
        let l4 = leaf(5);

        assert_eq!(
            compute_docs_merkle_root(&[l0, l1]),
            hash_merkle_internal(l0, l1)
        );
        assert_eq!(
            compute_docs_merkle_root(&[l0, l1, l2, l3]),
            hash_merkle_internal(hash_merkle_internal(l0, l1), hash_merkle_internal(l2, l3))
        );

        let expected_3 = hash_merkle_internal(hash_merkle_internal(l0, l1), l2);
        let duplicated_3 =
            hash_merkle_internal(hash_merkle_internal(l0, l1), hash_merkle_internal(l2, l2));
        assert_eq!(compute_docs_merkle_root(&[l0, l1, l2]), expected_3);
        assert_ne!(expected_3, duplicated_3);

        let expected_5 = hash_merkle_internal(
            hash_merkle_internal(hash_merkle_internal(l0, l1), hash_merkle_internal(l2, l3)),
            l4,
        );
        assert_eq!(compute_docs_merkle_root(&[l0, l1, l2, l3, l4]), expected_5);
    }

    #[test]
    fn merkle_proof_verifies_active_odd_trailing_leaf_promotion_and_rejects_invalid_inputs() {
        let leaves_3 = [leaf(1), leaf(2), leaf(3)];
        let root_3 = compute_docs_merkle_root(&leaves_3);
        let proof_3 = build_docs_merkle_proof(&leaves_3, &[2]).unwrap();
        assert_eq!(proof_3.sibling_hashes.len(), 1);
        assert_eq!(
            verify_docs_merkle_proof(3, &[(2, leaves_3[2])], &proof_3.sibling_hashes).unwrap(),
            root_3
        );

        let leaves = [leaf(1), leaf(2), leaf(3), leaf(4), leaf(5)];
        let root = compute_docs_merkle_root(&leaves);
        let proof_odd = build_docs_merkle_proof(&leaves, &[4]).unwrap();
        assert_eq!(proof_odd.sibling_hashes.len(), 1);
        assert_eq!(
            verify_docs_merkle_proof(5, &[(4, leaves[4])], &proof_odd.sibling_hashes).unwrap(),
            root
        );

        // Unsorted and duplicate build inputs fail.
        assert!(build_docs_merkle_proof(&leaves, &[2, 1]).is_err());
        assert!(build_docs_merkle_proof(&leaves, &[1, 1]).is_err());
        assert!(build_docs_merkle_proof(&leaves, &[5]).is_err());
        assert!(build_docs_merkle_proof(&leaves, &[]).is_err());
        assert!(build_docs_merkle_proof(&[], &[0]).is_err());

        // Valid multi-leaf proof succeeds.
        let proof = build_docs_merkle_proof(&leaves, &[0, 3]).unwrap();
        let included = vec![(0, leaves[0]), (3, leaves[3])];
        assert_eq!(
            verify_docs_merkle_proof(5, &included, &proof.sibling_hashes).unwrap(),
            root
        );

        // Verify rejects unsorted, duplicate, out-of-range, short, extra, empty, and wrong count.
        assert!(
            verify_docs_merkle_proof(5, &[(3, leaves[3]), (0, leaves[0])], &proof.sibling_hashes)
                .is_err()
        );
        assert!(
            verify_docs_merkle_proof(5, &[(0, leaves[0]), (0, leaves[0])], &proof.sibling_hashes)
                .is_err()
        );
        assert!(verify_docs_merkle_proof(4, &included, &proof.sibling_hashes).is_err());
        assert!(
            verify_docs_merkle_proof(
                5,
                &included,
                &proof.sibling_hashes[..proof.sibling_hashes.len() - 1]
            )
            .is_err()
        );
        let mut extra = proof.sibling_hashes.clone();
        extra.push(leaf(9));
        assert!(verify_docs_merkle_proof(5, &included, &extra).is_err());
        assert!(verify_docs_merkle_proof(0, &included, &proof.sibling_hashes).is_err());
        assert!(verify_docs_merkle_proof(5, &[], &[]).is_err());

        // Tampered sibling yields a different root.
        let mut tampered = proof.sibling_hashes;
        tampered[0][0] ^= 0xFF;
        assert_ne!(
            verify_docs_merkle_proof(5, &included, &tampered).unwrap(),
            root
        );
    }

    #[test]
    fn doc_op_meta_validation_rejects_map_delta_in_upsert_and_nonzero_delete_commitment() {
        let bad_upsert = DocOpMeta {
            collection: "tasks".to_string(),
            doc_id: "t1".to_string(),
            scope: None,
            op_kind: DocOpKindMeta::Upsert(vec![FieldOpMeta::MapDelta {
                name: "meta".to_string(),
                ensure_map: false,
                ops: Vec::new(),
            }]),
            payload_commitment: [1u8; 32],
        };
        assert!(matches!(
            bad_upsert.compute_leaf_hash(),
            Err(CoreError::InvalidEncoding(_))
        ));
        let mut buf = Vec::new();
        assert!(matches!(
            encode_doc_op_meta(&mut buf, &bad_upsert),
            Err(CoreError::InvalidEncoding(_))
        ));

        let bad_delete = DocOpMeta {
            collection: "tasks".to_string(),
            doc_id: "t2".to_string(),
            scope: None,
            op_kind: DocOpKindMeta::DeleteDoc,
            payload_commitment: [2u8; 32],
        };
        assert!(matches!(
            bad_delete.compute_leaf_hash(),
            Err(CoreError::InvalidEncoding(_))
        ));
        buf.clear();
        assert!(matches!(
            encode_doc_op_meta(&mut buf, &bad_delete),
            Err(CoreError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn delete_doc_has_zero_commitment_and_non_delete_uses_salted_commitment() {
        let del_id = Id::raw("tasks", "d1");
        let upsert_id = Id::raw("tasks", "u1");
        let b1 = EventBlock::new(
            Vec::new(),
            BTreeMap::from([
                (del_id.clone(), DocOp::DeleteDoc),
                (
                    upsert_id.clone(),
                    DocOp::Upsert(BTreeMap::from([("done".to_string(), Value::Bool(true))])),
                ),
            ]),
            Hlc::new(100, 0),
            NodeId([1u8; 32]),
        )
        .unwrap();
        let b2 = EventBlock::new(
            Vec::new(),
            BTreeMap::from([
                (del_id, DocOp::DeleteDoc),
                (
                    upsert_id,
                    DocOp::Upsert(BTreeMap::from([("done".to_string(), Value::Bool(true))])),
                ),
            ]),
            Hlc::new(100, 0),
            NodeId([1u8; 32]),
        )
        .unwrap();

        let m1 = b1.to_meta(None).unwrap();
        let m2 = b2.to_meta(None).unwrap();
        assert_eq!(m1.docs[0].payload_commitment, [0u8; 32]);
        assert_ne!(m1.docs[1].payload_commitment, [0u8; 32]);
        assert_ne!(m1.docs[1].payload_commitment, m2.docs[1].payload_commitment);
        assert_ne!(b1.cid, b2.cid);
    }
}
