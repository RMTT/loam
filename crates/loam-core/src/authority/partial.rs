//! Additive partial-sync **Authority REST API v1** DTOs with strict lowercase hex and RFC 4648
//! base64 wire adapters.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use super::filter::SyncFilter;
use super::{
    BASE64_STANDARD, base64_bytes, decode_fixed_lowercase_hex, decode_hash16_hex, decode_nonce_hex,
    decode_sha256_hex, deserialize_opt_with_parser, deserialize_with_parser, encode_hash16_hex,
    encode_nonce_hex, encode_sha256_hex, hex_cid, hex_cid_vec, hex_hlc, hex_node_id, hex_sha256,
};
use base64::Engine as _;

use crate::cipher::{
    DOMAIN_TAG_CHECKPOINT, DOMAIN_TAG_DOC, EncryptionContext, PayloadCipher, open_doc_payload,
};
use crate::clock::{Hlc, LwwStamp, NodeId};
use crate::error::CoreError;
use crate::merkle::{
    DocOpKindMeta, DocOpMeta, DocsMerkleProof, EventBlockMeta, FieldOpMeta, MapKeyOpKind,
    MapKeyOpMeta,
};
use crate::model::{Cid, DocOp, EventBlock};

mod hex_nonce {
    use super::*;

    pub(super) fn serialize<S: Serializer>(nonce: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_nonce_hex(*nonce))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        deserialize_with_parser(d, decode_nonce_hex)
    }
}

mod hex_hash16 {
    use super::*;

    pub(super) fn serialize<S: Serializer>(hash: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_hash16_hex(*hash))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        deserialize_with_parser(d, decode_hash16_hex)
    }
}

mod hex_hash16_vec {
    use super::*;

    pub(super) fn serialize<S: Serializer>(hashes: &[[u8; 16]], s: S) -> Result<S::Ok, S::Error> {
        let encoded: Vec<String> = hashes.iter().copied().map(encode_hash16_hex).collect();
        encoded.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 16]>, D::Error> {
        let items = Vec::<String>::deserialize(d)?;
        items
            .into_iter()
            .map(|raw| decode_hash16_hex(&raw).map_err(serde::de::Error::custom))
            .collect()
    }
}

mod hex_sha256_vec {
    use super::*;

    pub(super) fn serialize<S: Serializer>(hashes: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        let encoded: Vec<String> = hashes.iter().map(hex::encode).collect();
        encoded.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        let items = Vec::<String>::deserialize(d)?;
        items
            .into_iter()
            .map(|raw| {
                decode_fixed_lowercase_hex::<32>(&raw, "sha256").map_err(serde::de::Error::custom)
            })
            .collect()
    }
}

mod hex_chunk_set_hash {
    use super::*;

    pub(super) fn serialize<S: Serializer>(digest: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(digest))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        deserialize_with_parser(d, |s| decode_fixed_lowercase_hex::<32>(s, "chunk_set_hash"))
    }
}

mod base64_bytes_vec {
    use super::*;

    pub(super) fn serialize<S: Serializer>(items: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        let encoded: Vec<String> = items
            .iter()
            .map(|bytes| BASE64_STANDARD.encode(bytes))
            .collect();
        encoded.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        let items = Vec::<String>::deserialize(d)?;
        items
            .into_iter()
            .map(|raw| {
                BASE64_STANDARD
                    .decode(raw.as_bytes())
                    .map_err(serde::de::Error::custom)
            })
            .collect()
    }
}

#[derive(Serialize, Deserialize)]
struct LwwStampWire {
    #[serde(with = "hex_hlc")]
    hlc_ts: Hlc,
    #[serde(with = "hex_node_id")]
    node_id: NodeId,
}

mod wire_lww_stamp_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        stamp: &Option<LwwStamp>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match stamp {
            Some(st) => s.serialize_some(&LwwStampWire {
                hlc_ts: st.hlc_ts,
                node_id: st.node_id,
            }),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<LwwStamp>, D::Error> {
        let opt = Option::<LwwStampWire>::deserialize(d)?;
        Ok(opt.map(|w| LwwStamp::new(w.hlc_ts, w.node_id)))
    }
}

#[derive(Serialize, Deserialize)]
struct MapKeyOpMetaWire {
    #[serde(with = "hex_hash16")]
    key_hash: [u8; 16],
    #[serde(with = "hex_hash16_vec")]
    parent_hashes: Vec<[u8; 16]>,
    kind: MapKeyOpKind,
}

impl From<&MapKeyOpMeta> for MapKeyOpMetaWire {
    fn from(meta: &MapKeyOpMeta) -> Self {
        Self {
            key_hash: meta.key_hash,
            parent_hashes: meta.parent_hashes.clone(),
            kind: meta.kind,
        }
    }
}

impl From<MapKeyOpMetaWire> for MapKeyOpMeta {
    fn from(wire: MapKeyOpMetaWire) -> Self {
        Self {
            key_hash: wire.key_hash,
            parent_hashes: wire.parent_hashes,
            kind: wire.kind,
        }
    }
}

mod hex_sha256_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        digest: &Option<[u8; 32]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match digest {
            Some(v) => s.serialize_some(&encode_sha256_hex(*v)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        deserialize_opt_with_parser(d, decode_sha256_hex)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum FieldOpMetaWire {
    Scalar {
        name: String,
    },
    MapFull {
        name: String,
    },
    MapDelta {
        name: String,
        ensure_map: bool,
        ops: Vec<MapKeyOpMetaWire>,
    },
}

impl From<&FieldOpMeta> for FieldOpMetaWire {
    fn from(field: &FieldOpMeta) -> Self {
        match field {
            FieldOpMeta::Scalar { name } => Self::Scalar { name: name.clone() },
            FieldOpMeta::MapFull { name } => Self::MapFull { name: name.clone() },
            FieldOpMeta::MapDelta {
                name,
                ensure_map,
                ops,
            } => Self::MapDelta {
                name: name.clone(),
                ensure_map: *ensure_map,
                ops: ops.iter().map(MapKeyOpMetaWire::from).collect(),
            },
        }
    }
}

impl From<FieldOpMetaWire> for FieldOpMeta {
    fn from(wire: FieldOpMetaWire) -> Self {
        match wire {
            FieldOpMetaWire::Scalar { name } => Self::Scalar { name },
            FieldOpMetaWire::MapFull { name } => Self::MapFull { name },
            FieldOpMetaWire::MapDelta {
                name,
                ensure_map,
                ops,
            } => Self::MapDelta {
                name,
                ensure_map,
                ops: ops.into_iter().map(MapKeyOpMeta::from).collect(),
            },
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum DocOpKindMetaWire {
    DeleteDoc,
    Upsert { fields: Vec<FieldOpMetaWire> },
    Patch { fields: Vec<FieldOpMetaWire> },
}

impl From<&DocOpKindMeta> for DocOpKindMetaWire {
    fn from(kind: &DocOpKindMeta) -> Self {
        match kind {
            DocOpKindMeta::DeleteDoc => Self::DeleteDoc,
            DocOpKindMeta::Upsert(fields) => Self::Upsert {
                fields: fields.iter().map(FieldOpMetaWire::from).collect(),
            },
            DocOpKindMeta::Patch(fields) => Self::Patch {
                fields: fields.iter().map(FieldOpMetaWire::from).collect(),
            },
        }
    }
}

impl From<DocOpKindMetaWire> for DocOpKindMeta {
    fn from(wire: DocOpKindMetaWire) -> Self {
        match wire {
            DocOpKindMetaWire::DeleteDoc => Self::DeleteDoc,
            DocOpKindMetaWire::Upsert { fields } => {
                Self::Upsert(fields.into_iter().map(FieldOpMeta::from).collect())
            }
            DocOpKindMetaWire::Patch { fields } => {
                Self::Patch(fields.into_iter().map(FieldOpMeta::from).collect())
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct DocOpMetaWire {
    collection: String,
    doc_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    op_kind: DocOpKindMetaWire,
    #[serde(with = "hex_sha256")]
    payload_commitment: [u8; 32],
}

impl From<&DocOpMeta> for DocOpMetaWire {
    fn from(meta: &DocOpMeta) -> Self {
        Self {
            collection: meta.collection.clone(),
            doc_id: meta.doc_id.clone(),
            scope: meta.scope.clone(),
            op_kind: DocOpKindMetaWire::from(&meta.op_kind),
            payload_commitment: meta.payload_commitment,
        }
    }
}

impl TryFrom<DocOpMetaWire> for DocOpMeta {
    type Error = CoreError;

    fn try_from(wire: DocOpMetaWire) -> Result<Self, Self::Error> {
        let meta = Self {
            collection: wire.collection,
            doc_id: wire.doc_id,
            scope: wire.scope,
            op_kind: DocOpKindMeta::from(wire.op_kind),
            payload_commitment: wire.payload_commitment,
        };
        meta.validate()?;
        Ok(meta)
    }
}

mod wire_doc_op_meta {
    use super::*;

    pub(super) fn serialize<S: Serializer>(meta: &DocOpMeta, s: S) -> Result<S::Ok, S::Error> {
        DocOpMetaWire::from(meta).serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DocOpMeta, D::Error> {
        let wire = DocOpMetaWire::deserialize(d)?;
        DocOpMeta::try_from(wire).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
struct EventBlockMetaWire {
    #[serde(with = "hex_cid")]
    cid: Cid,
    #[serde(with = "hex_hlc")]
    hlc_ts: Hlc,
    #[serde(with = "hex_node_id")]
    node_id: NodeId,
    #[serde(with = "hex_cid_vec")]
    parents: Vec<Cid>,
    doc_count: u32,
    docs: Vec<DocOpMetaWire>,
}

mod wire_event_block_meta {
    use super::*;

    pub(super) fn serialize<S: Serializer>(meta: &EventBlockMeta, s: S) -> Result<S::Ok, S::Error> {
        EventBlockMetaWire {
            cid: meta.cid,
            hlc_ts: meta.hlc_ts,
            node_id: meta.node_id,
            parents: meta.parents.clone(),
            doc_count: meta.doc_count,
            docs: meta.docs.iter().map(DocOpMetaWire::from).collect(),
        }
        .serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<EventBlockMeta, D::Error> {
        let wire = EventBlockMetaWire::deserialize(d)?;
        let docs = wire
            .docs
            .into_iter()
            .map(DocOpMeta::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(serde::de::Error::custom)?;
        Ok(EventBlockMeta {
            cid: wire.cid,
            hlc_ts: wire.hlc_ts,
            node_id: wire.node_id,
            parents: wire.parents,
            doc_count: wire.doc_count,
            docs,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct DocsMerkleProofWire {
    leaf_indices: Vec<u32>,
    #[serde(with = "hex_sha256_vec")]
    sibling_hashes: Vec<[u8; 32]>,
}

mod wire_merkle_proof_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        proof: &Option<DocsMerkleProof>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match proof {
            Some(p) => s.serialize_some(&DocsMerkleProofWire {
                leaf_indices: p.leaf_indices.clone(),
                sibling_hashes: p.sibling_hashes.clone(),
            }),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<DocsMerkleProof>, D::Error> {
        let opt = Option::<DocsMerkleProofWire>::deserialize(d)?;
        Ok(opt.map(|w| DocsMerkleProof {
            leaf_indices: w.leaf_indices,
            sibling_hashes: w.sibling_hashes,
        }))
    }
}

/// Encrypted unsliced **EventBlock** envelope pushed to `POST /v1/authority/relay/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedRelayBlock {
    /// Plaintext causal, routing, and per-**Document** metadata header.
    #[serde(with = "wire_event_block_meta")]
    pub meta: EventBlockMeta,
    /// Fresh 16-byte CSPRNG nonce shared across documents in this **EventBlock**.
    #[serde(with = "hex_nonce")]
    pub block_nonce: [u8; 16],
    /// Base64-encoded per-**Document** ciphertexts (one per non-`DeleteDoc` entry in `meta.docs`).
    #[serde(with = "base64_bytes_vec")]
    pub ciphertexts: Vec<Vec<u8>>,
}

impl EncryptedRelayBlock {
    /// Encrypts an unsliced [`EventBlock`] into an [`EncryptedRelayBlock`] using `cipher`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `block` is sliced, fails verification, or `cipher` fails.
    pub fn from_event_block(
        block: &EventBlock,
        block_nonce: [u8; 16],
        cipher: &dyn PayloadCipher,
    ) -> Result<Self, CoreError> {
        let (meta, ciphertexts) = block.to_encrypted_parts(cipher, block_nonce)?;
        Ok(Self {
            meta,
            block_nonce,
            ciphertexts,
        })
    }

    /// Decrypts and cryptographically verifies this envelope back into an [`EventBlock`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if Merkle/`Cid` checks, decryption, AAD, `payload_commitment`, or
    /// structural metadata verification fails.
    pub fn decrypt_event_block(&self, cipher: &dyn PayloadCipher) -> Result<EventBlock, CoreError> {
        EventBlock::from_encrypted_parts(
            &self.meta,
            None,
            self.block_nonce,
            &self.ciphertexts,
            cipher,
        )
    }
}

/// Request DTO for `POST /v1/authority/relay/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPushRequest {
    /// Pushing replica identifier.
    #[serde(with = "hex_node_id")]
    pub node_id: NodeId,
    /// Batch of encrypted unsliced **EventBlock**s.
    pub blocks: Vec<EncryptedRelayBlock>,
}

/// Response DTO for `POST /v1/authority/relay/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPushResponse {
    /// Number of newly sequenced blocks assigned a fresh `causal_seq`.
    pub accepted_count: u64,
    /// Number of duplicate blocks already known with matching metadata and ciphertext hashes.
    pub duplicate_count: u64,
    /// Number of incoming blocks staged waiting for missing causal parents.
    pub staged_count: u64,
    /// Highest assigned **Causal Sequence** number after this push.
    pub latest_causal_seq: u64,
    /// Current committed **Stability Horizon** timestamp.
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
}

/// Request DTO for `POST /v1/authority/relay/pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPullRequest {
    /// Exclusive lower **Causal Sequence** cursor (`0` to start from the beginning).
    pub after_seq: u64,
    /// Maximum number of **EventBlock**s to return in this page.
    pub limit: u32,
    /// Subscription filter controlling which **Document**s are delivered.
    pub filter: SyncFilter,
}

/// Filtered, optionally sliced **EventBlock** returned by `POST /v1/authority/relay/pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicedRelayBlock {
    /// Monotonic global **Causal Sequence** number assigned by the **Authority**.
    pub causal_seq: u64,
    /// Plaintext metadata header (full or sliced subset of `docs`).
    #[serde(with = "wire_event_block_meta")]
    pub meta: EventBlockMeta,
    /// 16-byte nonce used when encrypting this **EventBlock**.
    #[serde(with = "hex_nonce")]
    pub block_nonce: [u8; 16],
    /// Base64-encoded ciphertexts corresponding to the non-`DeleteDoc` entries in `meta.docs`.
    #[serde(with = "base64_bytes_vec")]
    pub ciphertexts: Vec<Vec<u8>>,
    /// Compact `O(log m)` Merkle multiproof when `meta.docs` is sliced (`None` when unsliced).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire_merkle_proof_opt"
    )]
    pub merkle_proof: Option<DocsMerkleProof>,
    /// Nearest in-scope ancestor or compacted boundary anchor **Cid**s for partial reactor gating.
    #[serde(with = "hex_cid_vec")]
    pub projected_parents: Vec<Cid>,
    /// Subset of `projected_parents` certified by the **Authority** as pre-horizon compacted anchors.
    #[serde(default, with = "hex_cid_vec")]
    pub compacted_anchors: Vec<Cid>,
}

impl SlicedRelayBlock {
    /// Decrypts and verifies this (full or sliced) block using `cipher`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if Merkle/`Cid` checks, decryption, AAD, `payload_commitment`, or
    /// structural metadata verification fails.
    pub fn decrypt_event_block(&self, cipher: &dyn PayloadCipher) -> Result<EventBlock, CoreError> {
        EventBlock::from_encrypted_parts(
            &self.meta,
            self.merkle_proof.clone(),
            self.block_nonce,
            &self.ciphertexts,
            cipher,
        )
    }
}

/// Response DTO for `POST /v1/authority/relay/pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPullResponse {
    /// Matching full or sliced **EventBlock**s ordered by `causal_seq`.
    pub blocks: Vec<SlicedRelayBlock>,
    /// Cursor to pass as `after_seq` on the next pull (advances even on 0-match windows).
    pub next_seq: u64,
    /// Highest assigned **Causal Sequence** number on the **Authority**.
    pub latest_causal_seq: u64,
    /// Highest pruned **Causal Sequence** number on the **Authority**.
    pub max_pruned_seq: u64,
    /// `true` if additional causal events exist beyond `next_seq`.
    pub has_more: bool,
}

/// Pagination cursor for Causal-Cut Bootstrap responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCursor {
    /// Last delivered **Collection** name.
    pub after_collection: String,
    /// Last delivered **Document** primary key (`_id`) within `after_collection`.
    pub after_doc_id: String,
}

/// Request DTO for `POST /v1/authority/bootstrap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapRequest {
    /// Subscription filter selecting the **Collection**s and **Scope**s to bootstrap.
    pub filter: SyncFilter,
    /// Optional pinned **Causal Sequence** cut for continuation pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_seq: Option<u64>,
    /// Optional pagination cursor from the previous page's `next_cursor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<BootstrapCursor>,
    /// Maximum number of **Document**s to include in this page.
    pub limit: u32,
}

#[derive(Deserialize)]
struct BootstrapDocChunkWire {
    #[serde(with = "hex_cid")]
    cid: Cid,
    #[serde(with = "hex_hlc")]
    hlc_ts: Hlc,
    #[serde(with = "hex_node_id")]
    node_id: NodeId,
    #[serde(with = "hex_nonce")]
    block_nonce: [u8; 16],
    doc_index: u32,
    domain_tag: u32,
    #[serde(with = "wire_doc_op_meta")]
    doc_meta: DocOpMeta,
    #[serde(with = "base64_bytes")]
    ciphertext: Vec<u8>,
}

/// Live encrypted **Document** chunk streamed during Causal-Cut Bootstrap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BootstrapDocChunkWire")]
pub struct BootstrapDocChunk {
    /// Originating **EventBlock** **Cid** or `CompactedDocCheckpoint` identifier.
    #[serde(with = "hex_cid")]
    pub cid: Cid,
    /// Logical timestamp of the originating block or checkpoint.
    #[serde(with = "hex_hlc")]
    pub hlc_ts: Hlc,
    /// Originating replica identifier.
    #[serde(with = "hex_node_id")]
    pub node_id: NodeId,
    /// 16-byte nonce used when encrypting this chunk.
    #[serde(with = "hex_nonce")]
    pub block_nonce: [u8; 16],
    /// Original zero-based document index inside `EventBlockMeta::docs` (`0` for checkpoints).
    pub doc_index: u32,
    /// Domain separation tag ([`DOMAIN_TAG_DOC`] or [`DOMAIN_TAG_CHECKPOINT`]).
    pub domain_tag: u32,
    /// Plaintext per-**Document** metadata bound into AAD.
    #[serde(with = "wire_doc_op_meta")]
    pub doc_meta: DocOpMeta,
    /// Base64-encoded ciphertext (`payload_salt || doc_op_bytes`).
    #[serde(with = "base64_bytes")]
    pub ciphertext: Vec<u8>,
}

impl BootstrapDocChunk {
    /// Validates `domain_tag`, rejects `DeleteDoc`, and checks embedded metadata invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `domain_tag` is neither [`DOMAIN_TAG_DOC`] nor
    /// [`DOMAIN_TAG_CHECKPOINT`], if `doc_meta` is [`DocOpKindMeta::DeleteDoc`], or if `doc_meta`
    /// fails validation.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.domain_tag != DOMAIN_TAG_DOC && self.domain_tag != DOMAIN_TAG_CHECKPOINT {
            return Err(CoreError::InvalidEncoding(format!(
                "BootstrapDocChunk domain_tag must be {DOMAIN_TAG_DOC} or {DOMAIN_TAG_CHECKPOINT}, got {}",
                self.domain_tag
            )));
        }
        if matches!(self.doc_meta.op_kind, DocOpKindMeta::DeleteDoc) {
            return Err(CoreError::InvalidEncoding(
                "BootstrapDocChunk doc_meta cannot be DeleteDoc".to_string(),
            ));
        }
        self.doc_meta.validate()
    }

    /// Builds the [`EncryptionContext`] corresponding to this chunk.
    #[must_use]
    pub fn encryption_context(&self) -> EncryptionContext<'_> {
        EncryptionContext {
            cid: self.cid,
            hlc_ts: self.hlc_ts,
            node_id: self.node_id,
            collection: &self.doc_meta.collection,
            doc_id: &self.doc_meta.doc_id,
            scope: self.doc_meta.scope.as_deref(),
            block_nonce: self.block_nonce,
            doc_index: self.doc_index,
            domain_tag: self.domain_tag,
        }
    }

    /// Decrypts and verifies this chunk's payload using `cipher`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if validation, decryption, AAD, `payload_commitment`, or structural
    /// `DocOp` verification fails.
    pub fn decrypt(&self, cipher: &dyn PayloadCipher) -> Result<([u8; 16], DocOp), CoreError> {
        self.validate()?;
        let ctx = self.encryption_context();
        open_doc_payload(cipher, &ctx, &self.doc_meta, &self.ciphertext)
    }
}

impl TryFrom<BootstrapDocChunkWire> for BootstrapDocChunk {
    type Error = CoreError;

    fn try_from(wire: BootstrapDocChunkWire) -> Result<Self, Self::Error> {
        let chunk = Self {
            cid: wire.cid,
            hlc_ts: wire.hlc_ts,
            node_id: wire.node_id,
            block_nonce: wire.block_nonce,
            doc_index: wire.doc_index,
            domain_tag: wire.domain_tag,
            doc_meta: wire.doc_meta,
            ciphertext: wire.ciphertext,
        };
        chunk.validate()?;
        Ok(chunk)
    }
}

#[derive(Deserialize)]
struct BootstrapDocMetaWire {
    collection: String,
    doc_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default, with = "wire_lww_stamp_opt")]
    tombstone: Option<LwwStamp>,
}

/// Surviving per-**Document** metadata watermark streamed during Causal-Cut Bootstrap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BootstrapDocMetaWire")]
pub struct BootstrapDocMeta {
    /// Target **Collection** name.
    pub collection: String,
    /// Target **Document** primary key (`_id`).
    pub doc_id: String,
    /// Immutable routing **Scope** (`Some` iff the **Collection** is scoped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Latest surviving **Document** deletion tombstone stamp, if any.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire_lww_stamp_opt"
    )]
    pub tombstone: Option<LwwStamp>,
}

impl BootstrapDocMeta {
    /// Validates non-empty identity fields and non-empty `scope` when present.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `collection` or `doc_id` is empty, or `scope` is
    /// `Some("")`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.collection.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "BootstrapDocMeta collection cannot be empty".to_string(),
            ));
        }
        if self.doc_id.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "BootstrapDocMeta doc_id cannot be empty".to_string(),
            ));
        }
        if self.scope.as_deref() == Some("") {
            return Err(CoreError::InvalidEncoding(format!(
                "BootstrapDocMeta scope for '{}:{}' cannot be empty",
                self.collection, self.doc_id
            )));
        }
        Ok(())
    }
}

impl TryFrom<BootstrapDocMetaWire> for BootstrapDocMeta {
    type Error = CoreError;

    fn try_from(wire: BootstrapDocMetaWire) -> Result<Self, Self::Error> {
        let meta = Self {
            collection: wire.collection,
            doc_id: wire.doc_id,
            scope: wire.scope,
            tombstone: wire.tombstone,
        };
        meta.validate()?;
        Ok(meta)
    }
}

/// Response DTO for `POST /v1/authority/bootstrap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapResponse {
    /// Pinned **Causal Sequence** cut represented by this bootstrap page.
    pub cut_seq: u64,
    /// Upper-bound HLC across all frontier blocks at `cut_seq` (`>= max(hlc)` of frontier).
    #[serde(with = "hex_hlc")]
    pub cut_hlc: Hlc,
    /// Committed **Stability Horizon** timestamp at the time of the cut.
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
    /// Global maximal **EventBlock** **Cid**s at `horizon_hlc` for compaction anchor retirement.
    #[serde(with = "hex_cid_vec")]
    pub horizon_frontier: Vec<Cid>,
    /// Global maximal **EventBlock** **Cid**s at `cut_seq`.
    #[serde(with = "hex_cid_vec")]
    pub frontier: Vec<Cid>,
    /// Pre-horizon compacted boundary anchor **Cid**s certified by the **Authority**.
    #[serde(with = "hex_cid_vec")]
    pub boundary_anchors: Vec<Cid>,
    /// Live encrypted **Document** chunks included in this page.
    pub chunks: Vec<BootstrapDocChunk>,
    /// Surviving per-**Document** metadata/tombstone watermarks included in this page.
    pub docs: Vec<BootstrapDocMeta>,
    /// Continuation cursor when additional **Document**s remain for `cut_seq`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<BootstrapCursor>,
}

/// Computes the deterministic identifier for a `CompactedDocCheckpoint` chunk.
///
/// Preimage: `SHA-256("loam:checkpoint:v1:" || horizon_hlc[10] || node_id[32] || expected_chunk_set_hash[32] || doc_leaf_hash[32])`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `doc_meta` fails validation.
pub fn compute_checkpoint_cid(
    horizon_hlc: Hlc,
    node_id: NodeId,
    expected_chunk_set_hash: [u8; 32],
    doc_meta: &DocOpMeta,
) -> Result<Cid, CoreError> {
    let leaf_hash = doc_meta.compute_leaf_hash()?;
    let mut hasher = Sha256::new();
    hasher.update(b"loam:checkpoint:v1:");
    hasher.update(horizon_hlc.to_bytes());
    hasher.update(node_id.0);
    hasher.update(expected_chunk_set_hash);
    hasher.update(leaf_hash);
    Ok(Cid(hasher.finalize().into()))
}

#[derive(Deserialize)]
struct CompactedDocCheckpointRequestWire {
    #[serde(with = "hex_cid")]
    checkpoint_cid: Cid,
    #[serde(with = "hex_hlc")]
    horizon_hlc: Hlc,
    #[serde(with = "hex_node_id")]
    node_id: NodeId,
    #[serde(with = "hex_chunk_set_hash")]
    expected_chunk_set_hash: [u8; 32],
    #[serde(with = "hex_nonce")]
    block_nonce: [u8; 16],
    #[serde(with = "wire_doc_op_meta")]
    doc_meta: DocOpMeta,
    #[serde(with = "base64_bytes")]
    ciphertext: Vec<u8>,
}

/// Request DTO for `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CompactedDocCheckpointRequestWire")]
pub struct CompactedDocCheckpointRequest {
    /// Deterministic checkpoint identifier computed by [`compute_checkpoint_cid`].
    #[serde(with = "hex_cid")]
    pub checkpoint_cid: Cid,
    /// Committed **Stability Horizon** timestamp folded by this checkpoint.
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
    /// Originating replica identifier that produced this checkpoint.
    #[serde(with = "hex_node_id")]
    pub node_id: NodeId,
    /// Optimistic CAS digest identifying the exact set of pre-horizon chunks being replaced.
    #[serde(with = "hex_chunk_set_hash")]
    pub expected_chunk_set_hash: [u8; 32],
    /// Fresh 16-byte nonce used when encrypting this checkpoint.
    #[serde(with = "hex_nonce")]
    pub block_nonce: [u8; 16],
    /// Plaintext **Document** metadata bound into AAD.
    #[serde(with = "wire_doc_op_meta")]
    pub doc_meta: DocOpMeta,
    /// Base64-encoded ciphertext (`payload_salt || doc_op_bytes`) encrypted under
    /// [`DOMAIN_TAG_CHECKPOINT`].
    #[serde(with = "base64_bytes")]
    pub ciphertext: Vec<u8>,
}

impl CompactedDocCheckpointRequest {
    /// Validates that `doc_meta` is not [`DocOpKindMeta::DeleteDoc`] and satisfies all metadata
    /// invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `doc_meta` is [`DocOpKindMeta::DeleteDoc`] or
    /// fails validation.
    pub fn validate(&self) -> Result<(), CoreError> {
        if matches!(self.doc_meta.op_kind, DocOpKindMeta::DeleteDoc) {
            return Err(CoreError::InvalidEncoding(
                "CompactedDocCheckpointRequest doc_meta cannot be DeleteDoc".to_string(),
            ));
        }
        self.doc_meta.validate()
    }

    /// Builds the [`EncryptionContext`] used for encrypting/decrypting this checkpoint.
    #[must_use]
    pub fn encryption_context(&self) -> EncryptionContext<'_> {
        EncryptionContext {
            cid: self.checkpoint_cid,
            hlc_ts: self.horizon_hlc,
            node_id: self.node_id,
            collection: &self.doc_meta.collection,
            doc_id: &self.doc_meta.doc_id,
            scope: self.doc_meta.scope.as_deref(),
            block_nonce: self.block_nonce,
            doc_index: 0,
            domain_tag: DOMAIN_TAG_CHECKPOINT,
        }
    }
}

impl TryFrom<CompactedDocCheckpointRequestWire> for CompactedDocCheckpointRequest {
    type Error = CoreError;

    fn try_from(wire: CompactedDocCheckpointRequestWire) -> Result<Self, Self::Error> {
        let req = Self {
            checkpoint_cid: wire.checkpoint_cid,
            horizon_hlc: wire.horizon_hlc,
            node_id: wire.node_id,
            expected_chunk_set_hash: wire.expected_chunk_set_hash,
            block_nonce: wire.block_nonce,
            doc_meta: wire.doc_meta,
            ciphertext: wire.ciphertext,
        };
        req.validate()?;
        Ok(req)
    }
}

/// Response DTO for `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`.
///
/// # Examples
///
/// ```
/// use loam_core::CompactedDocCheckpointResponse;
///
/// let resp = CompactedDocCheckpointResponse { replaced_chunks: 4 };
/// let json = serde_json::to_string(&resp).unwrap();
/// assert_eq!(
///     serde_json::from_str::<CompactedDocCheckpointResponse>(&json).unwrap(),
///     resp
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactedDocCheckpointResponse {
    /// Number of fragmented pre-horizon chunks replaced by this checkpoint.
    pub replaced_chunks: u64,
}

/// Response DTO for `GET /v1/authority/relay/checkpoints/{horizon_hlc}/hash`.
///
/// # Examples
///
/// ```
/// use loam_core::ChunkSetHashResponse;
///
/// let empty = ChunkSetHashResponse {
///     expected_chunk_set_hash: None,
/// };
/// assert_eq!(serde_json::to_string(&empty).unwrap(), "{}");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkSetHashResponse {
    /// Optimistic CAS digest over all live pre-horizon chunks for `(collection, doc_id)`, or
    /// `None` (omitted in JSON) when no such chunks remain.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_sha256_opt"
    )]
    pub expected_chunk_set_hash: Option<[u8; 32]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_response_rejects_malformed_hex_fields() {
        let valid_hlc = "00000000000000000100";
        let valid_cid = "a".repeat(64);
        let bad_hlc_upper = "000000000000000001AB";
        let bad_cid_short = "a".repeat(63);
        let bad_cid_upper = "A".repeat(64);

        for field_json in [
            format!(
                r#"{{"cut_seq":1,"cut_hlc":"{bad_hlc_upper}","horizon_hlc":"{valid_hlc}","horizon_frontier":[],"frontier":[],"boundary_anchors":[],"chunks":[],"docs":[]}}"#
            ),
            format!(
                r#"{{"cut_seq":1,"cut_hlc":"{valid_hlc}","horizon_hlc":"{bad_hlc_upper}","horizon_frontier":[],"frontier":[],"boundary_anchors":[],"chunks":[],"docs":[]}}"#
            ),
            format!(
                r#"{{"cut_seq":1,"cut_hlc":"{valid_hlc}","horizon_hlc":"{valid_hlc}","horizon_frontier":["{bad_cid_short}"],"frontier":[],"boundary_anchors":[],"chunks":[],"docs":[]}}"#
            ),
            format!(
                r#"{{"cut_seq":1,"cut_hlc":"{valid_hlc}","horizon_hlc":"{valid_hlc}","horizon_frontier":[],"frontier":["{bad_cid_upper}"],"boundary_anchors":[],"chunks":[],"docs":[]}}"#
            ),
            format!(
                r#"{{"cut_seq":1,"cut_hlc":"{valid_hlc}","horizon_hlc":"{valid_hlc}","horizon_frontier":[],"frontier":[],"boundary_anchors":["{valid_cid}","{bad_cid_upper}"],"chunks":[],"docs":[]}}"#
            ),
        ] {
            assert!(
                serde_json::from_str::<BootstrapResponse>(&field_json).is_err(),
                "must reject malformed BootstrapResponse: {field_json}"
            );
        }
    }

    #[test]
    fn bootstrap_chunk_and_doc_meta_reject_invalid_fields() {
        let cid = "1".repeat(64);
        let hlc = "00000000000000000001";
        let node = "2".repeat(64);
        let nonce = "3".repeat(32);
        let commit = "4".repeat(64);

        // Invalid domain_tag (3).
        let bad_tag = format!(
            r#"{{"cid":"{cid}","hlc_ts":"{hlc}","node_id":"{node}","block_nonce":"{nonce}","doc_index":0,"domain_tag":3,"doc_meta":{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"upsert","fields":[{{"type":"scalar","name":"title"}}]}},"payload_commitment":"{commit}"}},"ciphertext":"AQ=="}}"#
        );
        assert!(serde_json::from_str::<BootstrapDocChunk>(&bad_tag).is_err());

        // Invalid base64 ciphertext.
        let bad_b64 = format!(
            r#"{{"cid":"{cid}","hlc_ts":"{hlc}","node_id":"{node}","block_nonce":"{nonce}","doc_index":0,"domain_tag":1,"doc_meta":{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"upsert","fields":[{{"type":"scalar","name":"title"}}]}},"payload_commitment":"{commit}"}},"ciphertext":"AQ"}}"#
        );
        assert!(serde_json::from_str::<BootstrapDocChunk>(&bad_b64).is_err());

        // DeleteDoc is invalid in BootstrapDocChunk (tombstones live in BootstrapDocMeta).
        let zero_commit = "0".repeat(64);
        let delete_chunk = format!(
            r#"{{"cid":"{cid}","hlc_ts":"{hlc}","node_id":"{node}","block_nonce":"{nonce}","doc_index":0,"domain_tag":1,"doc_meta":{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"delete_doc"}},"payload_commitment":"{zero_commit}"}},"ciphertext":"AQ=="}}"#
        );
        assert!(serde_json::from_str::<BootstrapDocChunk>(&delete_chunk).is_err());

        // Empty collection / doc_id / scope on BootstrapDocMeta.
        for bad_meta in [
            r#"{"collection":"","doc_id":"t1"}"#,
            r#"{"collection":"tasks","doc_id":""}"#,
            r#"{"collection":"tasks","doc_id":"t1","scope":""}"#,
        ] {
            assert!(
                serde_json::from_str::<BootstrapDocMeta>(bad_meta).is_err(),
                "must reject invalid BootstrapDocMeta: {bad_meta}"
            );
        }
    }

    #[test]
    fn checkpoint_request_rejects_malformed_hex_and_base64() {
        let cid = "1".repeat(64);
        let hlc = "00000000000000000005";
        let node = "2".repeat(64);
        let hash = "3".repeat(64);
        let nonce = "4".repeat(32);
        let commit = "5".repeat(64);
        let doc_meta = format!(
            r#"{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"upsert","fields":[{{"type":"scalar","name":"title"}}]}},"payload_commitment":"{commit}"}}"#
        );

        let cases = [
            (
                "checkpoint_cid",
                "Z".repeat(64),
                hlc,
                node.clone(),
                hash.clone(),
                nonce.clone(),
                "AQ==",
            ),
            (
                "horizon_hlc",
                cid.clone(),
                "0000000000000000000",
                node.clone(),
                hash.clone(),
                nonce.clone(),
                "AQ==",
            ),
            (
                "node_id",
                cid.clone(),
                hlc,
                "A".repeat(64),
                hash.clone(),
                nonce.clone(),
                "AQ==",
            ),
            (
                "expected_chunk_set_hash",
                cid.clone(),
                hlc,
                node.clone(),
                "3".repeat(63),
                nonce.clone(),
                "AQ==",
            ),
            (
                "block_nonce",
                cid.clone(),
                hlc,
                node.clone(),
                hash.clone(),
                "4".repeat(31),
                "AQ==",
            ),
            ("ciphertext", cid, hlc, node, hash, nonce, "***"),
        ];

        for (label, c, h, n, ch, bn, ct) in cases {
            let json = format!(
                r#"{{"checkpoint_cid":"{c}","horizon_hlc":"{h}","node_id":"{n}","expected_chunk_set_hash":"{ch}","block_nonce":"{bn}","doc_meta":{doc_meta},"ciphertext":"{ct}"}}"#
            );
            assert!(
                serde_json::from_str::<CompactedDocCheckpointRequest>(&json).is_err(),
                "must reject malformed {label}"
            );
        }

        // DeleteDoc is invalid in CompactedDocCheckpointRequest.
        let delete_meta = format!(
            r#"{{"collection":"tasks","doc_id":"t1","scope":"proj:A","op_kind":{{"type":"delete_doc"}},"payload_commitment":"{}"}}"#,
            "0".repeat(64)
        );
        let delete_cp = format!(
            r#"{{"checkpoint_cid":"{}","horizon_hlc":"{hlc}","node_id":"{}","expected_chunk_set_hash":"{}","block_nonce":"{}","doc_meta":{delete_meta},"ciphertext":"AQ=="}}"#,
            "1".repeat(64),
            "2".repeat(64),
            "3".repeat(64),
            "4".repeat(32)
        );
        assert!(serde_json::from_str::<CompactedDocCheckpointRequest>(&delete_cp).is_err());
    }
}
