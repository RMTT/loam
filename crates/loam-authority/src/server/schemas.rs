//! `utoipa::ToSchema` wire schema mirrors matching `loam-core`'s exact JSON serialization
//! without adding `utoipa` as a dependency of `loam-core`.

use serde::Serialize;
use utoipa::ToSchema;

/// 32-byte SHA-256 EventBlock or checkpoint identifier in lowercase hex.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = Cid, value_type = String, pattern = "^[0-9a-f]{64}$")]
pub struct CidSchema(String);

/// 32-byte replica identifier in lowercase hex.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = NodeId, value_type = String, pattern = "^[0-9a-f]{64}$")]
pub struct NodeIdSchema(String);

/// 32-byte SHA-256 digest in lowercase hex.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = Sha256Hex, value_type = String, pattern = "^[0-9a-f]{64}$")]
pub struct Sha256HexSchema(String);

/// 16-byte nonce or keyed map-path digest in lowercase hex.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = Hash16Hex, value_type = String, pattern = "^[0-9a-f]{32}$")]
pub struct Hash16HexSchema(String);

/// 10-byte big-endian Hybrid Logical Clock (`u64 physical_ms || u16 counter`) in lowercase hex.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = Hlc, value_type = String, pattern = "^[0-9a-f]{20}$")]
pub struct HlcSchema(String);

/// Standard padded RFC 4648 base64 bytes.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = Base64Bytes, value_type = String, format = Byte)]
pub struct Base64BytesSchema(String);

/// Last-Write-Wins causal stamp `(hlc_ts, node_id)`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = LwwStamp)]
pub struct LwwStampSchema {
    #[schema(value_type = HlcSchema)]
    pub hlc_ts: String,
    #[schema(value_type = NodeIdSchema)]
    pub node_id: String,
}

/// Subscription rule targeting one replicated Collection and an optional set of immutable Scopes.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CollectionFilter)]
pub struct CollectionFilterSchema {
    #[schema(min_length = 1)]
    pub collection: String,
    /// `null` or omitted subscribes to the whole Collection; an empty array matches zero Documents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

/// Internally-tagged subscription filter selecting Full or Partial replication.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = SyncFilter)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SyncFilterSchema {
    Full,
    Partial {
        collections: Vec<CollectionFilterSchema>,
    },
}

/// Mutation kind for an opaque 16-byte keyed `LoamMap` delta path digest.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = MapKeyOpKind)]
#[serde(rename_all = "snake_case")]
pub enum MapKeyOpKindSchema {
    SetScalar,
    SetMap,
    Remove,
}

/// Plaintext keyed-hash metadata for a single mutated key path inside a `LoamMap` delta.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = MapKeyOpMeta)]
pub struct MapKeyOpMetaSchema {
    #[schema(value_type = Hash16HexSchema)]
    pub key_hash: String,
    #[schema(value_type = Vec<Hash16HexSchema>)]
    pub parent_hashes: Vec<String>,
    pub kind: MapKeyOpKindSchema,
}

/// Internally-tagged field-level metadata carried inside `DocOpMeta`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = FieldOpMeta)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FieldOpMetaSchema {
    Scalar {
        #[schema(min_length = 1)]
        name: String,
    },
    MapFull {
        #[schema(min_length = 1)]
        name: String,
    },
    MapDelta {
        #[schema(min_length = 1)]
        name: String,
        ensure_map: bool,
        ops: Vec<MapKeyOpMetaSchema>,
    },
}

/// Internally-tagged document operation summary carried inside `DocOpMeta`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = DocOpKindMeta)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DocOpKindMetaSchema {
    DeleteDoc,
    Upsert { fields: Vec<FieldOpMetaSchema> },
    Patch { fields: Vec<FieldOpMetaSchema> },
}

/// Plaintext per-Document metadata shared with the Authority and hashed into `docs_merkle_root`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = DocOpMeta)]
pub struct DocOpMetaSchema {
    #[schema(min_length = 1)]
    pub collection: String,
    #[schema(min_length = 1)]
    pub doc_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1)]
    pub scope: Option<String>,
    pub op_kind: DocOpKindMetaSchema,
    #[schema(value_type = Sha256HexSchema)]
    pub payload_commitment: String,
}

/// Plaintext causal, routing, and per-Document metadata header of an EventBlock.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = EventBlockMeta)]
pub struct EventBlockMetaSchema {
    #[schema(value_type = CidSchema)]
    pub cid: String,
    #[schema(value_type = HlcSchema)]
    pub hlc_ts: String,
    #[schema(value_type = NodeIdSchema)]
    pub node_id: String,
    #[schema(value_type = Vec<CidSchema>)]
    pub parents: Vec<String>,
    pub doc_count: u32,
    pub docs: Vec<DocOpMetaSchema>,
}

/// Compact `O(log m)` Merkle multiproof for sliced multi-document EventBlocks.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = DocsMerkleProof)]
pub struct DocsMerkleProofSchema {
    pub leaf_indices: Vec<u32>,
    #[schema(value_type = Vec<Sha256HexSchema>)]
    pub sibling_hashes: Vec<String>,
}

/// Two-stage Stability Horizon state agreed by Authority consensus (`_loam/horizon`).
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = HorizonState)]
pub struct HorizonStateSchema {
    #[schema(value_type = HlcSchema)]
    pub horizon_hlc: String,
    #[schema(value_type = HlcSchema)]
    pub sealed_hlc: String,
    pub sealed_seq: u64,
    #[schema(value_type = Vec<CidSchema>)]
    pub horizon_frontier: Vec<String>,
}

/// Consensus record stored in `_loam_authority` (system records and CAS app KV).
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = AuthorityRecord)]
pub struct AuthorityRecordSchema {
    #[schema(min_length = 1)]
    pub key: String,
    pub version: u64,
    pub deleted: bool,
    /// Validated UTF-8 JSON document string when `deleted` is `false`; `null` when `deleted` is `true`.
    pub value: Option<String>,
}

/// Response body for `GET /v1/authority/status`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = AuthorityStatusResponse)]
pub struct AuthorityStatusResponseSchema {
    #[schema(example = 1)]
    pub protocol_version: u32,
    #[schema(min_length = 1)]
    pub authority_id: String,
    pub horizon: HorizonStateSchema,
    pub latest_causal_seq: u64,
    pub max_pruned_seq: u64,
    pub kv_revision: u64,
    pub max_clock_skew_ms: Option<u64>,
}

/// Encrypted unsliced EventBlock envelope pushed to `POST /v1/authority/relay/blocks`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = EncryptedRelayBlock)]
pub struct EncryptedRelayBlockSchema {
    pub meta: EventBlockMetaSchema,
    #[schema(value_type = Hash16HexSchema)]
    pub block_nonce: String,
    #[schema(value_type = Vec<Base64BytesSchema>)]
    pub ciphertexts: Vec<String>,
}

/// Request body for `POST /v1/authority/relay/blocks`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = RelayPushRequest)]
pub struct RelayPushRequestSchema {
    #[schema(value_type = NodeIdSchema)]
    pub node_id: String,
    #[schema(min_items = 1)]
    pub blocks: Vec<EncryptedRelayBlockSchema>,
}

/// Response body for `POST /v1/authority/relay/blocks`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = RelayPushResponse)]
pub struct RelayPushResponseSchema {
    pub accepted_count: u64,
    pub duplicate_count: u64,
    pub staged_count: u64,
    pub latest_causal_seq: u64,
    #[schema(value_type = HlcSchema)]
    pub horizon_hlc: String,
}

/// Request body for `POST /v1/authority/relay/pull`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = RelayPullRequest)]
pub struct RelayPullRequestSchema {
    pub after_seq: u64,
    #[schema(minimum = 1, maximum = 1024)]
    pub limit: u32,
    pub filter: SyncFilterSchema,
}

/// Filtered, optionally sliced EventBlock returned by `POST /v1/authority/relay/pull`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = SlicedRelayBlock)]
pub struct SlicedRelayBlockSchema {
    #[schema(minimum = 1)]
    pub causal_seq: u64,
    pub meta: EventBlockMetaSchema,
    #[schema(value_type = Hash16HexSchema)]
    pub block_nonce: String,
    #[schema(value_type = Vec<Base64BytesSchema>)]
    pub ciphertexts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_proof: Option<DocsMerkleProofSchema>,
    #[schema(value_type = Vec<CidSchema>)]
    pub projected_parents: Vec<String>,
    #[schema(value_type = Vec<CidSchema>)]
    pub compacted_anchors: Vec<String>,
}

/// Response body for `POST /v1/authority/relay/pull`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = RelayPullResponse)]
pub struct RelayPullResponseSchema {
    pub blocks: Vec<SlicedRelayBlockSchema>,
    pub next_seq: u64,
    pub latest_causal_seq: u64,
    pub max_pruned_seq: u64,
    pub has_more: bool,
}

/// Pagination cursor for Causal-Cut Bootstrap responses.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = BootstrapCursor)]
pub struct BootstrapCursorSchema {
    pub after_collection: String,
    pub after_doc_id: String,
}

/// Request body for `POST /v1/authority/bootstrap`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = BootstrapRequest)]
pub struct BootstrapRequestSchema {
    pub filter: SyncFilterSchema,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<BootstrapCursorSchema>,
    #[schema(minimum = 1, maximum = 1024)]
    pub limit: u32,
}

/// Live encrypted Document chunk streamed during Causal-Cut Bootstrap.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = BootstrapDocChunk)]
pub struct BootstrapDocChunkSchema {
    #[schema(value_type = CidSchema)]
    pub cid: String,
    #[schema(value_type = HlcSchema)]
    pub hlc_ts: String,
    #[schema(value_type = NodeIdSchema)]
    pub node_id: String,
    #[schema(value_type = Hash16HexSchema)]
    pub block_nonce: String,
    pub doc_index: u32,
    /// `1` (`DOMAIN_TAG_DOC`) or `2` (`DOMAIN_TAG_CHECKPOINT`).
    pub domain_tag: u32,
    pub doc_meta: DocOpMetaSchema,
    #[schema(value_type = Base64BytesSchema)]
    pub ciphertext: String,
}

/// Surviving per-Document metadata watermark streamed during Causal-Cut Bootstrap.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = BootstrapDocMeta)]
pub struct BootstrapDocMetaSchema {
    #[schema(min_length = 1)]
    pub collection: String,
    #[schema(min_length = 1)]
    pub doc_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(min_length = 1)]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tombstone: Option<LwwStampSchema>,
}

/// Response body for `POST /v1/authority/bootstrap`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = BootstrapResponse)]
pub struct BootstrapResponseSchema {
    pub cut_seq: u64,
    #[schema(value_type = HlcSchema)]
    pub cut_hlc: String,
    #[schema(value_type = HlcSchema)]
    pub horizon_hlc: String,
    #[schema(value_type = Vec<CidSchema>)]
    pub horizon_frontier: Vec<String>,
    #[schema(value_type = Vec<CidSchema>)]
    pub frontier: Vec<String>,
    #[schema(value_type = Vec<CidSchema>)]
    pub boundary_anchors: Vec<String>,
    pub chunks: Vec<BootstrapDocChunkSchema>,
    pub docs: Vec<BootstrapDocMetaSchema>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<BootstrapCursorSchema>,
}

/// Request body for `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CompactedDocCheckpointRequest)]
pub struct CompactedDocCheckpointRequestSchema {
    #[schema(value_type = CidSchema)]
    pub checkpoint_cid: String,
    #[schema(value_type = HlcSchema)]
    pub horizon_hlc: String,
    #[schema(value_type = NodeIdSchema)]
    pub node_id: String,
    #[schema(value_type = Sha256HexSchema)]
    pub expected_chunk_set_hash: String,
    #[schema(value_type = Hash16HexSchema)]
    pub block_nonce: String,
    pub doc_meta: DocOpMetaSchema,
    #[schema(value_type = Base64BytesSchema)]
    pub ciphertext: String,
}

/// Response body for `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CompactedDocCheckpointResponse)]
pub struct CompactedDocCheckpointResponseSchema {
    pub replaced_chunks: u64,
}

/// Response body for `GET /v1/authority/relay/checkpoints/{horizon_hlc}/hash`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = ChunkSetHashResponse)]
pub struct ChunkSetHashResponseSchema {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Sha256HexSchema>)]
    pub expected_chunk_set_hash: Option<String>,
}

/// Request body for `PUT /v1/authority/consensus/nodes/{node_id}`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = JoinNodeRequest)]
pub struct JoinNodeRequestSchema {
    #[schema(example = 1)]
    pub protocol_version: u32,
    #[schema(value_type = HlcSchema)]
    pub horizon_hlc: String,
    #[schema(value_type = HlcSchema)]
    pub pushed_hlc: String,
    pub pulled_seq: u64,
}

/// Response body for `PUT /v1/authority/consensus/nodes/{node_id}`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = JoinNodeResponse)]
pub struct JoinNodeResponseSchema {
    #[schema(min_length = 1)]
    pub authority_id: String,
    #[schema(value_type = NodeIdSchema)]
    pub node_id: String,
    pub horizon: HorizonStateSchema,
    pub kv_revision: u64,
    pub latest_causal_seq: u64,
    pub max_pruned_seq: u64,
}

/// Request body for `POST /v1/authority/consensus/ack`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = ConsensusAckRequest)]
pub struct ConsensusAckRequestSchema {
    #[schema(value_type = NodeIdSchema)]
    pub node_id: String,
    #[schema(value_type = HlcSchema)]
    pub pushed_hlc: String,
    pub pulled_seq: u64,
}

/// Response body for `POST /v1/authority/consensus/ack`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = ConsensusAckResponse)]
pub struct ConsensusAckResponseSchema {
    pub horizon: HorizonStateSchema,
    pub kv_revision: u64,
}

/// Response body for `GET /v1/authority/consensus/kv`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = ConsensusKvListResponse)]
pub struct ConsensusKvListResponseSchema {
    pub kv_revision: u64,
    pub records: Vec<AuthorityRecordSchema>,
}

/// Request body for `PUT /v1/authority/consensus/kv/{key}`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = ConsensusKvPutRequest)]
pub struct ConsensusKvPutRequestSchema {
    pub expected_version: u64,
    /// Validated UTF-8 JSON document string.
    pub value: String,
}

/// Structured error body nested under `AuthorityApiError.error`.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = AuthorityErrorBody)]
pub struct AuthorityErrorBodySchema {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<HlcSchema>)]
    pub horizon_hlc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Vec<CidSchema>>)]
    pub stale_cids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Vec<CidSchema>>)]
    pub conflicting_cids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_pruned_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_clock_skew_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_time_ms: Option<u64>,
}

/// Normative JSON error envelope returned by Authority REST API v1 endpoints.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = AuthorityApiError)]
pub struct AuthorityApiErrorSchema {
    pub error: AuthorityErrorBodySchema,
}
