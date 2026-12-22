//! Core CRDT, causal clock, **Document**/**EventBlock** models, **MST**, **SnapshotBlock**, **Authority** DTOs, and binary codecs for Loam.

/// Optional **Authority** wire records, strict hex/base64 adapters, and REST API v1 JSON DTOs.
pub mod authority;
/// Trait-only [`PayloadCipher`] seam, [`EncryptionContext`], and canonical metadata-bound AAD.
pub mod cipher;
/// Hybrid Logical Clock, replica identity, and controllable clock traits.
pub mod clock;
/// Deterministic binary encoders and decoders for blocks and field values.
pub mod codec;
/// Core error definitions.
pub mod error;
/// Recursive [`LoamMap`] CRDT field value, [`MapKey`], and minimal [`MapDelta`] ops.
pub mod map;
/// Plaintext **EventBlock** metadata, `docs_merkle_root`, and compact Merkle multiproofs.
pub mod merkle;
/// Content-addressed [`EventBlock`] and **Document** mutation payloads.
pub mod model;
/// Deterministic base-16 **MST** data structure, node codec, and 512-node LRU cache.
pub mod mst;
/// Canonical replica-exported [`SnapshotBlock`] baseline format, validation, and binary codec.
pub mod snapshot;
/// Sans-I/O RBSR synchronization protocol messages and canonical binary codecs.
pub mod sync;

pub use authority::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AUTHORITY_SNAPSHOT_KEY,
    AUTHORITY_SYSTEM_PREFIX, AuthorityApiError, AuthorityErrorBody, AuthorityRecord,
    AuthorityStatusResponse, BootstrapCursor, BootstrapDocChunk, BootstrapDocMeta,
    BootstrapRequest, BootstrapResponse, CollectionFilter, CompactedDocCheckpointRequest,
    ConsensusAckRequest, ConsensusAckResponse, ConsensusKvListResponse, ConsensusKvPutRequest,
    EncryptedRelayBlock, EncryptedRelayPullResponse, EncryptedRelayPushRequest,
    EncryptedRelayPushResponse, HorizonState, JoinNodeRequest, JoinNodeResponse,
    RelayBlockEnvelope, RelayPullRequest, RelayPullResponse, RelayPushRequest, RelayPushResponse,
    SlicedRelayBlock, SnapshotMeta, SnapshotResponse, SnapshotUploadRequest, SyncFilter, SyncMode,
    compute_checkpoint_cid, decode_cid_hex, decode_hash16_hex, decode_hlc_hex, decode_node_id_hex,
    decode_nonce_hex, decode_sha256_hex, encode_cid_hex, encode_hash16_hex, encode_hlc_hex,
    encode_node_id_hex, encode_nonce_hex, encode_sha256_hex, validate_json_value,
};
pub use cipher::{
    DOMAIN_TAG_CHECKPOINT, DOMAIN_TAG_DOC, EncryptionContext, PayloadCipher,
    build_map_key_op_metas, canonical_doc_aad, encode_doc_op_bytes, generate_random_nonce,
    open_doc_payload, seal_doc_payload, verify_doc_op_matches_meta,
};
pub use clock::{Clock, Hlc, LwwStamp, ManualClock, NodeId, SystemClock};
pub use codec::{
    decode_doc_op, decode_doc_op_meta, decode_event_block, decode_event_block_meta,
    decode_event_blocks, decode_frontier, decode_merkle_proof, encode_doc_op, encode_doc_op_meta,
    encode_event_block, encode_event_block_meta, encode_event_blocks, encode_frontier,
    encode_merkle_proof, verify_event_block_envelope_header,
};
pub use error::CoreError;
pub use map::{LoamMap, MAX_MAP_DEPTH, MapDelta, MapKey, MapOp};
pub use merkle::{
    DocOpKindMeta, DocOpMeta, DocPayload, DocsMerkleProof, EventBlockMeta, FieldOpMeta,
    MapKeyOpKind, MapKeyOpMeta, build_docs_merkle_proof, compute_docs_merkle_root,
    compute_payload_commitment, verify_docs_merkle_proof,
};
pub use model::{Cid, CollectionName, DocOp, EventBlock, FieldType, Fields, Id, Value};
pub use mst::{
    EMPTY_ROOT_HASH, Mst, MstFlushDelta, MstKey, MstMeta, MstNode, MstNodeId, MstNodeRef,
    MstRangeEntry, MstStore,
};
pub use snapshot::{
    MAX_SNAPSHOT_MAP_ENTRIES, SNAPSHOT_WIRE_VERSION, SnapshotBlock, SnapshotCollection,
    SnapshotDocument, SnapshotField, SnapshotMapEntry, SnapshotStamp, decode_snapshot_block,
    encode_snapshot_block, verify_snapshot_block_header,
};
pub use sync::{
    DEFAULT_SYNC_CHUNK_BLOCKS, KeyInterval, MAX_RECONCILE_ITEMS_PER_MSG, MAX_WANT_KEYS_PER_MSG,
    RBSR_TRUNCATION_THRESHOLD, ReconcileItem, SubtreeSummary, SyncMessage, decode_sync_message,
    encode_sync_message,
};
