//! Core CRDT, causal clock, **Document**/**EventBlock** models, **MST**, **SnapshotBlock**, **Authority** DTOs, and binary codecs for Loam.

/// Optional **Authority** wire records, strict hex/base64 adapters, and REST API v1 JSON DTOs.
pub mod authority;
/// Hybrid Logical Clock, replica identity, and controllable clock traits.
pub mod clock;
/// Deterministic binary encoders and decoders for blocks and field values.
pub mod codec;
/// Core error definitions.
pub mod error;
/// Recursive [`LoamMap`] CRDT field value, [`MapKey`], and minimal [`MapDelta`] ops.
pub mod map;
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
    AuthorityStatusResponse, ConsensusAckRequest, ConsensusAckResponse, ConsensusKvListResponse,
    ConsensusKvPutRequest, HorizonState, JoinNodeRequest, JoinNodeResponse, RelayBlockEnvelope,
    RelayPullResponse, RelayPushRequest, RelayPushResponse, SnapshotMeta, SnapshotResponse,
    SnapshotUploadRequest, decode_cid_hex, decode_hlc_hex, decode_node_id_hex, decode_sha256_hex,
    encode_cid_hex, encode_hlc_hex, encode_node_id_hex, encode_sha256_hex, validate_json_value,
};
pub use clock::{Clock, Hlc, LwwStamp, ManualClock, NodeId, SystemClock};
pub use codec::{
    decode_event_block, decode_event_blocks, decode_frontier, encode_event_block,
    encode_event_blocks, encode_frontier, verify_event_block_envelope_header,
};
pub use error::CoreError;
pub use map::{LoamMap, MAX_MAP_DEPTH, MapDelta, MapKey, MapOp};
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
