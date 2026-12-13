//! Core causal types, **Document** mutation payloads, and binary codecs for Loam.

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
/// Sans-I/O RBSR synchronization protocol messages and canonical binary codecs.
pub mod sync;

pub use clock::{Clock, Hlc, LwwStamp, ManualClock, NodeId, SystemClock};
pub use codec::{
    decode_event_block, decode_event_blocks, decode_frontier, encode_event_block,
    encode_event_blocks, encode_frontier,
};
pub use error::CoreError;
pub use map::{LoamMap, MAX_MAP_DEPTH, MapDelta, MapKey, MapOp};
pub use model::{Cid, CollectionName, DocOp, EventBlock, FieldType, Fields, Id, Value};
pub use mst::{
    EMPTY_ROOT_HASH, Mst, MstFlushDelta, MstKey, MstMeta, MstNode, MstNodeId, MstNodeRef,
    MstRangeEntry, MstStore,
};
pub use sync::{
    DEFAULT_SYNC_CHUNK_BLOCKS, KeyInterval, RBSR_TRUNCATION_THRESHOLD, ReconcileItem,
    SubtreeSummary, SyncMessage, decode_sync_message, encode_sync_message,
};
