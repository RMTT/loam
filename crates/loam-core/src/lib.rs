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

pub use clock::{Clock, Hlc, LwwStamp, ManualClock, NodeId, SystemClock};
pub use error::CoreError;
pub use map::{LoamMap, LoamMapKey, LoamValue, MAX_MAP_DEPTH, MapDelta, MapKey, MapOp};
pub use model::{Cid, CollectionName, DocOp, EventBlock, FieldType, Fields, Id, Value};
pub use mst::{
    EMPTY_ROOT_HASH, Mst, MstFlushDelta, MstKey, MstMeta, MstNode, MstNodeId, MstNodeRef,
    MstRangeEntry, MstStore,
};
