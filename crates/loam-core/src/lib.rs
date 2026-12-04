//! Core causal types, **Document** mutation payloads, and binary codecs for Loam.

/// Hybrid Logical Clock, replica identity, and controllable clock traits.
pub mod clock;
/// Deterministic binary encoders and decoders for blocks and field values.
pub mod codec;
/// Core error definitions.
pub mod error;
/// Content-addressed [`EventBlock`] and **Document** mutation payloads.
pub mod model;

pub use clock::{Clock, Hlc, LwwStamp, ManualClock, NodeId, SystemClock};
pub use error::CoreError;
pub use model::{Cid, DocOp, EventBlock, FieldType, Fields, Id, Value};
