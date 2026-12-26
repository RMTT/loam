//! Local-first Pipelined Merkle-CRDT **Document** database with SQL **Present Table** support.
//!
//! Declare replicated or local-only **Collection**s with [`#[collection]`](loam_macros::collection)
//! and operate on **Document**s directly via typed [`Id<T>`] or dynamic [`Id`] addresses across
//! [`LoamDb`], [`LoamTx`], and [`LoamReader`].
//!
//! # Examples
//!
//! ```
//! use loam::{Doc, Fields, LoamDb, NodeId, collection};
//!
//! #[collection("todos")]
//! #[derive(Debug, Clone, PartialEq)]
//! struct Todo {
//!     title: String,
//!     done: bool,
//! }
//!
//! #[collection("ui_prefs", replicated = false)]
//! #[derive(Debug, Clone, PartialEq)]
//! struct UiPref {
//!     theme: String,
//! }
//!
//! let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
//! db.register::<Todo>().unwrap();
//! db.register::<UiPref>().unwrap();
//!
//! let item = Todo {
//!     title: "Model CRDT Documents".to_string(),
//!     done: false,
//! };
//! let id = db.create(&item).unwrap();
//! assert_eq!(db.get(&id).unwrap(), Some(Doc::new(id.clone(), item)));
//!
//! db.patch(&id, Fields::new().set("done", true)).unwrap();
//! assert!(db.get(&id).unwrap().unwrap().done);
//!
//! let pref = UiPref {
//!     theme: "dark".to_string(),
//! };
//! db.put(&UiPref::id("appearance"), &pref).unwrap();
//! assert_eq!(db.sync().export_since(&[]).unwrap().len(), 2, "local-only collection emits no EventBlock");
//! ```

#[cfg(feature = "authority-memory")]
/// Value-free Blind CRDT Metadata Engine, horizon GC, checkpoints, and Causal-Cut Bootstrap.
#[path = "example-implementation/blind_crdt.rs"]
pub mod blind_crdt;
#[cfg(feature = "authority-memory")]
/// Metadata-only causal DAG router, slice indexes, and memoized `projected_parents` engine.
#[path = "example-implementation/causal_router.rs"]
pub mod causal_router;
#[cfg(feature = "authority-memory")]
#[path = "example-implementation/memory.rs"]
mod memory;
#[cfg(feature = "authority-server")]
/// Optional Axum HTTP reference server serving the TypeSpec-compiled OpenAPI 3.2 specification.
#[path = "example-implementation/server/mod.rs"]
pub mod server;

#[cfg(feature = "authority-memory")]
pub use blind_crdt::{BlindCrdtEngine, ChunkId, CompactionSummary, compute_chunk_set_hash};
#[cfg(feature = "authority-memory")]
pub use causal_router::{CausalRouter, HorizonPruneSummary};
pub use loam_authority::{Authority, OPENAPI_SPEC_YAML};
pub use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AUTHORITY_SYSTEM_PREFIX, AuthorityApiError,
    AuthorityErrorBody, AuthorityRecord, AuthorityStatusResponse, BootstrapCursor,
    BootstrapDocChunk, BootstrapDocMeta, BootstrapRequest, BootstrapResponse, ChunkSetHashResponse,
    Cid, Clock, CollectionFilter, CollectionName, CompactedDocCheckpointRequest,
    CompactedDocCheckpointResponse, ConsensusAckRequest, ConsensusAckResponse,
    ConsensusKvListResponse, ConsensusKvPutRequest, CoreError, DEFAULT_SYNC_CHUNK_BLOCKS,
    DOMAIN_TAG_CHECKPOINT, DOMAIN_TAG_DOC, DocOp, DocOpKindMeta, DocOpMeta, DocsMerkleProof,
    EMPTY_ROOT_HASH, EncryptedRelayBlock, EncryptionContext, EventBlock, EventBlockMeta,
    FieldOpMeta, FieldType, Fields, Hlc, HorizonState, Id, JoinNodeRequest, JoinNodeResponse,
    KeyInterval, LoamMap, LwwStamp, ManualClock, MapDelta, MapKey, MapKeyOpKind, MapKeyOpMeta,
    MapOp, MstKey, MstRangeEntry, NodeId, PayloadCipher, RBSR_TRUNCATION_THRESHOLD, ReconcileItem,
    RelayPullRequest, RelayPullResponse, RelayPushRequest, RelayPushResponse, SlicedRelayBlock,
    SubtreeSummary, SyncFilter, SyncMessage, SyncMode, SystemClock, Value, build_docs_merkle_proof,
    compute_checkpoint_cid, compute_docs_merkle_root, compute_payload_commitment,
    decode_event_block, decode_event_blocks, decode_frontier, decode_sync_message,
    encode_event_block, encode_event_blocks, encode_frontier, encode_sync_message,
    generate_random_nonce, open_doc_payload, seal_doc_payload, verify_docs_merkle_proof,
};
pub use loam_db::{
    AuthorityPushReport, AuthoritySyncReport, CollectionSchema, CompactionReport,
    DEFAULT_AUTHORITY_PAGE_LIMIT, DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS,
    DEFAULT_AUTHORITY_PUSH_BATCH_BYTES, DEFAULT_REACTOR_BATCH_BLOCKS, DEFAULT_WAL_AUTOCHECKPOINT,
    DOC_ID_COLUMN, Doc, DocMetaSummary, DocTarget, Document, FastForwardReport, FieldDef, IndexDef,
    IngestReport, LoamAuthority, LoamAuthorityReader, LoamConfig, LoamDb, LoamError, LoamReader,
    LoamSync, LoamTx, ProjectedEventBlock, Query, QueryParams, ReactorIngestReport, ReactorStatus,
    Reader, SyncConfig, SyncSession, SyncStats, WalCheckpointMode, WalCheckpointStatus,
    WalSynchronous, Writer, generate_uuid_v7,
};
pub use loam_macros::collection;
#[cfg(feature = "authority-memory")]
pub use memory::{
    AuthorityService, DEFAULT_MAX_KV_KEY_BYTES, DEFAULT_MAX_KV_VALUE_BYTES,
    DEFAULT_MAX_RELAY_BATCH_BLOCKS, DEFAULT_MAX_RELAY_BATCH_BYTES, DEFAULT_MAX_RELAY_TOTAL_BYTES,
    DEFAULT_PULL_LIMIT, MAX_PULL_LIMIT, MemoryAuthority,
};
pub use rusqlite::{self, named_params, params};
