//! Embedded SQLite engine, CRDT **Document** runtime, and C preupdate hooks for Loam.

pub use loam_authority::Authority;
pub use loam_core::{
    CollectionName, DEFAULT_SYNC_CHUNK_BLOCKS, FieldType, Fields, Id, KeyInterval, LoamMap,
    MapDelta, MapKey, MapOp, RBSR_TRUNCATION_THRESHOLD, ReconcileItem, SubtreeSummary, SyncMessage,
    Value,
};
pub use rusqlite;

/// Optional **Authority** client lifecycle, `_loam_authority` consensus state, horizon compaction, and Causal-Cut Bootstrap onboarding.
pub mod authority;
pub(crate) mod bitpack;
/// Per-**Document** Last-Write-Wins CRDT inline stamp metadata (`_loam_*`) and dormant state (`_loam_dormant_state`).
pub mod doc_state;
/// Typed [`Document`] trait, [`Doc`] wrapper, and UUIDv7 document-ID helpers.
pub mod document;
/// Primary [`LoamDb`] replica engine and [`LoamConfig`].
pub mod engine;
/// Error definitions for `loam-db`.
pub mod error;
pub(crate) mod hooks;
pub(crate) mod map_state;
pub(crate) mod mst_store;
/// Key-addressed [`Reader`] / [`Writer`] capability traits and [`DocTarget`] dispatch.
pub mod ops;
/// Fluent [`Query`] builder and [`QueryParams`] parameter bindings.
pub mod query;
/// Pipelined causal materialization reactor types and state machine.
pub mod reactor;
/// Concurrent read-only WAL [`LoamReader`] connection.
pub mod reader;
/// Declarative **Collection** schema registration and **Present Table** DDL projection.
pub mod schema;
pub(crate) mod sql;
/// Embedded SQLite storage internals.
pub(crate) mod storage;
/// Transport-agnostic synchronization handle and report types.
pub mod sync;
/// Transactional [`LoamTx`] handle supporting key-addressed CRUD, savepoints, and raw SQL.
pub mod tx;

pub use authority::{
    AuthorityPushReport, AuthoritySyncReport, CompactionReport, DEFAULT_AUTHORITY_PAGE_LIMIT,
    DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS, DEFAULT_AUTHORITY_PUSH_BATCH_BYTES, FastForwardReport,
    LoamAuthority, LoamAuthorityReader,
};
pub use doc_state::{DocMetaSummary, DocStamps, FieldStamp, InlineMetaRow, PeerId};
pub use document::{Doc, Document, generate_uuid_v7};
pub use engine::{
    DEFAULT_WAL_AUTOCHECKPOINT, LoamConfig, LoamDb, WalCheckpointMode, WalCheckpointStatus,
    WalSynchronous,
};
pub use error::LoamError;
pub use ops::{DocTarget, Reader, Writer};
pub use query::{Query, QueryParams};
pub use reactor::{
    DEFAULT_REACTOR_BATCH_BLOCKS, ProjectedEventBlock, ReactorIngestReport, ReactorStatus,
};
pub use reader::LoamReader;
pub use schema::{CollectionSchema, DOC_ID_COLUMN, FieldDef, IndexDef};
pub use sync::{IngestReport, LoamSync, SyncConfig, SyncSession, SyncStats};
pub use tx::LoamTx;
