use loam_core::{AuthorityApiError, CoreError, NodeId};
use thiserror::Error;

/// Errors returned by `loam-db` operations.
#[derive(Debug, Error)]
pub enum LoamError {
    /// Underlying SQLite engine error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Core encoding, HLC, or cryptographic verification error.
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    /// **Collection** schema violated **Present Table** rules (e.g. secondary `UNIQUE` or `FOREIGN KEY`).
    #[error("invalid Collection schema: {0}")]
    InvalidSchema(String),

    /// Operation referenced an unregistered **Collection** or unknown field.
    #[error("unknown collection or field: {0}")]
    UnknownSchemaItem(String),

    /// Caller or callback explicitly aborted a transaction.
    #[error("transaction aborted: {0}")]
    Aborted(String),

    /// Reader connection is unavailable (e.g. unnamed in-memory database without file backing).
    #[error("reader connection unavailable: {0}")]
    ReaderUnavailable(String),

    /// Read-only SQL primitive was given a mutating, DDL, or transaction-control statement.
    #[error("read-only query violation: {0}")]
    ReadOnly(String),

    /// Query builder configuration or SQL shape was invalid (e.g. empty filter/order clause,
    /// mixed parameters, multi-statement or leading-semicolon SQL, or result-returning `sql_exec`).
    #[error("invalid query: {0}")]
    InvalidQuery(String),

    /// Database file uses an unsupported on-disk storage format version.
    #[error("incompatible storage format: {0}")]
    IncompatibleStorageFormat(String),

    /// Database file is pinned to a different replica [`NodeId`] than the one supplied on open.
    #[error("replica node_id mismatch: database is pinned to {expected}, got {provided}")]
    NodeIdMismatch {
        /// Replica [`NodeId`] persisted in `_loam_meta`.
        expected: NodeId,
        /// Replica [`NodeId`] supplied on open.
        provided: NodeId,
    },

    /// Incoming **EventBlock** violated causal clock monotonicity (`parent.hlc_ts < child.hlc_ts`).
    #[error("causal invariant violation: {0}")]
    CausalViolation(String),

    /// Authority configuration, identity pinning, or consensus state error.
    #[error("authority error: {0}")]
    Authority(String),

    /// Structured protocol or transport error returned by a bound **Authority** implementation.
    #[error("authority api error: {0}")]
    AuthorityApi(#[from] AuthorityApiError),

    /// Internal synchronization primitive was poisoned or internal invariant failed.
    #[error("internal state error: {0}")]
    Internal(String),

    /// Write targeted a replicated **Document** outside the active `SyncFilter`.
    #[error("write outside active SyncFilter: {0}")]
    OutsideSyncFilter(String),

    /// Operation attempted to mutate or clear an immutable routing **Scope** field.
    #[error("immutable scope violation: {0}")]
    ImmutableScope(String),

    /// Replicated write attempted in `SyncMode::Partial` before initial Causal-Cut Bootstrap.
    #[error("partial bootstrap required before replicated writes: {0}")]
    PartialBootstrapRequired(String),

    /// Operation blocked by unpushed locally originated **EventBlock**s.
    #[error("unpushed local writes block operation: {0}")]
    UnpushedLocalWrites(String),

    /// Operation requires an **Authority** or `SyncMode::Full`.
    #[error("operation requires an Authority or SyncMode::Full: {0}")]
    PartialSyncRequiresAuthority(String),
}
