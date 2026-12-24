//! Client-to-**Authority** API trait contract matching **Authority REST API v1**
//! (`crates/loam-authority/openapi.yaml`), plus an optional feature-gated in-memory reference engine
//! (`feature = "memory"`).

/// Embedded OpenAPI 3.1 (Swagger) specification for **Authority REST API v1**
/// (`crates/loam-authority/openapi.yaml`).
///
/// # Examples
///
/// ```
/// use loam_authority::OPENAPI_SPEC_YAML;
///
/// assert!(OPENAPI_SPEC_YAML.starts_with("openapi: 3.1.0"));
/// ```
pub const OPENAPI_SPEC_YAML: &str = include_str!("../openapi.yaml");

use std::sync::Arc;

use loam_core::{
    AuthorityApiError, AuthorityRecord, AuthorityStatusResponse, BootstrapRequest,
    BootstrapResponse, ChunkSetHashResponse, CompactedDocCheckpointRequest,
    CompactedDocCheckpointResponse, ConsensusAckRequest, ConsensusAckResponse,
    ConsensusKvListResponse, ConsensusKvPutRequest, Hlc, HorizonState, JoinNodeRequest,
    JoinNodeResponse, NodeId, RelayPullRequest, RelayPullResponse, RelayPushRequest,
    RelayPushResponse,
};

#[cfg(feature = "memory")]
/// Value-free Blind CRDT Metadata Engine, horizon GC, checkpoints, and Causal-Cut Bootstrap.
pub mod blind_crdt;
#[cfg(feature = "memory")]
/// Metadata-only causal DAG router, slice indexes, and memoized `projected_parents` engine.
pub mod causal_router;
#[cfg(feature = "memory")]
mod memory;
#[cfg(feature = "server")]
/// Optional Axum HTTP reference server and `utoipa`-generated OpenAPI 3.1 specification.
pub mod server;

#[cfg(feature = "memory")]
pub use blind_crdt::{BlindCrdtEngine, ChunkId, CompactionSummary, compute_chunk_set_hash};
#[cfg(feature = "memory")]
pub use causal_router::{CausalRouter, HorizonPruneSummary};
#[cfg(feature = "memory")]
pub use memory::{
    AuthorityService, DEFAULT_MAX_KV_KEY_BYTES, DEFAULT_MAX_KV_VALUE_BYTES,
    DEFAULT_MAX_RELAY_BATCH_BLOCKS, DEFAULT_MAX_RELAY_BATCH_BYTES, DEFAULT_MAX_RELAY_TOTAL_BYTES,
    DEFAULT_PULL_LIMIT, MAX_PULL_LIMIT, MemoryAuthority,
};

/// Transport-agnostic client-to-**Authority** contract implementing the 13 endpoints of
/// **Authority REST API v1** (`crates/loam-authority/openapi.yaml`).
///
/// Host applications implement this trait to talk to any conforming **Authority** backend over
/// HTTP/JSON, gRPC, or an embedded test double. All methods take `&self` so implementations can
/// be shared across threads via `Arc<dyn Authority>` or `&dyn Authority`.
///
/// # Examples
///
/// ```
/// use loam_authority::Authority;
/// use loam_core::AuthorityApiError;
///
/// fn fetch_id(auth: &dyn Authority) -> Result<String, AuthorityApiError> {
///     Ok(auth.status()?.authority_id)
/// }
/// ```
pub trait Authority: Send + Sync {
    /// Returns the **Authority**'s discovery metadata (`GET /v1/authority/status`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] on protocol or transport failure.
    fn status(&self) -> Result<AuthorityStatusResponse, AuthorityApiError>;

    /// Pushes an atomic batch of encrypted unsliced **EventBlock**s
    /// (`POST /v1/authority/relay/blocks`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_evicted`, `node_not_registered`, `invalid_request`,
    /// `payload_too_large`, `clock_skew_too_large`, `stale_write_rejected`, `cid_conflict`,
    /// `scope_conflict`, `causal_violation`, or `transport_error`).
    fn push_blocks(&self, req: &RelayPushRequest) -> Result<RelayPushResponse, AuthorityApiError>;

    /// Pulls matching (full or sliced) encrypted **EventBlock**s after `req.after_seq`
    /// (`POST /v1/authority/relay/pull`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request` or `transport_error`).
    fn pull_blocks(&self, req: &RelayPullRequest) -> Result<RelayPullResponse, AuthorityApiError>;

    /// Fetches one paginated page of a **Causal-Cut Bootstrap**
    /// (`POST /v1/authority/bootstrap`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `join_state_mismatch`, or
    /// `transport_error`).
    fn bootstrap(&self, req: &BootstrapRequest) -> Result<BootstrapResponse, AuthorityApiError>;

    /// Uploads an optional `CompactedDocCheckpoint` replacing fragmented pre-horizon chunks for
    /// one **Document** (`PUT /v1/authority/relay/checkpoints/{horizon_hlc}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `scope_conflict`, `checkpoint_conflict`,
    /// or `transport_error`).
    fn apply_checkpoint(
        &self,
        req: &CompactedDocCheckpointRequest,
    ) -> Result<CompactedDocCheckpointResponse, AuthorityApiError>;

    /// Queries the optimistic CAS `expected_chunk_set_hash` for pre-horizon chunks of
    /// `(collection, doc_id)` (`GET /v1/authority/relay/checkpoints/{horizon_hlc}/hash`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request` or `transport_error`).
    fn doc_pre_horizon_chunk_set_hash(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Result<ChunkSetHashResponse, AuthorityApiError>;

    /// Registers or re-joins an active replica (`PUT /v1/authority/consensus/nodes/{node_id}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `clock_skew_too_large`,
    /// `join_state_mismatch`, or `transport_error`).
    fn join_node(
        &self,
        node_id: NodeId,
        req: &JoinNodeRequest,
    ) -> Result<JoinNodeResponse, AuthorityApiError>;

    /// Removes or evicts a registered replica (`DELETE /v1/authority/consensus/nodes/{node_id}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_not_registered` or `transport_error`).
    fn remove_node(&self, node_id: NodeId) -> Result<HorizonState, AuthorityApiError>;

    /// Reports `(pushed_hlc, pulled_seq)` to advance the two-stage **Stability Horizon** barrier
    /// (`POST /v1/authority/consensus/ack`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_evicted`, `node_not_registered`,
    /// `stale_write_rejected`, `clock_skew_too_large`, `invalid_request`, or `transport_error`).
    fn ack(&self, req: &ConsensusAckRequest) -> Result<ConsensusAckResponse, AuthorityApiError>;

    /// Lists consensus KV records matching optional `prefix` and `version > since_version`
    /// (`GET /v1/authority/consensus/kv`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`transport_error`).
    fn list_kv(
        &self,
        prefix: Option<&str>,
        since_version: Option<u64>,
    ) -> Result<ConsensusKvListResponse, AuthorityApiError>;

    /// Fetches a single consensus KV record by `key` (`GET /v1/authority/consensus/kv/{key}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `kv_not_found`, or `transport_error`).
    fn get_kv(&self, key: &str) -> Result<AuthorityRecord, AuthorityApiError>;

    /// Performs a CAS write on an application KV key (`PUT /v1/authority/consensus/kv/{key}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `payload_too_large`, `version_conflict`,
    /// or `transport_error`).
    fn put_kv(
        &self,
        key: &str,
        req: &ConsensusKvPutRequest,
    ) -> Result<AuthorityRecord, AuthorityApiError>;

    /// Performs a CAS delete on an application KV key (`DELETE /v1/authority/consensus/kv/{key}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `kv_not_found`, `version_conflict`, or
    /// `transport_error`).
    fn delete_kv(
        &self,
        key: &str,
        expected_version: u64,
    ) -> Result<AuthorityRecord, AuthorityApiError>;
}

impl<T: Authority + ?Sized> Authority for &T {
    fn status(&self) -> Result<AuthorityStatusResponse, AuthorityApiError> {
        (**self).status()
    }

    fn push_blocks(&self, req: &RelayPushRequest) -> Result<RelayPushResponse, AuthorityApiError> {
        (**self).push_blocks(req)
    }

    fn pull_blocks(&self, req: &RelayPullRequest) -> Result<RelayPullResponse, AuthorityApiError> {
        (**self).pull_blocks(req)
    }

    fn bootstrap(&self, req: &BootstrapRequest) -> Result<BootstrapResponse, AuthorityApiError> {
        (**self).bootstrap(req)
    }

    fn apply_checkpoint(
        &self,
        req: &CompactedDocCheckpointRequest,
    ) -> Result<CompactedDocCheckpointResponse, AuthorityApiError> {
        (**self).apply_checkpoint(req)
    }

    fn doc_pre_horizon_chunk_set_hash(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Result<ChunkSetHashResponse, AuthorityApiError> {
        (**self).doc_pre_horizon_chunk_set_hash(collection, doc_id, horizon_hlc)
    }

    fn join_node(
        &self,
        node_id: NodeId,
        req: &JoinNodeRequest,
    ) -> Result<JoinNodeResponse, AuthorityApiError> {
        (**self).join_node(node_id, req)
    }

    fn remove_node(&self, node_id: NodeId) -> Result<HorizonState, AuthorityApiError> {
        (**self).remove_node(node_id)
    }

    fn ack(&self, req: &ConsensusAckRequest) -> Result<ConsensusAckResponse, AuthorityApiError> {
        (**self).ack(req)
    }

    fn list_kv(
        &self,
        prefix: Option<&str>,
        since_version: Option<u64>,
    ) -> Result<ConsensusKvListResponse, AuthorityApiError> {
        (**self).list_kv(prefix, since_version)
    }

    fn get_kv(&self, key: &str) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).get_kv(key)
    }

    fn put_kv(
        &self,
        key: &str,
        req: &ConsensusKvPutRequest,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).put_kv(key, req)
    }

    fn delete_kv(
        &self,
        key: &str,
        expected_version: u64,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).delete_kv(key, expected_version)
    }
}

impl<T: Authority + ?Sized> Authority for Box<T> {
    fn status(&self) -> Result<AuthorityStatusResponse, AuthorityApiError> {
        (**self).status()
    }

    fn push_blocks(&self, req: &RelayPushRequest) -> Result<RelayPushResponse, AuthorityApiError> {
        (**self).push_blocks(req)
    }

    fn pull_blocks(&self, req: &RelayPullRequest) -> Result<RelayPullResponse, AuthorityApiError> {
        (**self).pull_blocks(req)
    }

    fn bootstrap(&self, req: &BootstrapRequest) -> Result<BootstrapResponse, AuthorityApiError> {
        (**self).bootstrap(req)
    }

    fn apply_checkpoint(
        &self,
        req: &CompactedDocCheckpointRequest,
    ) -> Result<CompactedDocCheckpointResponse, AuthorityApiError> {
        (**self).apply_checkpoint(req)
    }

    fn doc_pre_horizon_chunk_set_hash(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Result<ChunkSetHashResponse, AuthorityApiError> {
        (**self).doc_pre_horizon_chunk_set_hash(collection, doc_id, horizon_hlc)
    }

    fn join_node(
        &self,
        node_id: NodeId,
        req: &JoinNodeRequest,
    ) -> Result<JoinNodeResponse, AuthorityApiError> {
        (**self).join_node(node_id, req)
    }

    fn remove_node(&self, node_id: NodeId) -> Result<HorizonState, AuthorityApiError> {
        (**self).remove_node(node_id)
    }

    fn ack(&self, req: &ConsensusAckRequest) -> Result<ConsensusAckResponse, AuthorityApiError> {
        (**self).ack(req)
    }

    fn list_kv(
        &self,
        prefix: Option<&str>,
        since_version: Option<u64>,
    ) -> Result<ConsensusKvListResponse, AuthorityApiError> {
        (**self).list_kv(prefix, since_version)
    }

    fn get_kv(&self, key: &str) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).get_kv(key)
    }

    fn put_kv(
        &self,
        key: &str,
        req: &ConsensusKvPutRequest,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).put_kv(key, req)
    }

    fn delete_kv(
        &self,
        key: &str,
        expected_version: u64,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).delete_kv(key, expected_version)
    }
}

impl<T: Authority + ?Sized> Authority for Arc<T> {
    fn status(&self) -> Result<AuthorityStatusResponse, AuthorityApiError> {
        (**self).status()
    }

    fn push_blocks(&self, req: &RelayPushRequest) -> Result<RelayPushResponse, AuthorityApiError> {
        (**self).push_blocks(req)
    }

    fn pull_blocks(&self, req: &RelayPullRequest) -> Result<RelayPullResponse, AuthorityApiError> {
        (**self).pull_blocks(req)
    }

    fn bootstrap(&self, req: &BootstrapRequest) -> Result<BootstrapResponse, AuthorityApiError> {
        (**self).bootstrap(req)
    }

    fn apply_checkpoint(
        &self,
        req: &CompactedDocCheckpointRequest,
    ) -> Result<CompactedDocCheckpointResponse, AuthorityApiError> {
        (**self).apply_checkpoint(req)
    }

    fn doc_pre_horizon_chunk_set_hash(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Result<ChunkSetHashResponse, AuthorityApiError> {
        (**self).doc_pre_horizon_chunk_set_hash(collection, doc_id, horizon_hlc)
    }

    fn join_node(
        &self,
        node_id: NodeId,
        req: &JoinNodeRequest,
    ) -> Result<JoinNodeResponse, AuthorityApiError> {
        (**self).join_node(node_id, req)
    }

    fn remove_node(&self, node_id: NodeId) -> Result<HorizonState, AuthorityApiError> {
        (**self).remove_node(node_id)
    }

    fn ack(&self, req: &ConsensusAckRequest) -> Result<ConsensusAckResponse, AuthorityApiError> {
        (**self).ack(req)
    }

    fn list_kv(
        &self,
        prefix: Option<&str>,
        since_version: Option<u64>,
    ) -> Result<ConsensusKvListResponse, AuthorityApiError> {
        (**self).list_kv(prefix, since_version)
    }

    fn get_kv(&self, key: &str) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).get_kv(key)
    }

    fn put_kv(
        &self,
        key: &str,
        req: &ConsensusKvPutRequest,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).put_kv(key, req)
    }

    fn delete_kv(
        &self,
        key: &str,
        expected_version: u64,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        (**self).delete_kv(key, expected_version)
    }
}
