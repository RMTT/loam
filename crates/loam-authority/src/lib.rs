//! Optional, transport-agnostic **Authority** reference engine implementing the blind
//! store-and-forward relay, state-checked node membership, two-stage **Stability Horizon**
//! consensus barrier, and linearizable CAS consensus KV of **Authority REST API v1**
//! (`docs/authority-api.md`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::Arc;

use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AUTHORITY_SNAPSHOT_KEY,
    AUTHORITY_SYSTEM_PREFIX, AuthorityApiError, AuthorityRecord, AuthorityStatusResponse, Cid,
    Clock, ConsensusAckRequest, ConsensusAckResponse, ConsensusKvListResponse,
    ConsensusKvPutRequest, Hlc, HorizonState, JoinNodeRequest, JoinNodeResponse, NodeId,
    RelayBlockEnvelope, RelayPullResponse, RelayPushRequest, RelayPushResponse, SnapshotMeta,
    SnapshotResponse, SnapshotUploadRequest, validate_json_value,
    verify_event_block_envelope_header, verify_snapshot_block_header,
};
use sha2::{Digest, Sha256};

/// Value-free Blind CRDT Metadata Engine, horizon GC, checkpoints, and Causal-Cut Bootstrap.
pub mod blind_crdt;
/// Metadata-only causal DAG router, slice indexes, and memoized `projected_parents` engine.
pub mod causal_router;

pub use blind_crdt::{BlindCrdtEngine, ChunkId, CompactionSummary, compute_chunk_set_hash};
pub use causal_router::{CausalRouter, HorizonPruneSummary};

/// Default maximum total decoded payload bytes accepted per `push_blocks` call (16 MiB).
pub const DEFAULT_MAX_RELAY_BATCH_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum number of **EventBlock** envelopes accepted per `push_blocks` call.
pub const DEFAULT_MAX_RELAY_BATCH_BLOCKS: usize = 1_024;

/// Maximum `limit` honored by `pull_blocks`.
pub const MAX_PULL_LIMIT: u32 = 1_024;

/// Default `limit` used by HTTP adapters when a `pull_blocks` request omits `limit`.
pub const DEFAULT_PULL_LIMIT: u32 = 256;

/// Default maximum size of a single uploaded **SnapshotBlock** payload (128 MiB).
pub const DEFAULT_MAX_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024;

/// Default maximum number of historical **SnapshotBlock**s retained in memory.
pub const DEFAULT_MAX_RETAINED_SNAPSHOTS: usize = 16;

/// Default maximum total payload bytes retained across all relay blocks (256 MiB).
pub const DEFAULT_MAX_RELAY_TOTAL_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum consensus KV key length in bytes.
pub const DEFAULT_MAX_KV_KEY_BYTES: usize = 1_024;

/// Default maximum consensus KV JSON value length in bytes (1 MiB).
pub const DEFAULT_MAX_KV_VALUE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
struct StoredRelayBlock {
    cid: Cid,
    hlc_ts: Hlc,
    payload: Vec<u8>,
    payload_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct ActiveNodeState {
    pushed_hlc: Hlc,
    pulled_seq: u64,
}

#[derive(Debug, Clone)]
struct StoredSnapshot {
    snapshot_sha256: [u8; 32],
    bytes: Vec<u8>,
}

/// Transport-agnostic reference engine for the optional Loam **Authority**.
///
/// Host applications may wrap [`AuthorityService`] in any HTTP server framework (`axum`, `actix`,
/// `hyper`, etc.) while keeping TLS, authentication, authorization, and tenancy in the HTTP layer.
///
/// [`AuthorityService`] keeps all state in process memory and provides no internal
/// synchronization or durability. Production deployments must serialize access (e.g. behind a
/// `Mutex`) and persist state externally; restarting a service under the same `authority_id`
/// without restoring its state breaks every pinned replica.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use loam_authority::AuthorityService;
/// use loam_core::{Hlc, JoinNodeRequest, ManualClock, NodeId, AUTHORITY_PROTOCOL_VERSION};
///
/// let clock = Arc::new(ManualClock::new(1_000));
/// let mut svc = AuthorityService::new("auth-1", Some(30_000), clock);
/// let status = svc.status();
/// assert_eq!(status.authority_id, "auth-1");
///
/// let join = svc
///     .join_node(
///         NodeId([1u8; 32]),
///         &JoinNodeRequest {
///             protocol_version: AUTHORITY_PROTOCOL_VERSION,
///             horizon_hlc: Hlc::ZERO,
///             snapshot_sha256: None,
///             pushed_hlc: Hlc::ZERO,
///             pulled_seq: 0,
///         },
///     )
///     .unwrap();
/// assert_eq!(join.authority_id, "auth-1");
/// ```
pub struct AuthorityService {
    authority_id: String,
    max_clock_skew_ms: Option<u64>,
    clock: Arc<dyn Clock>,
    max_batch_bytes: usize,
    max_batch_blocks: usize,
    max_snapshot_bytes: usize,
    max_retained_snapshots: usize,
    max_relay_total_bytes: usize,
    relay_total_bytes: usize,
    max_kv_key_bytes: usize,
    max_kv_value_bytes: usize,
    verify_wire_headers: bool,
    require_active_node_for_push: bool,
    horizon_milestones: BTreeSet<Hlc>,
    horizon: HorizonState,
    latest_snapshot: Option<SnapshotMeta>,
    snapshots_by_hlc: BTreeMap<Hlc, StoredSnapshot>,
    latest_relay_seq: u64,
    max_pruned_seq: u64,
    relay_by_seq: BTreeMap<u64, StoredRelayBlock>,
    relay_by_cid: HashMap<Cid, u64>,
    active_nodes: HashMap<NodeId, ActiveNodeState>,
    evicted_nodes: HashSet<NodeId>,
    kv_revision: u64,
    kv_store: BTreeMap<String, AuthorityRecord>,
}

impl std::fmt::Debug for AuthorityService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorityService")
            .field("authority_id", &self.authority_id)
            .field("max_clock_skew_ms", &self.max_clock_skew_ms)
            .field("horizon", &self.horizon)
            .field("latest_relay_seq", &self.latest_relay_seq)
            .field("max_pruned_seq", &self.max_pruned_seq)
            .field("kv_revision", &self.kv_revision)
            .finish_non_exhaustive()
    }
}

impl AuthorityService {
    /// Creates a new [`AuthorityService`] instance identified by `authority_id`.
    ///
    /// When `max_clock_skew_ms` is `Some(skew)`, `push_blocks` rejects any block whose
    /// `hlc_ts.physical_ms` exceeds `clock.now_ms() + skew`.
    ///
    /// # Panics
    ///
    /// Panics if `authority_id` is empty, or if `HorizonState::default()` fails to serialize to
    /// JSON (infallible in practice).
    #[must_use]
    pub fn new(
        authority_id: impl Into<String>,
        max_clock_skew_ms: Option<u64>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let authority_id = authority_id.into();
        assert!(!authority_id.is_empty(), "authority_id cannot be empty");
        let horizon = HorizonState::default();
        let horizon_json = serde_json::to_string(&horizon).expect("HorizonState serializes");
        let mut kv_store = BTreeMap::new();
        kv_store.insert(
            AUTHORITY_HORIZON_KEY.to_string(),
            AuthorityRecord {
                key: AUTHORITY_HORIZON_KEY.to_string(),
                version: 1,
                deleted: false,
                value: Some(horizon_json),
            },
        );
        Self {
            authority_id,
            max_clock_skew_ms,
            clock,
            max_batch_bytes: DEFAULT_MAX_RELAY_BATCH_BYTES,
            max_batch_blocks: DEFAULT_MAX_RELAY_BATCH_BLOCKS,
            max_snapshot_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
            max_retained_snapshots: DEFAULT_MAX_RETAINED_SNAPSHOTS,
            max_relay_total_bytes: DEFAULT_MAX_RELAY_TOTAL_BYTES,
            relay_total_bytes: 0,
            max_kv_key_bytes: DEFAULT_MAX_KV_KEY_BYTES,
            max_kv_value_bytes: DEFAULT_MAX_KV_VALUE_BYTES,
            verify_wire_headers: false,
            require_active_node_for_push: false,
            horizon_milestones: BTreeSet::new(),
            horizon,
            latest_snapshot: None,
            snapshots_by_hlc: BTreeMap::new(),
            latest_relay_seq: 0,
            max_pruned_seq: 0,
            relay_by_seq: BTreeMap::new(),
            relay_by_cid: HashMap::new(),
            active_nodes: HashMap::new(),
            evicted_nodes: HashSet::new(),
            kv_revision: 1,
            kv_store,
        }
    }

    /// Configures the maximum total payload byte budget accepted per `push_blocks` call.
    #[must_use]
    pub fn with_max_batch_bytes(mut self, max_bytes: usize) -> Self {
        self.max_batch_bytes = max_bytes.max(1);
        self
    }

    /// Configures the maximum number of blocks accepted per `push_blocks` call.
    #[must_use]
    pub fn with_max_batch_blocks(mut self, max_blocks: usize) -> Self {
        self.max_batch_blocks = max_blocks.max(1);
        self
    }

    /// Configures the maximum size of a single uploaded **SnapshotBlock** payload.
    #[must_use]
    pub fn with_max_snapshot_bytes(mut self, max_bytes: usize) -> Self {
        self.max_snapshot_bytes = max_bytes.max(1);
        self
    }

    /// Configures how many historical **SnapshotBlock**s are retained (the latest is always kept).
    #[must_use]
    pub fn with_max_retained_snapshots(mut self, max_snapshots: usize) -> Self {
        self.max_retained_snapshots = max_snapshots.max(1);
        self
    }

    /// Configures the maximum total payload bytes retained across all relay blocks.
    #[must_use]
    pub fn with_max_relay_total_bytes(mut self, max_bytes: usize) -> Self {
        self.max_relay_total_bytes = max_bytes.max(1);
        self
    }

    /// Configures maximum consensus KV key and JSON value lengths in bytes.
    #[must_use]
    pub fn with_max_kv_entry_bytes(mut self, max_key_bytes: usize, max_value_bytes: usize) -> Self {
        self.max_kv_key_bytes = max_key_bytes.max(1);
        self.max_kv_value_bytes = max_value_bytes.max(1);
        self
    }

    /// When `true`, `push_blocks` verifies each envelope's outer **EventBlock** framing and
    /// SHA-256 `cid` (without parsing `ops_bytes`), and `upload_snapshot` verifies the
    /// **SnapshotBlock** header. Leave `false` for end-to-end encrypted payloads.
    #[must_use]
    pub const fn with_verify_wire_headers(mut self, verify: bool) -> Self {
        self.verify_wire_headers = verify;
        self
    }

    /// When `true`, `push_blocks` rejects pushes from replicas that have not joined.
    #[must_use]
    pub const fn with_require_active_node_for_push(mut self, require: bool) -> Self {
        self.require_active_node_for_push = require;
        self
    }

    fn check_clock_skew(
        &self,
        hlc: Hlc,
        now_ms: u64,
        label: &str,
    ) -> Result<(), AuthorityApiError> {
        if let Some(max_skew) = self.max_clock_skew_ms
            && hlc.physical_ms() > now_ms.saturating_add(max_skew)
        {
            return Err(AuthorityApiError::clock_skew_too_large(
                format!(
                    "{label} physical_ms {} exceeds server_time_ms {now_ms} + max_clock_skew_ms {max_skew}",
                    hlc.physical_ms()
                ),
                max_skew,
                now_ms,
            ));
        }
        Ok(())
    }

    /// Returns the Authority's discovery metadata (`GET /v1/authority/status`).
    #[must_use]
    pub fn status(&self) -> AuthorityStatusResponse {
        AuthorityStatusResponse {
            protocol_version: AUTHORITY_PROTOCOL_VERSION,
            authority_id: self.authority_id.clone(),
            horizon: self.horizon,
            latest_snapshot: self.latest_snapshot,
            latest_relay_seq: self.latest_relay_seq,
            max_pruned_seq: self.max_pruned_seq,
            kv_revision: self.kv_revision,
            max_clock_skew_ms: self.max_clock_skew_ms,
        }
    }

    /// Validates and stores an atomic batch of opaque **EventBlock** envelopes in the blind relay
    /// (`POST /v1/authority/relay/blocks`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_evicted`, `invalid_request`, `payload_too_large`,
    /// `clock_skew_too_large`, `stale_write_rejected`, or `cid_conflict`) atomically without
    /// mutating relay state if any block in the batch fails validation.
    pub fn push_blocks(
        &mut self,
        req: &RelayPushRequest,
    ) -> Result<RelayPushResponse, AuthorityApiError> {
        if self.evicted_nodes.contains(&req.node_id) {
            return Err(AuthorityApiError::node_evicted(
                "replica has been evicted; fast-forward to latest snapshot and re-join",
                self.horizon.horizon_hlc,
                self.latest_snapshot,
            ));
        }
        if self.require_active_node_for_push && !self.active_nodes.contains_key(&req.node_id) {
            return Err(AuthorityApiError::node_not_registered(
                "node_id must join before pushing relay blocks",
            ));
        }
        if req.blocks.is_empty() {
            return Err(AuthorityApiError::invalid_request(
                "relay push batch must contain at least one block",
            ));
        }
        if req.blocks.len() > self.max_batch_blocks {
            return Err(AuthorityApiError::payload_too_large(format!(
                "batch block count {} exceeds limit {}",
                req.blocks.len(),
                self.max_batch_blocks
            )));
        }

        let total_bytes: usize = req.blocks.iter().map(|b| b.payload.len()).sum();
        if total_bytes > self.max_batch_bytes {
            return Err(AuthorityApiError::payload_too_large(format!(
                "batch payload size {total_bytes} bytes exceeds limit {} bytes",
                self.max_batch_bytes
            )));
        }

        let now_ms = self.clock.now_ms();
        let mut stale_cids = Vec::new();
        let mut conflicting_cids = Vec::new();
        let mut batch_seen: HashMap<Cid, (Hlc, [u8; 32])> =
            HashMap::with_capacity(req.blocks.len());
        let mut validated: Vec<(&RelayBlockEnvelope, [u8; 32])> =
            Vec::with_capacity(req.blocks.len());

        for env in &req.blocks {
            if env.payload.is_empty() {
                return Err(AuthorityApiError::invalid_request(
                    "relay block payload cannot be empty",
                ));
            }
            self.check_clock_skew(env.hlc_ts, now_ms, "block")?;
            if self.verify_wire_headers {
                verify_event_block_envelope_header(env.cid, env.hlc_ts, &env.payload).map_err(
                    |e| {
                        AuthorityApiError::invalid_request(format!(
                            "relay block {} failed EventBlock header verification: {e}",
                            env.cid
                        ))
                    },
                )?;
            }
            if env.hlc_ts <= self.horizon.horizon_hlc {
                stale_cids.push(env.cid);
            }

            let payload_sha256: [u8; 32] = Sha256::digest(&env.payload).into();
            if let Some(&existing_seq) = self.relay_by_cid.get(&env.cid) {
                let existing = &self.relay_by_seq[&existing_seq];
                if existing.hlc_ts != env.hlc_ts || existing.payload_sha256 != payload_sha256 {
                    conflicting_cids.push(env.cid);
                }
            }
            if let Some(&(prev_hlc, prev_sha)) = batch_seen.get(&env.cid) {
                if prev_hlc != env.hlc_ts || prev_sha != payload_sha256 {
                    conflicting_cids.push(env.cid);
                }
            } else {
                batch_seen.insert(env.cid, (env.hlc_ts, payload_sha256));
            }
            validated.push((env, payload_sha256));
        }

        if !stale_cids.is_empty() {
            stale_cids.sort_unstable();
            stale_cids.dedup();
            return Err(AuthorityApiError::stale_write_rejected(
                "one or more EventBlocks are at or behind the Stability Horizon",
                self.horizon.horizon_hlc,
                Some(stale_cids),
            ));
        }
        if !conflicting_cids.is_empty() {
            conflicting_cids.sort_unstable();
            conflicting_cids.dedup();
            return Err(AuthorityApiError::cid_conflict(
                "cid already registered in relay with differing hlc_ts or payload",
                conflicting_cids,
            ));
        }

        let new_bytes: usize = validated
            .iter()
            .filter(|(env, _)| !self.relay_by_cid.contains_key(&env.cid))
            .map(|(env, _)| env.payload.len())
            .sum();
        if self.relay_total_bytes.saturating_add(new_bytes) > self.max_relay_total_bytes {
            return Err(AuthorityApiError::payload_too_large(format!(
                "relay storage would exceed limit of {} bytes",
                self.max_relay_total_bytes
            )));
        }

        let seal_pending = self.horizon.sealed_hlc > self.horizon.horizon_hlc;
        let mut accepted_pre_seal = false;
        let mut accepted_count = 0u64;
        let mut duplicate_count = 0u64;
        for (env, payload_sha256) in validated {
            if self.relay_by_cid.contains_key(&env.cid) {
                duplicate_count += 1;
                continue;
            }
            if seal_pending && env.hlc_ts <= self.horizon.sealed_hlc {
                accepted_pre_seal = true;
            }
            self.relay_total_bytes = self.relay_total_bytes.saturating_add(env.payload.len());
            self.latest_relay_seq += 1;
            let seq = self.latest_relay_seq;
            self.relay_by_cid.insert(env.cid, seq);
            self.relay_by_seq.insert(
                seq,
                StoredRelayBlock {
                    cid: env.cid,
                    hlc_ts: env.hlc_ts,
                    payload: env.payload.clone(),
                    payload_sha256,
                },
            );
            accepted_count += 1;
        }

        // A newly accepted block at or below a pending seal must be pulled by every active node
        // before Stage 2 may commit that seal, so extend the seal watermark to cover it.
        if accepted_pre_seal {
            self.horizon.sealed_seq = self.latest_relay_seq;
            self.record_horizon_kv();
        }

        Ok(RelayPushResponse {
            accepted_count,
            duplicate_count,
            latest_relay_seq: self.latest_relay_seq,
            horizon_hlc: self.horizon.horizon_hlc,
        })
    }

    /// Fetches up to `limit` opaque **EventBlock** envelopes with `relay_seq > after_seq` in
    /// ascending `relay_seq` order (`GET /v1/authority/relay/blocks`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`) if `limit == 0` or
    /// `after_seq > latest_relay_seq`.
    pub fn pull_blocks(
        &self,
        after_seq: u64,
        limit: u32,
    ) -> Result<RelayPullResponse, AuthorityApiError> {
        if limit == 0 {
            return Err(AuthorityApiError::invalid_request(
                "relay pull limit must be >= 1",
            ));
        }
        if after_seq > self.latest_relay_seq {
            return Err(AuthorityApiError::invalid_request(format!(
                "after_seq {after_seq} exceeds latest_relay_seq {}",
                self.latest_relay_seq
            )));
        }
        let cap = limit.min(MAX_PULL_LIMIT) as usize;
        let mut blocks = Vec::with_capacity(cap);
        let mut has_more = false;
        for (&seq, stored) in self
            .relay_by_seq
            .range((Bound::Excluded(after_seq), Bound::Unbounded))
        {
            if blocks.len() == cap {
                has_more = true;
                break;
            }
            blocks.push(RelayBlockEnvelope {
                relay_seq: Some(seq),
                cid: stored.cid,
                hlc_ts: stored.hlc_ts,
                payload: stored.payload.clone(),
            });
        }
        let next_seq = if has_more {
            blocks.last().and_then(|b| b.relay_seq).unwrap_or(after_seq)
        } else {
            self.latest_relay_seq
        };
        Ok(RelayPullResponse {
            blocks,
            next_seq,
            latest_relay_seq: self.latest_relay_seq,
            max_pruned_seq: self.max_pruned_seq,
            has_more,
        })
    }

    /// Stores an opaque replica-exported **SnapshotBlock** for `horizon_hlc`, updates
    /// `_loam/snapshot`, clears `needs_snapshot_hlc`, and prunes relay blocks strictly
    /// `WHERE hlc_ts <= horizon_hlc` while updating `max_pruned_seq`
    /// (`PUT /v1/authority/relay/snapshots/{horizon_hlc}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request` if `horizon_hlc == Hlc::ZERO`, exceeds the
    /// committed `horizon_hlc`, or `snapshot` is empty; or `snapshot_conflict` if a different
    /// snapshot already exists at `horizon_hlc`).
    ///
    /// # Panics
    ///
    /// Panics if `SnapshotMeta` fails to serialize to JSON (infallible in practice).
    pub fn upload_snapshot(
        &mut self,
        horizon_hlc: Hlc,
        req: &SnapshotUploadRequest,
    ) -> Result<SnapshotMeta, AuthorityApiError> {
        if horizon_hlc == Hlc::ZERO {
            return Err(AuthorityApiError::invalid_request(
                "snapshot horizon_hlc must be > Hlc::ZERO",
            ));
        }
        if horizon_hlc > self.horizon.horizon_hlc {
            return Err(AuthorityApiError::invalid_request(format!(
                "snapshot horizon_hlc {:?} exceeds committed Stability Horizon {:?}",
                horizon_hlc, self.horizon.horizon_hlc
            )));
        }
        if req.snapshot.is_empty() {
            return Err(AuthorityApiError::invalid_request(
                "snapshot payload cannot be empty",
            ));
        }
        if req.snapshot.len() > self.max_snapshot_bytes {
            return Err(AuthorityApiError::payload_too_large(format!(
                "snapshot payload size {} bytes exceeds limit {} bytes",
                req.snapshot.len(),
                self.max_snapshot_bytes
            )));
        }
        if !self.horizon_milestones.contains(&horizon_hlc) {
            return Err(AuthorityApiError::invalid_request(format!(
                "snapshot horizon_hlc {horizon_hlc:?} is not a committed Stability Horizon"
            )));
        }
        if self.verify_wire_headers {
            verify_snapshot_block_header(horizon_hlc, &req.snapshot).map_err(|e| {
                AuthorityApiError::invalid_request(format!(
                    "SnapshotBlock header verification failed: {e}"
                ))
            })?;
        }

        let snapshot_sha256: [u8; 32] = Sha256::digest(&req.snapshot).into();
        let meta = SnapshotMeta {
            horizon_hlc,
            snapshot_sha256,
        };

        if let Some(existing) = self.snapshots_by_hlc.get(&horizon_hlc) {
            if existing.snapshot_sha256 == snapshot_sha256 {
                return Ok(meta);
            }
            return Err(AuthorityApiError::snapshot_conflict(
                "snapshot already exists for this horizon_hlc with differing bytes",
                self.latest_snapshot,
            ));
        }

        self.snapshots_by_hlc.insert(
            horizon_hlc,
            StoredSnapshot {
                snapshot_sha256,
                bytes: req.snapshot.clone(),
            },
        );

        if self
            .latest_snapshot
            .is_none_or(|prev| horizon_hlc > prev.horizon_hlc)
        {
            self.latest_snapshot = Some(meta);
            self.kv_revision += 1;
            let value = serde_json::to_string(&meta).expect("SnapshotMeta serializes");
            self.kv_store.insert(
                AUTHORITY_SNAPSHOT_KEY.to_string(),
                AuthorityRecord {
                    key: AUTHORITY_SNAPSHOT_KEY.to_string(),
                    version: self.kv_revision,
                    deleted: false,
                    value: Some(value),
                },
            );

            let pruned: Vec<(u64, Cid)> = self
                .relay_by_seq
                .iter()
                .filter(|(_, stored)| stored.hlc_ts <= horizon_hlc)
                .map(|(&seq, stored)| (seq, stored.cid))
                .collect();
            for (seq, cid) in pruned {
                if let Some(stored) = self.relay_by_seq.remove(&seq) {
                    self.relay_total_bytes =
                        self.relay_total_bytes.saturating_sub(stored.payload.len());
                }
                self.relay_by_cid.remove(&cid);
                self.max_pruned_seq = self.max_pruned_seq.max(seq);
            }
        }
        self.prune_retained_snapshots();

        Ok(meta)
    }

    fn prune_retained_snapshots(&mut self) {
        let latest = self.latest_snapshot.map(|m| m.horizon_hlc);
        while self.snapshots_by_hlc.len() > self.max_retained_snapshots {
            let Some(oldest) = self
                .snapshots_by_hlc
                .keys()
                .copied()
                .find(|h| Some(*h) != latest)
            else {
                break;
            };
            self.snapshots_by_hlc.remove(&oldest);
        }
    }

    /// Fetches the latest stored **SnapshotBlock** (`GET /v1/authority/relay/snapshots/latest`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`snapshot_not_found`) if no snapshot has been uploaded yet.
    pub fn latest_snapshot(&self) -> Result<SnapshotResponse, AuthorityApiError> {
        let Some(meta) = self.latest_snapshot else {
            return Err(AuthorityApiError::snapshot_not_found(
                "no SnapshotBlock has been uploaded to this Authority",
            ));
        };
        let Some(stored) = self.snapshots_by_hlc.get(&meta.horizon_hlc) else {
            return Err(AuthorityApiError::snapshot_not_found(
                "latest SnapshotBlock payload is unavailable",
            ));
        };
        Ok(SnapshotResponse {
            horizon_hlc: meta.horizon_hlc,
            snapshot_sha256: stored.snapshot_sha256,
            snapshot: stored.bytes.clone(),
        })
    }

    /// Fetches an immutable historical **SnapshotBlock** by `horizon_hlc`
    /// (`GET /v1/authority/relay/snapshots/{horizon_hlc}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`snapshot_not_found`) if no snapshot exists at
    /// `horizon_hlc`.
    pub fn snapshot_by_hlc(&self, horizon_hlc: Hlc) -> Result<SnapshotResponse, AuthorityApiError> {
        let Some(stored) = self.snapshots_by_hlc.get(&horizon_hlc) else {
            return Err(AuthorityApiError::snapshot_not_found(format!(
                "no SnapshotBlock found for horizon_hlc {horizon_hlc:?}"
            )));
        };
        Ok(SnapshotResponse {
            horizon_hlc,
            snapshot_sha256: stored.snapshot_sha256,
            snapshot: stored.bytes.clone(),
        })
    }

    /// Registers or re-joins an active replica after validating protocol version, current
    /// horizon, snapshot digest, and pull progress (`PUT /v1/authority/consensus/nodes/{node_id}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request` or `join_state_mismatch`) if the
    /// replica's state does not match Authority requirements.
    pub fn join_node(
        &mut self,
        node_id: NodeId,
        req: &JoinNodeRequest,
    ) -> Result<JoinNodeResponse, AuthorityApiError> {
        if req.protocol_version != AUTHORITY_PROTOCOL_VERSION {
            return Err(AuthorityApiError::invalid_request(format!(
                "unsupported protocol_version {} (expected {AUTHORITY_PROTOCOL_VERSION})",
                req.protocol_version
            )));
        }
        if req.pulled_seq > self.latest_relay_seq {
            return Err(AuthorityApiError::invalid_request(format!(
                "pulled_seq {} exceeds latest_relay_seq {}",
                req.pulled_seq, self.latest_relay_seq
            )));
        }
        self.check_clock_skew(req.pushed_hlc, self.clock.now_ms(), "join pushed_hlc")?;

        let expected_sha = self.latest_snapshot.map(|s| s.snapshot_sha256);
        if req.horizon_hlc != self.horizon.horizon_hlc
            || req.snapshot_sha256 != expected_sha
            || req.pushed_hlc < self.horizon.horizon_hlc
            || req.pulled_seq < self.max_pruned_seq
        {
            return Err(AuthorityApiError::join_state_mismatch(
                "replica horizon, snapshot_sha256, or relay cursor lags behind Authority state",
                self.horizon.horizon_hlc,
                self.max_pruned_seq,
                self.latest_snapshot,
            ));
        }

        self.evicted_nodes.remove(&node_id);
        let entry = self.active_nodes.entry(node_id).or_insert(ActiveNodeState {
            pushed_hlc: req.pushed_hlc,
            pulled_seq: req.pulled_seq,
        });
        entry.pushed_hlc = entry.pushed_hlc.max(req.pushed_hlc);
        entry.pulled_seq = entry.pulled_seq.max(req.pulled_seq);

        if self.horizon.sealed_hlc > self.horizon.horizon_hlc
            && let Some(min_pushed) = self.active_nodes.values().map(|n| n.pushed_hlc).min()
            && min_pushed < self.horizon.sealed_hlc
        {
            // Lowering a pending seal may newly cover relay blocks pushed after the original seal,
            // so the seal watermark must always extend to the latest relay sequence.
            self.horizon.sealed_hlc = min_pushed.max(self.horizon.horizon_hlc);
            self.horizon.sealed_seq = self.latest_relay_seq;
        }

        Ok(JoinNodeResponse {
            authority_id: self.authority_id.clone(),
            node_id,
            horizon: self.horizon,
            latest_snapshot: self.latest_snapshot,
            kv_revision: self.kv_revision,
            latest_relay_seq: self.latest_relay_seq,
            max_pruned_seq: self.max_pruned_seq,
        })
    }

    /// Removes or evicts a registered replica and immediately re-evaluates the two-stage barrier
    /// (`DELETE /v1/authority/consensus/nodes/{node_id}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_not_registered`) if `node_id` is neither active nor
    /// previously evicted.
    pub fn remove_node(&mut self, node_id: NodeId) -> Result<HorizonState, AuthorityApiError> {
        let was_active = self.active_nodes.remove(&node_id).is_some();
        let was_evicted = self.evicted_nodes.contains(&node_id);
        if !was_active && !was_evicted {
            return Err(AuthorityApiError::node_not_registered(
                "node_id is not registered with this Authority",
            ));
        }
        self.evicted_nodes.insert(node_id);
        self.evaluate_barrier();
        Ok(self.horizon)
    }

    /// Records a replica's `(pushed_hlc, pulled_seq)` heartbeat and advances the two-stage
    /// **Stability Horizon** barrier (`POST /v1/authority/consensus/ack`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_evicted`, `node_not_registered`,
    /// `stale_write_rejected`, or `invalid_request`) on invalid node state or watermarks.
    pub fn ack(
        &mut self,
        req: &ConsensusAckRequest,
    ) -> Result<ConsensusAckResponse, AuthorityApiError> {
        if self.evicted_nodes.contains(&req.node_id) {
            return Err(AuthorityApiError::node_evicted(
                "replica has been evicted; fast-forward to latest snapshot and re-join",
                self.horizon.horizon_hlc,
                self.latest_snapshot,
            ));
        }
        if !self.active_nodes.contains_key(&req.node_id) {
            return Err(AuthorityApiError::node_not_registered(
                "node_id must join before sending consensus acks",
            ));
        }
        if req.pushed_hlc < self.horizon.horizon_hlc {
            return Err(AuthorityApiError::stale_write_rejected(
                "ack pushed_hlc is behind the current Stability Horizon",
                self.horizon.horizon_hlc,
                None,
            ));
        }
        if req.pulled_seq > self.latest_relay_seq {
            return Err(AuthorityApiError::invalid_request(format!(
                "pulled_seq {} exceeds latest_relay_seq {}",
                req.pulled_seq, self.latest_relay_seq
            )));
        }
        self.check_clock_skew(req.pushed_hlc, self.clock.now_ms(), "ack pushed_hlc")?;

        let state = self
            .active_nodes
            .get_mut(&req.node_id)
            .expect("checked contains_key");
        state.pushed_hlc = state.pushed_hlc.max(req.pushed_hlc);
        state.pulled_seq = state.pulled_seq.max(req.pulled_seq);

        self.evaluate_barrier();

        let needs_snapshot_hlc = (self.horizon.horizon_hlc > Hlc::ZERO
            && self
                .latest_snapshot
                .is_none_or(|s| s.horizon_hlc < self.horizon.horizon_hlc))
        .then_some(self.horizon.horizon_hlc);

        Ok(ConsensusAckResponse {
            horizon: self.horizon,
            kv_revision: self.kv_revision,
            needs_snapshot_hlc,
        })
    }

    fn evaluate_barrier(&mut self) {
        if self.active_nodes.is_empty() {
            self.horizon.sealed_hlc = self.horizon.horizon_hlc;
            self.horizon.sealed_seq = self.latest_relay_seq;
            return;
        }
        let all_pulled_past_seal = |seq: u64, nodes: &HashMap<NodeId, ActiveNodeState>| -> bool {
            nodes.values().all(|n| n.pulled_seq >= seq)
        };

        if self.horizon.sealed_hlc > self.horizon.horizon_hlc
            && all_pulled_past_seal(self.horizon.sealed_seq, &self.active_nodes)
        {
            self.horizon.horizon_hlc = self.horizon.sealed_hlc;
            self.record_horizon_update();
        }

        if self.horizon.sealed_hlc == self.horizon.horizon_hlc
            && let Some(min_pushed) = self.active_nodes.values().map(|n| n.pushed_hlc).min()
            && min_pushed > self.horizon.horizon_hlc
        {
            self.horizon.sealed_hlc = min_pushed;
            self.horizon.sealed_seq = self.latest_relay_seq;
            if all_pulled_past_seal(self.horizon.sealed_seq, &self.active_nodes) {
                self.horizon.horizon_hlc = self.horizon.sealed_hlc;
                self.record_horizon_update();
            }
        }
    }

    fn record_horizon_update(&mut self) {
        self.horizon_milestones.insert(self.horizon.horizon_hlc);
        self.record_horizon_kv();
    }

    fn record_horizon_kv(&mut self) {
        self.kv_revision += 1;
        let value = serde_json::to_string(&self.horizon).expect("HorizonState serializes");
        self.kv_store.insert(
            AUTHORITY_HORIZON_KEY.to_string(),
            AuthorityRecord {
                key: AUTHORITY_HORIZON_KEY.to_string(),
                version: self.kv_revision,
                deleted: false,
                value: Some(value),
            },
        );
    }

    /// Lists consensus KV records matching optional `prefix` and `version > since_version`
    /// (`GET /v1/authority/consensus/kv`).
    #[must_use]
    pub fn list_kv(
        &self,
        prefix: Option<&str>,
        since_version: Option<u64>,
    ) -> ConsensusKvListResponse {
        let since_ok = |rec: &&AuthorityRecord| since_version.is_none_or(|v| rec.version > v);
        let records = match prefix.filter(|p| !p.is_empty()) {
            Some(p) => self
                .kv_store
                .range::<str, _>((Bound::Included(p), Bound::Unbounded))
                .take_while(|(k, _)| k.starts_with(p))
                .map(|(_, rec)| rec)
                .filter(since_ok)
                .cloned()
                .collect(),
            None => self.kv_store.values().filter(since_ok).cloned().collect(),
        };
        ConsensusKvListResponse {
            kv_revision: self.kv_revision,
            records,
        }
    }

    /// Fetches a single consensus KV record by `key` (`GET /v1/authority/consensus/kv/{key}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request` or `kv_not_found`) if `key` is empty or
    /// absent.
    pub fn get_kv(&self, key: &str) -> Result<AuthorityRecord, AuthorityApiError> {
        if key.is_empty() {
            return Err(AuthorityApiError::invalid_request(
                "consensus KV key cannot be empty",
            ));
        }
        self.kv_store
            .get(key)
            .cloned()
            .ok_or_else(|| AuthorityApiError::kv_not_found(format!("unknown KV key '{key}'")))
    }

    /// Performs a linearizable Compare-And-Swap write on an application KV key
    /// (`PUT /v1/authority/consensus/kv/{key}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request` for empty/`_loam/` keys or invalid JSON,
    /// or `version_conflict` when `expected_version` does not match the current record version).
    pub fn put_kv(
        &mut self,
        key: &str,
        req: &ConsensusKvPutRequest,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        validate_app_kv_key(key)?;
        if key.len() > self.max_kv_key_bytes {
            return Err(AuthorityApiError::invalid_request(format!(
                "consensus KV key length {} exceeds limit {}",
                key.len(),
                self.max_kv_key_bytes
            )));
        }
        if req.value.len() > self.max_kv_value_bytes {
            return Err(AuthorityApiError::payload_too_large(format!(
                "consensus KV value length {} exceeds limit {}",
                req.value.len(),
                self.max_kv_value_bytes
            )));
        }
        validate_json_value(&req.value)
            .map_err(|e| AuthorityApiError::invalid_request(e.to_string()))?;

        let current_version = self.kv_store.get(key).map_or(0, |r| r.version);
        if req.expected_version != current_version {
            return Err(AuthorityApiError::version_conflict(
                format!(
                    "expected version {} for key '{key}', current version is {current_version}",
                    req.expected_version
                ),
                current_version,
            ));
        }

        self.kv_revision += 1;
        let record = AuthorityRecord {
            key: key.to_string(),
            version: self.kv_revision,
            deleted: false,
            value: Some(req.value.clone()),
        };
        self.kv_store.insert(key.to_string(), record.clone());
        Ok(record)
    }

    /// Performs a linearizable Compare-And-Swap delete on an application KV key, leaving a
    /// versioned tombstone (`DELETE /v1/authority/consensus/kv/{key}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `kv_not_found`, or `version_conflict`).
    pub fn delete_kv(
        &mut self,
        key: &str,
        expected_version: u64,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        validate_app_kv_key(key)?;
        let Some(existing) = self.kv_store.get(key) else {
            return Err(AuthorityApiError::kv_not_found(format!(
                "KV key '{key}' does not exist"
            )));
        };
        if existing.deleted {
            return Err(AuthorityApiError::kv_not_found(format!(
                "KV key '{key}' is already deleted"
            )));
        }
        if expected_version != existing.version {
            return Err(AuthorityApiError::version_conflict(
                format!(
                    "expected version {expected_version} for key '{key}', current version is {}",
                    existing.version
                ),
                existing.version,
            ));
        }

        self.kv_revision += 1;
        let tombstone = AuthorityRecord::tombstone(key, self.kv_revision).map_err(|e| {
            AuthorityApiError::invalid_request(format!("invalid KV tombstone '{key}': {e}"))
        })?;
        self.kv_store.insert(key.to_string(), tombstone.clone());
        Ok(tombstone)
    }
}

fn validate_app_kv_key(key: &str) -> Result<(), AuthorityApiError> {
    if key.is_empty() {
        return Err(AuthorityApiError::invalid_request(
            "consensus KV key cannot be empty",
        ));
    }
    if key.starts_with(AUTHORITY_SYSTEM_PREFIX) {
        return Err(AuthorityApiError::invalid_request(format!(
            "consensus KV key '{key}' uses reserved '{AUTHORITY_SYSTEM_PREFIX}' system prefix"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use loam_core::{
        AUTHORITY_PROTOCOL_VERSION, Cid, ConsensusAckRequest, ConsensusKvPutRequest, Hlc,
        JoinNodeRequest, ManualClock, NodeId, RelayBlockEnvelope, RelayPushRequest,
    };

    use super::AuthorityService;

    fn join_at_zero(svc: &mut AuthorityService, node_id: NodeId) {
        svc.join_node(
            node_id,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::ZERO,
                snapshot_sha256: None,
                pushed_hlc: Hlc::ZERO,
                pulled_seq: 0,
            },
        )
        .expect("join at zero");
    }

    #[test]
    fn single_node_barrier_hlc_equality_ack_clamping_skew_boundary_and_revision_monotonicity() {
        let clock = Arc::new(ManualClock::new(10_000));
        let mut svc = AuthorityService::new("auth-unit", Some(500), Arc::clone(&clock) as _);
        let n1 = NodeId([0x01; 32]);
        join_at_zero(&mut svc, n1);

        // Exact max_clock_skew_ms boundary: now(10_000) + 500 allowed, + 501 rejected.
        let at_limit = RelayBlockEnvelope {
            relay_seq: None,
            cid: Cid([0xA1; 32]),
            hlc_ts: Hlc::new(10_500, 0),
            payload: vec![1, 2, 3],
        };
        svc.push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![at_limit],
        })
        .expect("now + skew allowed");

        let over_limit = RelayBlockEnvelope {
            relay_seq: None,
            cid: Cid([0xA2; 32]),
            hlc_ts: Hlc::new(10_501, 0),
            payload: vec![1, 2, 4],
        };
        let skew_err = svc
            .push_blocks(&RelayPushRequest {
                node_id: n1,
                blocks: vec![over_limit],
            })
            .expect_err("now + skew + 1 must fail");
        assert_eq!(skew_err.error.code, "clock_skew_too_large");
        assert_eq!(skew_err.http_status(), 400);

        // Single-node barrier advancement on ack.
        let rev_before = svc.status().kv_revision;
        let ack1 = svc
            .ack(&ConsensusAckRequest {
                node_id: n1,
                pushed_hlc: Hlc::new(10_500, 0),
                pulled_seq: 1,
            })
            .expect("single-node ack");
        assert_eq!(ack1.horizon.horizon_hlc, Hlc::new(10_500, 0));
        assert_eq!(ack1.horizon.sealed_hlc, Hlc::new(10_500, 0));
        assert_eq!(ack1.horizon.sealed_seq, 1);
        assert_eq!(ack1.kv_revision, rev_before + 1);
        assert_eq!(ack1.needs_snapshot_hlc, Some(Hlc::new(10_500, 0)));

        // Exact hlc_ts == horizon_hlc is rejected on push_blocks.
        let eq_horizon = RelayBlockEnvelope {
            relay_seq: None,
            cid: Cid([0xA3; 32]),
            hlc_ts: Hlc::new(10_500, 0),
            payload: vec![9, 9],
        };
        let eq_err = svc
            .push_blocks(&RelayPushRequest {
                node_id: n1,
                blocks: vec![eq_horizon],
            })
            .expect_err("hlc_ts == horizon_hlc must reject");
        assert_eq!(eq_err.error.code, "stale_write_rejected");
        assert_eq!(eq_err.http_status(), 409);

        // Out-of-order retry clamping (`max(prev, incoming)`): pushing ahead then retrying an
        // ack with an equal-horizon pushed_hlc and lower pulled_seq must not regress watermarks.
        svc.push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![RelayBlockEnvelope {
                relay_seq: None,
                cid: Cid([0xA4; 32]),
                hlc_ts: Hlc::new(10_500, 5),
                payload: vec![7, 7],
            }],
        })
        .expect("push seq 2");
        let n2 = NodeId([0x02; 32]);
        svc.join_node(
            n2,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::new(10_500, 0),
                snapshot_sha256: None,
                pushed_hlc: Hlc::new(10_500, 0),
                pulled_seq: 1,
            },
        )
        .expect("join n2");
        // n1 acks high watermark (10_500:5, seq 2), then retries with stale (10_500:0, seq 1).
        svc.ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(10_500, 5),
            pulled_seq: 2,
        })
        .expect("n1 high ack");
        svc.ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(10_500, 0),
            pulled_seq: 1,
        })
        .expect("n1 out-of-order retry clamped");
        // When n2 catches up, horizon still advances to 10_500:5 because n1's high watermark was preserved.
        let ack_n2 = svc
            .ack(&ConsensusAckRequest {
                node_id: n2,
                pushed_hlc: Hlc::new(10_500, 5),
                pulled_seq: 2,
            })
            .expect("n2 ack");
        assert_eq!(ack_n2.horizon.horizon_hlc, Hlc::new(10_500, 5));

        // Global revision monotonicity across puts, deletes, re-creates, and horizon updates.
        let mut prev_rev = svc.status().kv_revision;
        let put1 = svc
            .put_kv(
                "app/k",
                &ConsensusKvPutRequest {
                    expected_version: 0,
                    value: "1".to_string(),
                },
            )
            .expect("put 1");
        assert!(put1.version > prev_rev);
        prev_rev = put1.version;

        let del1 = svc.delete_kv("app/k", put1.version).expect("del 1");
        assert!(del1.deleted);
        assert!(del1.version > prev_rev);
        prev_rev = del1.version;

        let recreate = svc
            .put_kv(
                "app/k",
                &ConsensusKvPutRequest {
                    expected_version: del1.version,
                    value: "2".to_string(),
                },
            )
            .expect("recreate");
        assert!(recreate.version > prev_rev);
        assert_eq!(svc.status().kv_revision, recreate.version);
    }

    #[test]
    fn empty_quorum_resets_pending_seal_and_join_rejects_pulled_seq_below_max_pruned_seq() {
        let clock = Arc::new(ManualClock::new(5_000));
        let mut svc = AuthorityService::new("auth-quorum", None, clock);
        let n1 = NodeId([0x01; 32]);
        let n2 = NodeId([0x02; 32]);
        let n3 = NodeId([0x03; 32]);

        join_at_zero(&mut svc, n1);
        join_at_zero(&mut svc, n2);

        // Push block b1 (seq 1, hlc 1000) and b2 (seq 2, hlc 2000).
        svc.push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![
                RelayBlockEnvelope {
                    relay_seq: None,
                    cid: Cid([0xB1; 32]),
                    hlc_ts: Hlc::new(1_000, 0),
                    payload: vec![1],
                },
                RelayBlockEnvelope {
                    relay_seq: None,
                    cid: Cid([0xB2; 32]),
                    hlc_ts: Hlc::new(2_000, 0),
                    payload: vec![2],
                },
            ],
        })
        .expect("push b1 b2");

        // n1 acks (2000, pulled_seq = 2); n2 acks (2000, pulled_seq = 0) -> Stage 1 seals 2000 at seq = 2.
        svc.ack(&ConsensusAckRequest {
            node_id: n1,
            pushed_hlc: Hlc::new(2_000, 0),
            pulled_seq: 2,
        })
        .expect("n1 ack");
        let sealed = svc
            .ack(&ConsensusAckRequest {
                node_id: n2,
                pushed_hlc: Hlc::new(2_000, 0),
                pulled_seq: 0,
            })
            .expect("n2 ack");
        assert_eq!(sealed.horizon.horizon_hlc, Hlc::ZERO);
        assert_eq!(sealed.horizon.sealed_hlc, Hlc::new(2_000, 0));
        assert_eq!(sealed.horizon.sealed_seq, 2);

        // Evict n2 -> barrier advances to 2000. Now push b3 (seq 3, hlc 3000), ack without pulling
        // seq 3 via n1 leaving pulled_seq=2? Wait: n1 already has pulled_seq=2, let's push b3 first.
        svc.remove_node(n2).expect("remove n2");
        assert_eq!(svc.status().horizon.horizon_hlc, Hlc::new(2_000, 0));

        svc.push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![RelayBlockEnvelope {
                relay_seq: None,
                cid: Cid([0xB3; 32]),
                hlc_ts: Hlc::new(3_000, 0),
                payload: vec![3],
            }],
        })
        .expect("push b3");
        // n1 seals 3000 at seq = 3 while still at pulled_seq = 2.
        let sealed3 = svc
            .ack(&ConsensusAckRequest {
                node_id: n1,
                pushed_hlc: Hlc::new(3_000, 0),
                pulled_seq: 2,
            })
            .expect("n1 seals 3000");
        assert_eq!(sealed3.horizon.horizon_hlc, Hlc::new(2_000, 0));
        assert_eq!(sealed3.horizon.sealed_hlc, Hlc::new(3_000, 0));
        assert_eq!(sealed3.horizon.sealed_seq, 3);

        // Remove n1 so quorum becomes empty -> pending seal must reset cleanly.
        let after_empty = svc.remove_node(n1).expect("remove n1");
        assert_eq!(after_empty.horizon_hlc, Hlc::new(2_000, 0));
        assert_eq!(after_empty.sealed_hlc, Hlc::new(2_000, 0));
        assert_eq!(after_empty.sealed_seq, 3);

        // Push b4 (seq 4, hlc 2500 <= 3000) while quorum is empty, then n3 joins at seq 3.
        svc.push_blocks(&RelayPushRequest {
            node_id: n3,
            blocks: vec![RelayBlockEnvelope {
                relay_seq: None,
                cid: Cid([0xB4; 32]),
                hlc_ts: Hlc::new(2_500, 0),
                payload: vec![4],
            }],
        })
        .expect("push b4");
        svc.join_node(
            n3,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::new(2_000, 0),
                snapshot_sha256: None,
                pushed_hlc: Hlc::new(3_000, 0),
                pulled_seq: 3,
            },
        )
        .expect("join n3");
        // n3 acking pulled_seq = 3 must NOT advance horizon past b4 (seq = 4) using the old seal!
        let ack_n3 = svc
            .ack(&ConsensusAckRequest {
                node_id: n3,
                pushed_hlc: Hlc::new(3_000, 0),
                pulled_seq: 3,
            })
            .expect("n3 ack");
        assert_eq!(ack_n3.horizon.horizon_hlc, Hlc::new(2_000, 0));
        assert_eq!(ack_n3.horizon.sealed_seq, 4);

        // Directly verify join_node rejects pulled_seq < max_pruned_seq when max_pruned_seq > 0.
        svc.max_pruned_seq = 2;
        let pruned_err = svc
            .join_node(
                NodeId([0x04; 32]),
                &JoinNodeRequest {
                    protocol_version: AUTHORITY_PROTOCOL_VERSION,
                    horizon_hlc: Hlc::new(2_000, 0),
                    snapshot_sha256: None,
                    pushed_hlc: Hlc::new(2_000, 0),
                    pulled_seq: 1,
                },
            )
            .expect_err("pulled_seq < max_pruned_seq must fail");
        assert_eq!(pruned_err.error.code, "join_state_mismatch");
        assert_eq!(pruned_err.error.max_pruned_seq, Some(2));
    }
}
