//! Optional in-memory reference engine implementing the [`crate::Authority`] contract.

use std::collections::{HashMap, HashSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex};

use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AUTHORITY_SYSTEM_PREFIX, AuthorityApiError,
    AuthorityRecord, AuthorityStatusResponse, BootstrapRequest, BootstrapResponse,
    ChunkSetHashResponse, Clock, CompactedDocCheckpointRequest, CompactedDocCheckpointResponse,
    ConsensusAckRequest, ConsensusAckResponse, ConsensusKvListResponse, ConsensusKvPutRequest, Hlc,
    HorizonState, JoinNodeRequest, JoinNodeResponse, NodeId, RelayPullRequest, RelayPullResponse,
    RelayPushRequest, RelayPushResponse, validate_json_value,
};

use crate::Authority;
use crate::blind_crdt::BlindCrdtEngine;

/// Default maximum total ciphertext bytes accepted per `push_blocks` call (16 MiB).
pub const DEFAULT_MAX_RELAY_BATCH_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum number of **EventBlock** envelopes accepted per `push_blocks` call.
pub const DEFAULT_MAX_RELAY_BATCH_BLOCKS: usize = 1_024;

/// Maximum `limit` honored by `pull_blocks` and `bootstrap`.
pub const MAX_PULL_LIMIT: u32 = 1_024;

/// Default `limit` used by HTTP adapters when a `pull_blocks` request omits `limit`.
pub const DEFAULT_PULL_LIMIT: u32 = 256;

/// Default maximum total ciphertext bytes retained across all relay blocks (256 MiB).
pub const DEFAULT_MAX_RELAY_TOTAL_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum consensus KV key length in bytes.
pub const DEFAULT_MAX_KV_KEY_BYTES: usize = 1_024;

/// Default maximum consensus KV JSON value length in bytes (1 MiB).
pub const DEFAULT_MAX_KV_VALUE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct ActiveNodeState {
    pushed_hlc: Hlc,
    pulled_seq: u64,
}

/// Transport-agnostic reference engine for the optional Loam **Authority**.
///
/// Wraps [`BlindCrdtEngine`] (and its [`CausalRouter`]) together with state-checked replica
/// membership, two-stage **Stability Horizon** consensus publishing `horizon_frontier`, and
/// linearizable CAS consensus KV.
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
    max_kv_key_bytes: usize,
    max_kv_value_bytes: usize,
    require_active_node_for_push: bool,
    engine: BlindCrdtEngine,
    horizon: HorizonState,
    active_nodes: HashMap<NodeId, ActiveNodeState>,
    evicted_nodes: HashSet<NodeId>,
    kv_revision: u64,
    kv_store: std::collections::BTreeMap<String, AuthorityRecord>,
}

impl std::fmt::Debug for AuthorityService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorityService")
            .field("authority_id", &self.authority_id)
            .field("max_clock_skew_ms", &self.max_clock_skew_ms)
            .field("horizon", &self.horizon)
            .field(
                "latest_causal_seq",
                &self.engine.router().latest_causal_seq(),
            )
            .field("max_pruned_seq", &self.engine.router().max_pruned_seq())
            .field("kv_revision", &self.kv_revision)
            .finish_non_exhaustive()
    }
}

impl AuthorityService {
    /// Creates a new [`AuthorityService`] instance identified by `authority_id`.
    ///
    /// When `max_clock_skew_ms` is `Some(skew)`, `push_blocks`, `join_node`, and `ack` reject
    /// timestamps whose `physical_ms` exceeds `clock.now_ms() + skew`.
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
        let mut kv_store = std::collections::BTreeMap::new();
        kv_store.insert(
            AUTHORITY_HORIZON_KEY.to_string(),
            AuthorityRecord {
                key: AUTHORITY_HORIZON_KEY.to_string(),
                version: 1,
                deleted: false,
                value: Some(horizon_json),
            },
        );
        let mut engine = BlindCrdtEngine::new(max_clock_skew_ms, Arc::clone(&clock));
        engine
            .router_mut()
            .set_max_batch_bytes(DEFAULT_MAX_RELAY_BATCH_BYTES);
        engine
            .router_mut()
            .set_max_batch_blocks(DEFAULT_MAX_RELAY_BATCH_BLOCKS);
        engine
            .router_mut()
            .set_max_total_bytes(DEFAULT_MAX_RELAY_TOTAL_BYTES);
        Self {
            authority_id,
            max_clock_skew_ms,
            clock,
            max_kv_key_bytes: DEFAULT_MAX_KV_KEY_BYTES,
            max_kv_value_bytes: DEFAULT_MAX_KV_VALUE_BYTES,
            require_active_node_for_push: false,
            engine,
            horizon,
            active_nodes: HashMap::new(),
            evicted_nodes: HashSet::new(),
            kv_revision: 1,
            kv_store,
        }
    }

    /// Borrows the underlying [`BlindCrdtEngine`] for read-only inspection (e.g. chunk/doc counts
    /// and router watermarks).
    #[must_use]
    pub const fn engine(&self) -> &BlindCrdtEngine {
        &self.engine
    }

    /// Configures the maximum total ciphertext byte budget accepted per `push_blocks` call.
    #[must_use]
    pub fn with_max_batch_bytes(mut self, max_bytes: usize) -> Self {
        self.engine.router_mut().set_max_batch_bytes(max_bytes);
        self
    }

    /// Configures the maximum number of blocks accepted per `push_blocks` call.
    #[must_use]
    pub fn with_max_batch_blocks(mut self, max_blocks: usize) -> Self {
        self.engine.router_mut().set_max_batch_blocks(max_blocks);
        self
    }

    /// Configures the maximum total ciphertext bytes retained across all relay blocks.
    #[must_use]
    pub fn with_max_relay_total_bytes(mut self, max_bytes: usize) -> Self {
        self.engine.router_mut().set_max_total_bytes(max_bytes);
        self
    }

    /// Configures maximum consensus KV key and JSON value lengths in bytes.
    #[must_use]
    pub fn with_max_kv_entry_bytes(mut self, max_key_bytes: usize, max_value_bytes: usize) -> Self {
        self.max_kv_key_bytes = max_key_bytes.max(1);
        self.max_kv_value_bytes = max_value_bytes.max(1);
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
        if hlc.physical_ms() == u64::MAX {
            return Err(AuthorityApiError::invalid_request(format!(
                "{label} physical_ms u64::MAX is reserved"
            )));
        }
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
            horizon: self.horizon.clone(),
            latest_causal_seq: self.engine.router().latest_causal_seq(),
            max_pruned_seq: self.engine.router().max_pruned_seq(),
            kv_revision: self.kv_revision,
            max_clock_skew_ms: self.max_clock_skew_ms,
        }
    }

    /// Validates, causally orders, and stores an atomic batch of encrypted **EventBlock**s via
    /// [`BlindCrdtEngine`] (`POST /v1/authority/relay/blocks`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_evicted`, `node_not_registered`, `invalid_request`,
    /// `payload_too_large`, `clock_skew_too_large`, `stale_write_rejected`, `cid_conflict`,
    /// `scope_conflict`, or `causal_violation`) atomically without mutating state.
    pub fn push_blocks(
        &mut self,
        req: &RelayPushRequest,
    ) -> Result<RelayPushResponse, AuthorityApiError> {
        if self.evicted_nodes.contains(&req.node_id) {
            return Err(AuthorityApiError::node_evicted(
                "replica has been evicted; fast-forward via bootstrap and re-join",
                self.horizon.horizon_hlc,
            ));
        }
        if self.require_active_node_for_push && !self.active_nodes.contains_key(&req.node_id) {
            return Err(AuthorityApiError::node_not_registered(
                "node_id must join before pushing relay blocks",
            ));
        }

        let prev_seq = self.engine.router().latest_causal_seq();
        let resp = self.engine.push_encrypted_blocks(req)?;

        // Any newly sequenced block at or below a pending seal must be pulled by every active node
        // before Stage 2 may commit that seal, so extend `sealed_seq` to cover it.
        if self.horizon.sealed_hlc > self.horizon.horizon_hlc && resp.latest_causal_seq > prev_seq {
            let router = self.engine.router();
            let accepted_pre_seal = ((prev_seq + 1)..=resp.latest_causal_seq).any(|seq| {
                router
                    .sequenced_block_parts(seq)
                    .is_some_and(|p| p.meta.hlc_ts <= self.horizon.sealed_hlc)
            });
            if accepted_pre_seal {
                self.horizon.sealed_seq = resp.latest_causal_seq;
                self.record_horizon_kv();
            }
        }

        Ok(resp)
    }

    /// Fetches up to `req.limit` matching (optionally sliced) encrypted **EventBlock**s with
    /// `causal_seq > req.after_seq` (`POST /v1/authority/relay/pull`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`) on invalid cursor, limit, or filter.
    pub fn pull_blocks(
        &self,
        req: &RelayPullRequest,
    ) -> Result<RelayPullResponse, AuthorityApiError> {
        self.engine.pull_encrypted_blocks(req)
    }

    /// Streams one paginated page of live encrypted **Document** chunks and surviving pre-horizon
    /// metadata watermarks anchored to a consistent `cut_seq` (`POST /v1/authority/bootstrap`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request` or `join_state_mismatch`) on invalid
    /// filters, limits, cursors, or pruned `cut_seq`.
    pub fn bootstrap(
        &mut self,
        req: &BootstrapRequest,
    ) -> Result<BootstrapResponse, AuthorityApiError> {
        self.engine.bootstrap(req)
    }

    /// Atomically replaces fragmented pre-horizon chunks for one **Document** with a single
    /// encrypted `CompactedDocCheckpoint` chunk (`PUT /v1/authority/relay/checkpoints/{horizon_hlc}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `scope_conflict`, or
    /// `checkpoint_conflict`) without mutating state.
    pub fn apply_checkpoint(
        &mut self,
        req: &CompactedDocCheckpointRequest,
    ) -> Result<usize, AuthorityApiError> {
        self.engine.apply_checkpoint(req)
    }

    /// Returns the optimistic CAS `expected_chunk_set_hash` over all pre-horizon chunks
    /// (`hlc_ts <= horizon_hlc`) currently referenced by `(collection, doc_id)`, or `None` if no
    /// such chunks remain.
    #[must_use]
    pub fn doc_pre_horizon_chunk_set_hash(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Option<[u8; 32]> {
        self.engine
            .doc_pre_horizon_chunk_set_hash(collection, doc_id, horizon_hlc)
    }

    /// Registers or re-joins an active replica after validating protocol version, current
    /// horizon, and pull progress (`PUT /v1/authority/consensus/nodes/{node_id}`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, `clock_skew_too_large`, or
    /// `join_state_mismatch`) if the replica's state does not match Authority requirements.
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
        let latest_causal_seq = self.engine.router().latest_causal_seq();
        let max_pruned_seq = self.engine.router().max_pruned_seq();
        if req.pulled_seq > latest_causal_seq {
            return Err(AuthorityApiError::invalid_request(format!(
                "pulled_seq {} exceeds latest_causal_seq {latest_causal_seq}",
                req.pulled_seq
            )));
        }
        self.check_clock_skew(req.pushed_hlc, self.clock.now_ms(), "join pushed_hlc")?;

        if req.horizon_hlc != self.horizon.horizon_hlc
            || req.pushed_hlc < self.horizon.horizon_hlc
            || req.pulled_seq < max_pruned_seq
        {
            return Err(AuthorityApiError::join_state_mismatch(
                "replica horizon or causal cursor lags behind Authority state",
                self.horizon.horizon_hlc,
                max_pruned_seq,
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
            // Lowering a pending seal may newly cover blocks sequenced after the original seal,
            // so the seal watermark must always extend to `latest_causal_seq`.
            self.horizon.sealed_hlc = min_pushed.max(self.horizon.horizon_hlc);
            self.horizon.sealed_seq = latest_causal_seq;
            self.record_horizon_kv();
        }

        Ok(JoinNodeResponse {
            authority_id: self.authority_id.clone(),
            node_id,
            horizon: self.horizon.clone(),
            kv_revision: self.kv_revision,
            latest_causal_seq,
            max_pruned_seq,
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
        Ok(self.horizon.clone())
    }

    /// Records a replica's `(pushed_hlc, pulled_seq)` heartbeat, advances the two-stage
    /// **Stability Horizon** barrier over `causal_seq`, and automatically compacts blind CRDT
    /// metadata while publishing `horizon_frontier` whenever `horizon_hlc` advances
    /// (`POST /v1/authority/consensus/ack`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`node_evicted`, `node_not_registered`,
    /// `stale_write_rejected`, `clock_skew_too_large`, or `invalid_request`).
    pub fn ack(
        &mut self,
        req: &ConsensusAckRequest,
    ) -> Result<ConsensusAckResponse, AuthorityApiError> {
        if self.evicted_nodes.contains(&req.node_id) {
            return Err(AuthorityApiError::node_evicted(
                "replica has been evicted; fast-forward via bootstrap and re-join",
                self.horizon.horizon_hlc,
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
        let latest_causal_seq = self.engine.router().latest_causal_seq();
        if req.pulled_seq > latest_causal_seq {
            return Err(AuthorityApiError::invalid_request(format!(
                "pulled_seq {} exceeds latest_causal_seq {latest_causal_seq}",
                req.pulled_seq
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

        Ok(ConsensusAckResponse {
            horizon: self.horizon.clone(),
            kv_revision: self.kv_revision,
        })
    }

    fn evaluate_barrier(&mut self) {
        if self.active_nodes.is_empty() {
            let had_pending_seal = self.horizon.sealed_hlc > self.horizon.horizon_hlc;
            self.horizon.sealed_hlc = self.horizon.horizon_hlc;
            self.horizon.sealed_seq = self.engine.router().latest_causal_seq();
            if had_pending_seal {
                self.record_horizon_kv();
            }
            return;
        }
        let all_pulled_past_seal = |seq: u64, nodes: &HashMap<NodeId, ActiveNodeState>| -> bool {
            nodes.values().all(|n| n.pulled_seq >= seq)
        };

        if self.horizon.sealed_hlc > self.horizon.horizon_hlc
            && all_pulled_past_seal(self.horizon.sealed_seq, &self.active_nodes)
        {
            self.commit_horizon(self.horizon.sealed_hlc);
        }

        if self.horizon.sealed_hlc == self.horizon.horizon_hlc
            && let Some(min_pushed) = self.active_nodes.values().map(|n| n.pushed_hlc).min()
            && min_pushed > self.horizon.horizon_hlc
        {
            self.horizon.sealed_hlc = min_pushed;
            self.horizon.sealed_seq = self.engine.router().latest_causal_seq();
            if all_pulled_past_seal(self.horizon.sealed_seq, &self.active_nodes) {
                self.commit_horizon(self.horizon.sealed_hlc);
            }
        }
    }

    fn commit_horizon(&mut self, new_horizon: Hlc) {
        self.horizon.horizon_hlc = new_horizon;
        let summary = self
            .engine
            .compact_to_horizon(new_horizon)
            .expect("monotonic non-reserved horizon compaction");
        self.horizon.horizon_frontier = summary.prune.horizon_frontier;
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
    /// `payload_too_large`, or `version_conflict` when `expected_version` disagrees).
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

/// Thread-safe in-memory adapter wrapping [`AuthorityService`] and implementing [`Authority`].
///
/// Intended for tests, local prototyping, and conformance checks against the **Authority REST API
/// v1** contract. Production deployments should implement [`Authority`] over HTTP/JSON against a
/// durable backend conforming to `crates/loam-authority/openapi.yaml`.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use loam_authority::{Authority, MemoryAuthority};
/// use loam_core::ManualClock;
///
/// let auth = MemoryAuthority::new("auth-1", Some(30_000), Arc::new(ManualClock::new(1_000)));
/// assert_eq!(auth.status().unwrap().authority_id, "auth-1");
/// ```
#[derive(Debug)]
pub struct MemoryAuthority {
    service: Mutex<AuthorityService>,
}

impl MemoryAuthority {
    /// Creates a new [`MemoryAuthority`] backed by a fresh [`AuthorityService`].
    #[must_use]
    pub fn new(
        authority_id: impl Into<String>,
        max_clock_skew_ms: Option<u64>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::from_service(AuthorityService::new(
            authority_id,
            max_clock_skew_ms,
            clock,
        ))
    }

    /// Wraps a preconfigured [`AuthorityService`].
    #[must_use]
    pub fn from_service(service: AuthorityService) -> Self {
        Self {
            service: Mutex::new(service),
        }
    }

    /// Runs `f` with shared access to the inner [`AuthorityService`] for test inspection.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex has been poisoned.
    pub fn with_service<R>(&self, f: impl FnOnce(&AuthorityService) -> R) -> R {
        let guard = self.service.lock().expect("MemoryAuthority mutex poisoned");
        f(&guard)
    }

    /// Runs `f` with mutable access to the inner [`AuthorityService`].
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex has been poisoned.
    pub fn with_service_mut<R>(&self, f: impl FnOnce(&mut AuthorityService) -> R) -> R {
        let mut guard = self.service.lock().expect("MemoryAuthority mutex poisoned");
        f(&mut guard)
    }
}

impl Authority for MemoryAuthority {
    fn status(&self) -> Result<AuthorityStatusResponse, AuthorityApiError> {
        Ok(self.with_service(AuthorityService::status))
    }

    fn push_blocks(&self, req: &RelayPushRequest) -> Result<RelayPushResponse, AuthorityApiError> {
        self.with_service_mut(|svc| svc.push_blocks(req))
    }

    fn pull_blocks(&self, req: &RelayPullRequest) -> Result<RelayPullResponse, AuthorityApiError> {
        self.with_service(|svc| svc.pull_blocks(req))
    }

    fn bootstrap(&self, req: &BootstrapRequest) -> Result<BootstrapResponse, AuthorityApiError> {
        self.with_service_mut(|svc| svc.bootstrap(req))
    }

    fn apply_checkpoint(
        &self,
        req: &CompactedDocCheckpointRequest,
    ) -> Result<CompactedDocCheckpointResponse, AuthorityApiError> {
        let replaced = self.with_service_mut(|svc| svc.apply_checkpoint(req))?;
        Ok(CompactedDocCheckpointResponse {
            replaced_chunks: replaced as u64,
        })
    }

    fn doc_pre_horizon_chunk_set_hash(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Result<ChunkSetHashResponse, AuthorityApiError> {
        let expected_chunk_set_hash = self.with_service(|svc| {
            svc.doc_pre_horizon_chunk_set_hash(collection, doc_id, horizon_hlc)
        });
        Ok(ChunkSetHashResponse {
            expected_chunk_set_hash,
        })
    }

    fn join_node(
        &self,
        node_id: NodeId,
        req: &JoinNodeRequest,
    ) -> Result<JoinNodeResponse, AuthorityApiError> {
        self.with_service_mut(|svc| svc.join_node(node_id, req))
    }

    fn remove_node(&self, node_id: NodeId) -> Result<HorizonState, AuthorityApiError> {
        self.with_service_mut(|svc| svc.remove_node(node_id))
    }

    fn ack(&self, req: &ConsensusAckRequest) -> Result<ConsensusAckResponse, AuthorityApiError> {
        self.with_service_mut(|svc| svc.ack(req))
    }

    fn list_kv(
        &self,
        prefix: Option<&str>,
        since_version: Option<u64>,
    ) -> Result<ConsensusKvListResponse, AuthorityApiError> {
        Ok(self.with_service(|svc| svc.list_kv(prefix, since_version)))
    }

    fn get_kv(&self, key: &str) -> Result<AuthorityRecord, AuthorityApiError> {
        self.with_service(|svc| svc.get_kv(key))
    }

    fn put_kv(
        &self,
        key: &str,
        req: &ConsensusKvPutRequest,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        self.with_service_mut(|svc| svc.put_kv(key, req))
    }

    fn delete_kv(
        &self,
        key: &str,
        expected_version: u64,
    ) -> Result<AuthorityRecord, AuthorityApiError> {
        self.with_service_mut(|svc| svc.delete_kv(key, expected_version))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use loam_core::{
        AUTHORITY_PROTOCOL_VERSION, Cid, ConsensusAckRequest, ConsensusKvPutRequest, CoreError,
        DocOp, EncryptedRelayBlock, EncryptionContext, EventBlock, Hlc, Id, JoinNodeRequest,
        ManualClock, MapKey, NodeId, PayloadCipher, RelayPushRequest, Value,
    };
    use sha2::{Digest, Sha256};

    use super::AuthorityService;

    struct UnitCipher;

    impl PayloadCipher for UnitCipher {
        fn encrypt_doc(
            &self,
            ctx: &EncryptionContext<'_>,
            plaintext: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            let mut h = Sha256::new();
            h.update(ctx.block_nonce);
            h.update(ctx.doc_index.to_be_bytes());
            h.update(ctx.domain_tag.to_be_bytes());
            h.update(aad);
            let tag: [u8; 32] = h.finalize().into();
            let mut out: Vec<u8> = plaintext.iter().map(|b| b ^ 0x5A).collect();
            out.extend_from_slice(&tag);
            Ok(out)
        }

        fn decrypt_doc(
            &self,
            _ctx: &EncryptionContext<'_>,
            ciphertext: &[u8],
            _aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            Ok(ciphertext[..ciphertext.len() - 32]
                .iter()
                .map(|b| b ^ 0x5A)
                .collect())
        }

        fn hash_map_path(
            &self,
            collection: &str,
            scope: Option<&str>,
            doc_id: &str,
            field_name: &str,
            path: &[&MapKey],
        ) -> Result<[u8; 16], CoreError> {
            let mut h = Sha256::new();
            h.update(collection.as_bytes());
            h.update(scope.unwrap_or("").as_bytes());
            h.update(doc_id.as_bytes());
            h.update(field_name.as_bytes());
            for seg in path {
                h.update(format!("{seg:?}").as_bytes());
            }
            let d = h.finalize();
            let mut out = [0u8; 16];
            out.copy_from_slice(&d[..16]);
            Ok(out)
        }
    }

    fn enc_block(
        parents: Vec<Cid>,
        col: &str,
        doc: &str,
        scope: Option<&str>,
        hlc: Hlc,
        node: NodeId,
        nonce: u8,
    ) -> EncryptedRelayBlock {
        let id = Id::raw(col.to_owned(), doc.to_owned());
        let mut fields = BTreeMap::from([("title".to_string(), Value::Text("v".to_string()))]);
        let mut scopes = BTreeMap::new();
        if let Some(s) = scope {
            fields.insert("project_id".to_string(), Value::Text(s.to_string()));
            scopes.insert(id.clone(), s.to_string());
        }
        let block = EventBlock::new_scoped(
            parents,
            BTreeMap::from([(id, DocOp::Upsert(fields))]),
            scopes,
            hlc,
            node,
        )
        .expect("block");
        EncryptedRelayBlock::from_event_block(&block, [nonce; 16], &UnitCipher).expect("encrypt")
    }

    fn join_at_zero(svc: &mut AuthorityService, node_id: NodeId) {
        svc.join_node(
            node_id,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::ZERO,
                pushed_hlc: Hlc::ZERO,
                pulled_seq: 0,
            },
        )
        .expect("join at zero");
    }

    #[test]
    fn single_node_barrier_publishes_horizon_frontier_and_enforces_skew_and_kv_monotonicity() {
        let clock = Arc::new(ManualClock::new(10_000));
        let mut svc = AuthorityService::new("auth-unit", Some(500), Arc::clone(&clock) as _);
        let n1 = NodeId([0x01; 32]);
        join_at_zero(&mut svc, n1);

        // Exact max_clock_skew_ms boundary: now(10_000) + 500 allowed, + 501 rejected.
        let at_limit = enc_block(
            vec![],
            "tasks",
            "t1",
            Some("proj:A"),
            Hlc::new(10_500, 0),
            n1,
            1,
        );
        let cid1 = at_limit.meta.cid;
        svc.push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![at_limit],
        })
        .expect("now + skew allowed");

        let over_limit = enc_block(
            vec![],
            "tasks",
            "t2",
            Some("proj:A"),
            Hlc::new(10_501, 0),
            n1,
            2,
        );
        let skew_err = svc
            .push_blocks(&RelayPushRequest {
                node_id: n1,
                blocks: vec![over_limit],
            })
            .expect_err("now + skew + 1 must fail");
        assert_eq!(skew_err.error.code, "clock_skew_too_large");
        assert_eq!(skew_err.http_status(), 400);

        // Single-node barrier advancement compacts and publishes exact horizon_frontier.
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
        assert_eq!(ack1.horizon.horizon_frontier, vec![cid1]);
        assert_eq!(ack1.kv_revision, rev_before + 1);

        // Exact hlc_ts == horizon_hlc is rejected on push_blocks.
        let eq_horizon = enc_block(
            vec![],
            "tasks",
            "t3",
            Some("proj:A"),
            Hlc::new(10_500, 0),
            n1,
            3,
        );
        let eq_err = svc
            .push_blocks(&RelayPushRequest {
                node_id: n1,
                blocks: vec![eq_horizon],
            })
            .expect_err("hlc_ts == horizon_hlc must reject");
        assert_eq!(eq_err.error.code, "stale_write_rejected");
        assert_eq!(eq_err.http_status(), 409);

        // Global revision monotonicity across puts, deletes, and re-creates.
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
    fn empty_quorum_resets_pending_seal_and_pre_seal_push_extends_sealed_seq() {
        let clock = Arc::new(ManualClock::new(5_000));
        let mut svc = AuthorityService::new("auth-quorum", None, clock);
        let n1 = NodeId([0x01; 32]);
        let n2 = NodeId([0x02; 32]);
        let n3 = NodeId([0x03; 32]);

        join_at_zero(&mut svc, n1);
        join_at_zero(&mut svc, n2);

        let b1 = enc_block(
            vec![],
            "tasks",
            "t1",
            Some("proj:A"),
            Hlc::new(1_000, 0),
            n1,
            1,
        );
        let b2 = enc_block(
            vec![b1.meta.cid],
            "tasks",
            "t2",
            Some("proj:A"),
            Hlc::new(2_000, 0),
            n1,
            2,
        );
        svc.push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![b1, b2],
        })
        .expect("push b1 b2");

        // n1 acks (2000, seq 2); n2 acks (2000, seq 0) -> Stage 1 seals 2000 at seq = 2.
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

        // Evicting n2 commits horizon 2000.
        svc.remove_node(n2).expect("remove n2");
        assert_eq!(svc.status().horizon.horizon_hlc, Hlc::new(2_000, 0));

        let b3 = enc_block(
            vec![],
            "tasks",
            "t3",
            Some("proj:A"),
            Hlc::new(3_000, 0),
            n1,
            3,
        );
        svc.push_blocks(&RelayPushRequest {
            node_id: n1,
            blocks: vec![b3],
        })
        .expect("push b3");
        let sealed3 = svc
            .ack(&ConsensusAckRequest {
                node_id: n1,
                pushed_hlc: Hlc::new(3_000, 0),
                pulled_seq: 2,
            })
            .expect("n1 seals 3000");
        assert_eq!(sealed3.horizon.sealed_hlc, Hlc::new(3_000, 0));
        assert_eq!(sealed3.horizon.sealed_seq, 3);

        // Removing n1 clears pending seal back to committed horizon and updates `_loam/horizon`.
        let after_empty = svc.remove_node(n1).expect("remove n1");
        assert_eq!(after_empty.horizon_hlc, Hlc::new(2_000, 0));
        assert_eq!(after_empty.sealed_hlc, Hlc::new(2_000, 0));
        let kv_after_empty: loam_core::HorizonState = serde_json::from_str(
            svc.get_kv(loam_core::AUTHORITY_HORIZON_KEY)
                .unwrap()
                .value
                .as_deref()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(kv_after_empty, after_empty);

        // Establish an active pending seal (sealed_hlc = 3_000 > horizon_hlc = 2_000, sealed_seq = 3).
        svc.join_node(
            n3,
            &JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::new(2_000, 0),
                pushed_hlc: Hlc::new(3_000, 0),
                pulled_seq: 2,
            },
        )
        .expect("join n3");
        let pending = svc
            .ack(&ConsensusAckRequest {
                node_id: n3,
                pushed_hlc: Hlc::new(3_000, 0),
                pulled_seq: 2,
            })
            .expect("n3 opens pending seal");
        assert_eq!(pending.horizon.horizon_hlc, Hlc::new(2_000, 0));
        assert_eq!(pending.horizon.sealed_hlc, Hlc::new(3_000, 0));
        assert_eq!(pending.horizon.sealed_seq, 3);

        // Pre-seal push (hlc 2_500 <= sealed_hlc 3_000) while seal is active extends sealed_seq to 4
        // and updates `_loam/horizon` KV.
        let b4 = enc_block(
            vec![],
            "tasks",
            "t4",
            Some("proj:A"),
            Hlc::new(2_500, 0),
            n3,
            4,
        );
        svc.push_blocks(&RelayPushRequest {
            node_id: n3,
            blocks: vec![b4],
        })
        .expect("push b4");
        assert_eq!(svc.status().horizon.horizon_hlc, Hlc::new(2_000, 0));
        assert_eq!(svc.status().horizon.sealed_hlc, Hlc::new(3_000, 0));
        assert_eq!(svc.status().horizon.sealed_seq, 4);
        let kv_after_push: loam_core::HorizonState = serde_json::from_str(
            svc.get_kv(loam_core::AUTHORITY_HORIZON_KEY)
                .unwrap()
                .value
                .as_deref()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(kv_after_push.sealed_seq, 4);
    }
}
