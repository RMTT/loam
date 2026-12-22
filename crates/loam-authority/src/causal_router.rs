//! Metadata-only causal DAG router, slice indexes, and memoized `projected_parents` engine
//! for **Authority** partial sync.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::ops::Bound;
use std::sync::Arc;

use loam_core::{
    AuthorityApiError, Cid, Clock, DocOpKindMeta, EncryptedRelayBlock, EventBlockMeta, Hlc,
    RelayPullRequest, RelayPullResponse, RelayPushRequest, RelayPushResponse, SlicedRelayBlock,
    SyncFilter, build_docs_merkle_proof, encode_event_block_meta,
};
use sha2::{Digest, Sha256};

use crate::{
    DEFAULT_MAX_RELAY_BATCH_BLOCKS, DEFAULT_MAX_RELAY_BATCH_BYTES, DEFAULT_MAX_RELAY_TOTAL_BYTES,
    MAX_PULL_LIMIT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CollectionId(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ScopeId(u32);

#[derive(Debug, Clone)]
struct StoredEncryptedBlock {
    meta: EventBlockMeta,
    block_nonce: [u8; 16],
    ciphertexts: Vec<Vec<u8>>,
    content_sha256: [u8; 32],
    leaf_hashes: Vec<[u8; 32]>,
}

impl StoredEncryptedBlock {
    fn ciphertext_bytes(&self) -> usize {
        self.ciphertexts.iter().map(Vec::len).sum()
    }

    fn matches_filter(&self, filter: &SyncFilter) -> bool {
        if filter.is_full() {
            return true;
        }
        self.meta
            .docs
            .iter()
            .any(|doc| filter.matches(&doc.collection, doc.scope.as_deref()))
    }
}

#[derive(Debug, Clone)]
struct StagedEntry {
    block: StoredEncryptedBlock,
    missing_parents: usize,
}

pub(crate) struct SequencedBlockParts<'a> {
    pub(crate) meta: &'a EventBlockMeta,
    pub(crate) block_nonce: [u8; 16],
    pub(crate) ciphertexts: &'a [Vec<u8>],
}

#[derive(Debug, Clone)]
pub(crate) struct CutBlockTarget {
    pub(crate) cid: Cid,
    pub(crate) targets: Vec<(String, Option<String>)>,
}

/// Summary returned by [`CausalRouter::prune_up_to_horizon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HorizonPruneSummary {
    /// Committed **Stability Horizon** timestamp that was pruned through.
    pub horizon_hlc: Hlc,
    /// Sorted global maximal **EventBlock** **Cid**s at `horizon_hlc`.
    pub horizon_frontier: Vec<Cid>,
    /// Sorted pre-horizon compacted boundary anchor **Cid**s retained for surviving dependents.
    pub boundary_anchors: Vec<Cid>,
    /// **Cid**s removed from `causal_log` during this compaction pass.
    pub pruned_cids: Vec<Cid>,
    /// Updated highest pruned `causal_seq` after this pass.
    pub max_pruned_seq: u64,
}

/// Transport-agnostic metadata-only causal DAG router and slice index engine for the optional
/// Loam **Authority**.
///
/// Validates incoming [`EncryptedRelayBlock`] batches strictly from plaintext metadata (CID,
/// clock skew, horizon floor, causal monotonicity, collection scope consistency, and immutable
/// per-**Document** scope), stages missing-parent blocks until ancestors arrive, assigns monotonic
/// `causal_seq` numbers in ascending `(hlc_ts, cid)` topological order, and serves `O(k log N)`
/// k-way merged filtered pulls with memoized `projected_parents` and compact Merkle multiproofs.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use loam_authority::CausalRouter;
/// use loam_core::{ManualClock, RelayPullRequest, SyncFilter};
///
/// let router = CausalRouter::new(Some(30_000), Arc::new(ManualClock::new(1_000)));
/// let pull = router
///     .pull_encrypted_blocks(&RelayPullRequest {
///         after_seq: 0,
///         limit: 16,
///         filter: SyncFilter::Full,
///     })
///     .unwrap();
/// assert!(pull.blocks.is_empty());
/// assert_eq!(pull.next_seq, 0);
/// ```
pub struct CausalRouter {
    max_clock_skew_ms: Option<u64>,
    clock: Arc<dyn Clock>,
    max_batch_bytes: usize,
    max_batch_blocks: usize,
    max_total_bytes: usize,
    total_bytes: usize,
    horizon_hlc: Hlc,
    compacted_frontier: BTreeSet<Cid>,
    compacted_anchors: HashSet<Cid>,
    max_pruned_seq: u64,
    latest_causal_seq: u64,
    causal_log: BTreeMap<u64, StoredEncryptedBlock>,
    cid_to_seq: HashMap<Cid, u64>,
    known_hlcs: HashMap<Cid, Hlc>,
    staging: HashMap<Cid, StagedEntry>,
    reverse_waiters: HashMap<Cid, Vec<Cid>>,
    next_collection_id: u32,
    collection_ids: HashMap<String, CollectionId>,
    next_scope_id: u32,
    scope_ids: HashMap<String, ScopeId>,
    collection_scoped: HashMap<CollectionId, bool>,
    doc_scopes: HashMap<(CollectionId, String), Option<ScopeId>>,
    by_collection: HashMap<CollectionId, BTreeSet<u64>>,
    by_slice: HashMap<(CollectionId, Option<ScopeId>), BTreeSet<u64>>,
}

impl std::fmt::Debug for CausalRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CausalRouter")
            .field("horizon_hlc", &self.horizon_hlc)
            .field("latest_causal_seq", &self.latest_causal_seq)
            .field("max_pruned_seq", &self.max_pruned_seq)
            .field("staged_count", &self.staging.len())
            .finish_non_exhaustive()
    }
}

impl CausalRouter {
    /// Creates a new empty [`CausalRouter`] with default batch and storage caps.
    #[must_use]
    pub fn new(max_clock_skew_ms: Option<u64>, clock: Arc<dyn Clock>) -> Self {
        Self {
            max_clock_skew_ms,
            clock,
            max_batch_bytes: DEFAULT_MAX_RELAY_BATCH_BYTES,
            max_batch_blocks: DEFAULT_MAX_RELAY_BATCH_BLOCKS,
            max_total_bytes: DEFAULT_MAX_RELAY_TOTAL_BYTES,
            total_bytes: 0,
            horizon_hlc: Hlc::ZERO,
            compacted_frontier: BTreeSet::new(),
            compacted_anchors: HashSet::new(),
            max_pruned_seq: 0,
            latest_causal_seq: 0,
            causal_log: BTreeMap::new(),
            cid_to_seq: HashMap::new(),
            known_hlcs: HashMap::new(),
            staging: HashMap::new(),
            reverse_waiters: HashMap::new(),
            next_collection_id: 1,
            collection_ids: HashMap::new(),
            next_scope_id: 1,
            scope_ids: HashMap::new(),
            collection_scoped: HashMap::new(),
            doc_scopes: HashMap::new(),
            by_collection: HashMap::new(),
            by_slice: HashMap::new(),
        }
    }

    /// Configures the maximum total ciphertext bytes accepted per push batch.
    #[must_use]
    pub fn with_max_batch_bytes(mut self, max_bytes: usize) -> Self {
        self.max_batch_bytes = max_bytes.max(1);
        self
    }

    /// Configures the maximum number of blocks accepted per push batch.
    #[must_use]
    pub fn with_max_batch_blocks(mut self, max_blocks: usize) -> Self {
        self.max_batch_blocks = max_blocks.max(1);
        self
    }

    /// Configures the maximum total ciphertext bytes retained across `causal_log` and `staging`.
    #[must_use]
    pub fn with_max_total_bytes(mut self, max_bytes: usize) -> Self {
        self.max_total_bytes = max_bytes.max(1);
        self
    }

    pub(crate) fn set_max_batch_bytes(&mut self, max_bytes: usize) {
        self.max_batch_bytes = max_bytes.max(1);
    }

    pub(crate) fn set_max_batch_blocks(&mut self, max_blocks: usize) {
        self.max_batch_blocks = max_blocks.max(1);
    }

    pub(crate) fn set_max_total_bytes(&mut self, max_bytes: usize) {
        self.max_total_bytes = max_bytes.max(1);
    }

    /// Returns the highest assigned **Causal Sequence** number.
    #[must_use]
    pub const fn latest_causal_seq(&self) -> u64 {
        self.latest_causal_seq
    }

    /// Returns the highest pruned **Causal Sequence** number.
    #[must_use]
    pub const fn max_pruned_seq(&self) -> u64 {
        self.max_pruned_seq
    }

    /// Returns the current committed **Stability Horizon** timestamp.
    #[must_use]
    pub const fn horizon_hlc(&self) -> Hlc {
        self.horizon_hlc
    }

    /// Returns the number of blocks currently parked in `staging` awaiting missing parents.
    #[must_use]
    pub fn staged_count(&self) -> usize {
        self.staging.len()
    }

    /// Returns a sorted list of currently certified pre-horizon compacted anchor **Cid**s.
    #[must_use]
    pub fn compacted_anchors(&self) -> Vec<Cid> {
        let mut out: Vec<Cid> = self.compacted_anchors.iter().copied().collect();
        out.sort_unstable();
        out
    }

    fn check_clock_skew(&self, hlc: Hlc, now_ms: u64) -> Result<(), AuthorityApiError> {
        if let Some(max_skew) = self.max_clock_skew_ms
            && hlc.physical_ms() > now_ms.saturating_add(max_skew)
        {
            return Err(AuthorityApiError::clock_skew_too_large(
                format!(
                    "block physical_ms {} exceeds server_time_ms {now_ms} + max_clock_skew_ms {max_skew}",
                    hlc.physical_ms()
                ),
                max_skew,
                now_ms,
            ));
        }
        Ok(())
    }

    fn intern_collection(&mut self, name: &str) -> CollectionId {
        if let Some(&id) = self.collection_ids.get(name) {
            return id;
        }
        let id = CollectionId(self.next_collection_id);
        self.next_collection_id = self
            .next_collection_id
            .checked_add(1)
            .expect("collection id overflow");
        self.collection_ids.insert(name.to_owned(), id);
        id
    }

    fn intern_scope(&mut self, scope: &str) -> ScopeId {
        if let Some(&id) = self.scope_ids.get(scope) {
            return id;
        }
        let id = ScopeId(self.next_scope_id);
        self.next_scope_id = self
            .next_scope_id
            .checked_add(1)
            .expect("scope id overflow");
        self.scope_ids.insert(scope.to_owned(), id);
        id
    }

    fn existing_content_sha256(&self, cid: &Cid) -> Option<[u8; 32]> {
        if let Some(&seq) = self.cid_to_seq.get(cid) {
            return self.causal_log.get(&seq).map(|b| b.content_sha256);
        }
        self.staging.get(cid).map(|s| s.block.content_sha256)
    }

    pub(crate) fn sequenced_block_parts(&self, seq: u64) -> Option<SequencedBlockParts<'_>> {
        self.causal_log.get(&seq).map(|b| SequencedBlockParts {
            meta: &b.meta,
            block_nonce: b.block_nonce,
            ciphertexts: b.ciphertexts.as_slice(),
        })
    }

    pub(crate) fn sequenced_seqs_up_to(&self, cut_seq: u64) -> Vec<u64> {
        self.causal_log
            .range((Bound::Unbounded, Bound::Included(cut_seq)))
            .map(|(&seq, _)| seq)
            .collect()
    }

    pub(crate) fn frontier_and_cut_hlc_at_seq(&self, cut_seq: u64) -> (Vec<Cid>, Hlc) {
        if cut_seq == 0 {
            return (Vec::new(), self.horizon_hlc);
        }
        let mut candidates: BTreeSet<Cid> = self.compacted_frontier.clone();
        let mut superseded: HashSet<Cid> = HashSet::new();
        let mut tip_hlcs: HashMap<Cid, Hlc> = HashMap::new();

        for stored in self.causal_log.range(..=cut_seq).map(|(_, s)| s) {
            candidates.insert(stored.meta.cid);
            tip_hlcs.insert(stored.meta.cid, stored.meta.hlc_ts);
            for &parent_cid in &stored.meta.parents {
                superseded.insert(parent_cid);
            }
        }

        let frontier: Vec<Cid> = candidates
            .into_iter()
            .filter(|cid| !superseded.contains(cid))
            .collect();
        let mut cut_hlc = self.horizon_hlc;
        for &cid in &frontier {
            if let Some(&hlc) = tip_hlcs.get(&cid).or_else(|| self.known_hlcs.get(&cid)) {
                cut_hlc = cut_hlc.max(hlc);
            }
        }
        (frontier, cut_hlc)
    }

    pub(crate) fn in_scope_cids_up_to(&self, cut_seq: u64, filter: &SyncFilter) -> Vec<Cid> {
        let mut cids: Vec<Cid> = self
            .causal_log
            .range(..=cut_seq)
            .filter(|(_, stored)| stored.matches_filter(filter))
            .map(|(_, stored)| stored.meta.cid)
            .collect();
        cids.sort_unstable();
        cids.dedup();
        cids
    }

    pub(crate) fn snapshot_cut_block_targets(&self, cut_seq: u64) -> Vec<CutBlockTarget> {
        self.causal_log
            .range(..=cut_seq)
            .map(|(_, stored)| {
                let mut targets: Vec<(String, Option<String>)> = stored
                    .meta
                    .docs
                    .iter()
                    .map(|doc| (doc.collection.clone(), doc.scope.clone()))
                    .collect();
                targets.sort_unstable();
                targets.dedup();
                CutBlockTarget {
                    cid: stored.meta.cid,
                    targets,
                }
            })
            .collect()
    }

    pub(crate) fn validate_filter_against_collections(
        &self,
        filter: &SyncFilter,
    ) -> Result<(), AuthorityApiError> {
        if let SyncFilter::Partial(filters) = filter {
            for col_filter in filters {
                if col_filter.scopes.is_some()
                    && let Some(&col_id) = self.collection_ids.get(&col_filter.collection)
                    && self.collection_scoped.get(&col_id) == Some(&false)
                {
                    return Err(AuthorityApiError::invalid_request(format!(
                        "CollectionFilter for unscoped Collection '{}' cannot specify scopes",
                        col_filter.collection
                    )));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn collection_is_scoped(&self, collection: &str) -> Option<bool> {
        let &col_id = self.collection_ids.get(collection)?;
        self.collection_scoped.get(&col_id).copied()
    }

    pub(crate) fn doc_scope_matches(
        &self,
        collection: &str,
        doc_id: &str,
        scope: Option<&str>,
    ) -> Option<bool> {
        let &col_id = self.collection_ids.get(collection)?;
        let existing = self.doc_scopes.get(&(col_id, doc_id.to_owned()))?;
        Some(match (existing, scope) {
            (None, None) => true,
            (Some(existing_id), Some(s)) => self.scope_ids.get(s) == Some(existing_id),
            _ => false,
        })
    }

    pub(crate) fn cached_horizon_frontier(&self) -> Vec<Cid> {
        if self.horizon_hlc == Hlc::ZERO {
            Vec::new()
        } else {
            self.compacted_frontier.iter().copied().collect()
        }
    }

    /// Validates an atomic batch of [`EncryptedRelayBlock`]s strictly from plaintext metadata,
    /// stages blocks missing causal ancestors, and drains causally ready blocks in ascending
    /// `(hlc_ts, cid)` order into monotonic `causal_seq` numbers.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] atomically without mutating router state on:
    /// - `invalid_request` (400): empty batch, bad metadata/CID, wrong ciphertext count, empty
    ///   ciphertext, or reserved `u64::MAX` HLC.
    /// - `clock_skew_too_large` (400): `hlc_ts` exceeds `now_ms + max_clock_skew_ms`.
    /// - `causal_violation` (400): non-root `Hlc::ZERO`, self-parent, cycle, or
    ///   `parent.hlc_ts >= child.hlc_ts` (including against staged waiters).
    /// - `stale_write_rejected` (409): `hlc_ts <= horizon_hlc`.
    /// - `cid_conflict` (409): duplicate CID with differing metadata, nonce, or ciphertexts.
    /// - `scope_conflict` (409): mixed scoped/unscoped collection or immutable scope mutation.
    /// - `payload_too_large` (413): batch count/byte cap or total storage cap exceeded.
    pub fn push_encrypted_blocks(
        &mut self,
        req: &RelayPushRequest,
    ) -> Result<RelayPushResponse, AuthorityApiError> {
        let (resp, _sequenced) = self.push_encrypted_blocks_with_sequenced(req)?;
        Ok(resp)
    }

    pub(crate) fn push_encrypted_blocks_with_sequenced(
        &mut self,
        req: &RelayPushRequest,
    ) -> Result<(RelayPushResponse, Vec<u64>), AuthorityApiError> {
        if req.blocks.is_empty() {
            return Err(AuthorityApiError::invalid_request(
                "encrypted relay push batch must contain at least one block",
            ));
        }
        if req.blocks.len() > self.max_batch_blocks {
            return Err(AuthorityApiError::payload_too_large(format!(
                "batch block count {} exceeds limit {}",
                req.blocks.len(),
                self.max_batch_blocks
            )));
        }

        let batch_bytes: usize = req
            .blocks
            .iter()
            .flat_map(|b| &b.ciphertexts)
            .map(Vec::len)
            .sum();
        if batch_bytes > self.max_batch_bytes {
            return Err(AuthorityApiError::payload_too_large(format!(
                "batch ciphertext size {batch_bytes} bytes exceeds limit {} bytes",
                self.max_batch_bytes
            )));
        }

        struct ValidatedBlock<'a> {
            block: &'a EncryptedRelayBlock,
            content_sha256: [u8; 32],
            leaf_hashes: Vec<[u8; 32]>,
        }

        let now_ms = self.clock.now_ms();
        let mut stale_cids: Vec<Cid> = Vec::new();
        let mut conflicting_cids: Vec<Cid> = Vec::new();
        let mut batch_seen: HashMap<Cid, [u8; 32]> = HashMap::with_capacity(req.blocks.len());
        let mut unique_new: Vec<ValidatedBlock<'_>> = Vec::with_capacity(req.blocks.len());
        let mut duplicate_count = 0u64;

        for block in &req.blocks {
            block.meta.verify_full().map_err(|e| {
                AuthorityApiError::invalid_request(format!(
                    "EventBlock {} failed metadata/CID verification: {e}",
                    block.meta.cid
                ))
            })?;
            if block.meta.hlc_ts.physical_ms() == u64::MAX {
                return Err(AuthorityApiError::invalid_request(
                    "HLC physical_ms u64::MAX is reserved",
                ));
            }
            self.check_clock_skew(block.meta.hlc_ts, now_ms)?;

            let non_delete_count = block
                .meta
                .docs
                .iter()
                .filter(|d| !matches!(d.op_kind, DocOpKindMeta::DeleteDoc))
                .count();
            if block.ciphertexts.len() != non_delete_count {
                return Err(AuthorityApiError::invalid_request(format!(
                    "EventBlock {} expected {non_delete_count} ciphertexts, got {}",
                    block.meta.cid,
                    block.ciphertexts.len()
                )));
            }
            if block.ciphertexts.iter().any(Vec::is_empty) {
                return Err(AuthorityApiError::invalid_request(format!(
                    "EventBlock {} contains an empty ciphertext",
                    block.meta.cid
                )));
            }

            if !block.meta.parents.is_empty() && block.meta.hlc_ts == Hlc::ZERO {
                return Err(AuthorityApiError::causal_violation(format!(
                    "non-root EventBlock {} cannot have Hlc::ZERO",
                    block.meta.cid
                )));
            }
            if block.meta.hlc_ts <= self.horizon_hlc {
                stale_cids.push(block.meta.cid);
            }

            let content_sha256 = compute_content_sha256(block)?;
            if let Some(existing_sha) = self.existing_content_sha256(&block.meta.cid) {
                if existing_sha != content_sha256 {
                    conflicting_cids.push(block.meta.cid);
                } else {
                    duplicate_count += 1;
                }
                continue;
            }
            if let Some(&prev_sha) = batch_seen.get(&block.meta.cid) {
                if prev_sha != content_sha256 {
                    conflicting_cids.push(block.meta.cid);
                } else {
                    duplicate_count += 1;
                }
                continue;
            }
            batch_seen.insert(block.meta.cid, content_sha256);

            let mut leaf_hashes = Vec::with_capacity(block.meta.docs.len());
            for doc in &block.meta.docs {
                leaf_hashes.push(doc.compute_leaf_hash().map_err(|e| {
                    AuthorityApiError::invalid_request(format!(
                        "EventBlock {} doc leaf hash failed: {e}",
                        block.meta.cid
                    ))
                })?);
            }
            unique_new.push(ValidatedBlock {
                block,
                content_sha256,
                leaf_hashes,
            });
        }

        if !stale_cids.is_empty() {
            stale_cids.sort_unstable();
            stale_cids.dedup();
            return Err(AuthorityApiError::stale_write_rejected(
                "one or more EventBlocks are at or behind the Stability Horizon",
                self.horizon_hlc,
                Some(stale_cids),
            ));
        }
        if !conflicting_cids.is_empty() {
            conflicting_cids.sort_unstable();
            conflicting_cids.dedup();
            return Err(AuthorityApiError::cid_conflict(
                "cid already registered with differing metadata, nonce, or ciphertexts",
                conflicting_cids,
            ));
        }

        // Phase 1b: Causal DAG monotonicity gate (forbids cycles and HLC inversions atomically).
        let batch_hlcs: HashMap<Cid, Hlc> = unique_new
            .iter()
            .map(|v| (v.block.meta.cid, v.block.meta.hlc_ts))
            .collect();
        for v in &unique_new {
            let block = v.block;
            let cid = block.meta.cid;
            let hlc = block.meta.hlc_ts;
            for &parent_cid in &block.meta.parents {
                if parent_cid == cid {
                    return Err(AuthorityApiError::causal_violation(format!(
                        "EventBlock {cid} references itself as a parent"
                    )));
                }
                if let Some(&parent_hlc) = self
                    .known_hlcs
                    .get(&parent_cid)
                    .or_else(|| batch_hlcs.get(&parent_cid))
                    && parent_hlc >= hlc
                {
                    return Err(AuthorityApiError::causal_violation(format!(
                        "EventBlock {cid} (hlc {hlc:?}) must be strictly greater than parent {parent_cid} (hlc {parent_hlc:?})"
                    )));
                }
            }
            if let Some(waiting_children) = self.reverse_waiters.get(&cid) {
                for &child_cid in waiting_children {
                    if let Some(child_entry) = self.staging.get(&child_cid)
                        && hlc >= child_entry.block.meta.hlc_ts
                    {
                        return Err(AuthorityApiError::causal_violation(format!(
                            "parent EventBlock {cid} (hlc {hlc:?}) must be strictly less than staged child {child_cid} (hlc {:?})",
                            child_entry.block.meta.hlc_ts
                        )));
                    }
                }
            }
        }

        // Phase 1c: Collection scope presence and immutable per-Document scope checks.
        let mut batch_col_scoped: HashMap<&str, bool> = HashMap::new();
        let mut batch_doc_scopes: HashMap<(&str, &str), Option<&str>> = HashMap::new();
        for v in &unique_new {
            let block = v.block;
            for doc in &block.meta.docs {
                let col_name = doc.collection.as_str();
                let is_scoped = doc.scope.is_some();
                if let Some(&col_id) = self.collection_ids.get(col_name)
                    && let Some(&existing_scoped) = self.collection_scoped.get(&col_id)
                    && existing_scoped != is_scoped
                {
                    return Err(AuthorityApiError::scope_conflict(format!(
                        "Collection '{col_name}' scope presence mismatch: expected scoped={existing_scoped}, got scoped={is_scoped}"
                    )));
                }
                if let Some(&prev_scoped) = batch_col_scoped.get(col_name) {
                    if prev_scoped != is_scoped {
                        return Err(AuthorityApiError::scope_conflict(format!(
                            "Collection '{col_name}' has inconsistent scope presence within batch"
                        )));
                    }
                } else {
                    batch_col_scoped.insert(col_name, is_scoped);
                }

                let scope_str = doc.scope.as_deref();
                if let Some(&col_id) = self.collection_ids.get(col_name)
                    && let Some(existing_scope_id) =
                        self.doc_scopes.get(&(col_id, doc.doc_id.clone()))
                {
                    let existing_matches = match (existing_scope_id, scope_str) {
                        (None, None) => true,
                        (Some(existing_id), Some(s)) => self.scope_ids.get(s) == Some(existing_id),
                        _ => false,
                    };
                    if !existing_matches {
                        return Err(AuthorityApiError::scope_conflict(format!(
                            "Document '{col_name}:{}' immutable scope conflict",
                            doc.doc_id
                        )));
                    }
                }
                let doc_key = (col_name, doc.doc_id.as_str());
                if let Some(&prev_scope) = batch_doc_scopes.get(&doc_key) {
                    if prev_scope != scope_str {
                        return Err(AuthorityApiError::scope_conflict(format!(
                            "Document '{col_name}:{}' has conflicting scopes within batch",
                            doc.doc_id
                        )));
                    }
                } else {
                    batch_doc_scopes.insert(doc_key, scope_str);
                }
            }
        }

        // Phase 1d: Total retained ciphertext budget check.
        let new_bytes: usize = unique_new
            .iter()
            .flat_map(|v| &v.block.ciphertexts)
            .map(Vec::len)
            .sum();
        if self.total_bytes.saturating_add(new_bytes) > self.max_total_bytes {
            return Err(AuthorityApiError::payload_too_large(format!(
                "router storage would exceed limit of {} bytes",
                self.max_total_bytes
            )));
        }

        // Phase 2: Commit metadata, stage missing-parent blocks, and drain causally ready blocks.
        let mut ready_heap: BTreeSet<(Hlc, Cid)> = BTreeSet::new();
        let mut ready_blocks: HashMap<Cid, StoredEncryptedBlock> = HashMap::new();
        let mut pushed_cids: Vec<Cid> = Vec::with_capacity(unique_new.len());

        for v in unique_new {
            let ValidatedBlock {
                block,
                content_sha256,
                leaf_hashes,
            } = v;
            for doc in &block.meta.docs {
                let col_id = self.intern_collection(&doc.collection);
                let scope_id = doc.scope.as_deref().map(|s| self.intern_scope(s));
                self.collection_scoped.insert(col_id, scope_id.is_some());
                self.doc_scopes
                    .entry((col_id, doc.doc_id.clone()))
                    .or_insert(scope_id);
            }

            let stored = StoredEncryptedBlock {
                meta: block.meta.clone(),
                block_nonce: block.block_nonce,
                ciphertexts: block.ciphertexts.clone(),
                content_sha256,
                leaf_hashes,
            };
            let cid = stored.meta.cid;
            let hlc = stored.meta.hlc_ts;
            self.total_bytes = self.total_bytes.saturating_add(stored.ciphertext_bytes());
            self.known_hlcs.insert(cid, hlc);
            pushed_cids.push(cid);

            let mut missing = 0usize;
            for &parent_cid in &stored.meta.parents {
                if !self.cid_to_seq.contains_key(&parent_cid)
                    && !self.compacted_anchors.contains(&parent_cid)
                {
                    missing += 1;
                    self.reverse_waiters
                        .entry(parent_cid)
                        .or_default()
                        .push(cid);
                }
            }
            if missing == 0 {
                ready_heap.insert((hlc, cid));
                ready_blocks.insert(cid, stored);
            } else {
                self.staging.insert(
                    cid,
                    StagedEntry {
                        block: stored,
                        missing_parents: missing,
                    },
                );
            }
        }

        let mut accepted_count = 0u64;
        let mut sequenced_seqs = Vec::new();
        while let Some((_, cid)) = ready_heap.pop_first() {
            let Some(stored) = ready_blocks.remove(&cid) else {
                continue;
            };
            self.latest_causal_seq += 1;
            let seq = self.latest_causal_seq;

            for doc in &stored.meta.docs {
                let col_id = self.intern_collection(&doc.collection);
                let scope_id = doc.scope.as_deref().map(|s| self.intern_scope(s));
                self.by_collection.entry(col_id).or_default().insert(seq);
                self.by_slice
                    .entry((col_id, scope_id))
                    .or_default()
                    .insert(seq);
            }

            self.cid_to_seq.insert(cid, seq);
            self.causal_log.insert(seq, stored);
            sequenced_seqs.push(seq);
            accepted_count += 1;

            if let Some(waiters) = self.reverse_waiters.remove(&cid) {
                for child_cid in waiters {
                    let mut became_ready = false;
                    if let Some(entry) = self.staging.get_mut(&child_cid) {
                        entry.missing_parents = entry.missing_parents.saturating_sub(1);
                        if entry.missing_parents == 0 {
                            became_ready = true;
                        }
                    }
                    if became_ready && let Some(entry) = self.staging.remove(&child_cid) {
                        ready_heap.insert((entry.block.meta.hlc_ts, child_cid));
                        ready_blocks.insert(child_cid, entry.block);
                    }
                }
            }
        }

        let staged_count = pushed_cids
            .iter()
            .filter(|cid| self.staging.contains_key(cid))
            .count() as u64;

        Ok((
            RelayPushResponse {
                accepted_count,
                duplicate_count,
                staged_count,
                latest_causal_seq: self.latest_causal_seq,
                horizon_hlc: self.horizon_hlc,
            },
            sequenced_seqs,
        ))
    }

    /// Pulls up to `req.limit` matching (optionally sliced) [`SlicedRelayBlock`]s with
    /// `causal_seq > req.after_seq`, using `O(k log N)` k-way merge over `by_collection` /
    /// `by_slice` indexes and memoized `projected_parents` traversal.
    ///
    /// Even when zero blocks match the requested filter in the scanned window, `next_seq` advances
    /// to `latest_causal_seq` so partial nodes advance `pulled_seq` for Stage-2 horizon consensus.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, 400) if `limit == 0`,
    /// `after_seq > latest_causal_seq`, `filter` is invalid, or `filter` specifies
    /// `scopes: Some(_)` for a known unscoped **Collection**.
    pub fn pull_encrypted_blocks(
        &self,
        req: &RelayPullRequest,
    ) -> Result<RelayPullResponse, AuthorityApiError> {
        if req.limit == 0 {
            return Err(AuthorityApiError::invalid_request(
                "relay pull limit must be >= 1",
            ));
        }
        if req.after_seq > self.latest_causal_seq {
            return Err(AuthorityApiError::invalid_request(format!(
                "after_seq {} exceeds latest_causal_seq {}",
                req.after_seq, self.latest_causal_seq
            )));
        }
        req.filter.validate().map_err(|e| {
            AuthorityApiError::invalid_request(format!("invalid SyncFilter in pull request: {e}"))
        })?;

        self.validate_filter_against_collections(&req.filter)?;

        let cap = req.limit.min(MAX_PULL_LIMIT) as usize;
        let mut matched_seqs = self.collect_matching_seqs(req.after_seq, &req.filter, cap + 1);
        let has_more = matched_seqs.len() > cap;
        if has_more {
            matched_seqs.truncate(cap);
        }

        let next_seq = if has_more {
            *matched_seqs.last().unwrap_or(&req.after_seq)
        } else {
            self.latest_causal_seq.max(req.after_seq)
        };

        let mut memo: HashMap<Cid, (Vec<Cid>, Vec<Cid>)> = HashMap::new();
        let mut blocks = Vec::with_capacity(matched_seqs.len());
        for seq in matched_seqs {
            let stored = &self.causal_log[&seq];
            let (projected_parents, compacted_anchors) =
                self.project_parents_with_memo(&stored.meta.parents, &req.filter, &mut memo, None);
            let sliced = self.slice_block_for_filter(
                seq,
                stored,
                &req.filter,
                projected_parents,
                compacted_anchors,
            )?;
            blocks.push(sliced);
        }

        Ok(RelayPullResponse {
            blocks,
            next_seq,
            latest_causal_seq: self.latest_causal_seq,
            max_pruned_seq: self.max_pruned_seq,
            has_more,
        })
    }

    fn collect_matching_seqs(
        &self,
        after_seq: u64,
        filter: &SyncFilter,
        take_count: usize,
    ) -> Vec<u64> {
        let range_bound = (Bound::Excluded(after_seq), Bound::Unbounded);
        match filter {
            SyncFilter::Full => self
                .causal_log
                .range(range_bound)
                .take(take_count)
                .map(|(&seq, _)| seq)
                .collect(),
            SyncFilter::Partial(filters) => {
                let mut iterators = Vec::new();
                for col_filter in filters {
                    let Some(&col_id) = self.collection_ids.get(&col_filter.collection) else {
                        continue;
                    };
                    match &col_filter.scopes {
                        None => {
                            if let Some(set) = self.by_collection.get(&col_id) {
                                iterators.push(set.range(range_bound).copied());
                            }
                        }
                        Some(scopes) => {
                            for scope in scopes {
                                let Some(&scope_id) = self.scope_ids.get(scope) else {
                                    continue;
                                };
                                if let Some(set) = self.by_slice.get(&(col_id, Some(scope_id))) {
                                    iterators.push(set.range(range_bound).copied());
                                }
                            }
                        }
                    }
                }

                let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::new();
                for (idx, iter) in iterators.iter_mut().enumerate() {
                    if let Some(seq) = iter.next() {
                        heap.push(Reverse((seq, idx)));
                    }
                }

                let mut out = Vec::with_capacity(take_count.min(64));
                while out.len() < take_count
                    && let Some(Reverse((seq, idx))) = heap.pop()
                {
                    if out.last() != Some(&seq) {
                        out.push(seq);
                    }
                    if let Some(next_seq) = iterators[idx].next() {
                        heap.push(Reverse((next_seq, idx)));
                    }
                }
                out
            }
        }
    }

    fn project_parents_with_memo(
        &self,
        parents: &[Cid],
        filter: &SyncFilter,
        memo: &mut HashMap<Cid, (Vec<Cid>, Vec<Cid>)>,
        mut visit_counter: Option<&mut usize>,
    ) -> (Vec<Cid>, Vec<Cid>) {
        if filter.is_full() {
            let mut sorted = parents.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            let anchors = sorted
                .iter()
                .copied()
                .filter(|cid| self.compacted_anchors.contains(cid))
                .collect();
            return (sorted, anchors);
        }

        let mut stack: Vec<(Cid, bool)> = Vec::new();
        for &p in parents {
            if !memo.contains_key(&p) {
                stack.push((p, false));
            }
        }

        while let Some((cid, expanded)) = stack.pop() {
            if memo.contains_key(&cid) {
                continue;
            }
            if expanded {
                let Some(&seq) = self.cid_to_seq.get(&cid) else {
                    if self.compacted_anchors.contains(&cid) {
                        memo.insert(cid, (vec![cid], vec![cid]));
                    } else {
                        memo.insert(cid, (Vec::new(), Vec::new()));
                    }
                    continue;
                };
                let stored = &self.causal_log[&seq];
                let mut proj = Vec::new();
                let mut anchors = Vec::new();
                for &parent_cid in &stored.meta.parents {
                    if let Some((p_proj, p_anchors)) = memo.get(&parent_cid) {
                        proj.extend_from_slice(p_proj);
                        anchors.extend_from_slice(p_anchors);
                    }
                }
                proj.sort_unstable();
                proj.dedup();
                anchors.sort_unstable();
                anchors.dedup();
                memo.insert(cid, (proj, anchors));
                continue;
            }

            if let Some(counter) = visit_counter.as_deref_mut() {
                *counter += 1;
            }

            let Some(&seq) = self.cid_to_seq.get(&cid) else {
                if self.compacted_anchors.contains(&cid) {
                    memo.insert(cid, (vec![cid], vec![cid]));
                } else {
                    memo.insert(cid, (Vec::new(), Vec::new()));
                }
                continue;
            };

            let stored = &self.causal_log[&seq];
            if stored.matches_filter(filter) {
                let anchors = if self.compacted_anchors.contains(&cid) {
                    vec![cid]
                } else {
                    Vec::new()
                };
                memo.insert(cid, (vec![cid], anchors));
                continue;
            }

            stack.push((cid, true));
            for &parent_cid in &stored.meta.parents {
                if !memo.contains_key(&parent_cid) {
                    stack.push((parent_cid, false));
                }
            }
        }

        let mut proj = Vec::new();
        let mut anchors = Vec::new();
        for &p in parents {
            if let Some((p_proj, p_anchors)) = memo.get(&p) {
                proj.extend_from_slice(p_proj);
                anchors.extend_from_slice(p_anchors);
            }
        }
        proj.sort_unstable();
        proj.dedup();
        anchors.sort_unstable();
        anchors.dedup();
        (proj, anchors)
    }

    fn slice_block_for_filter(
        &self,
        causal_seq: u64,
        stored: &StoredEncryptedBlock,
        filter: &SyncFilter,
        projected_parents: Vec<Cid>,
        compacted_anchors: Vec<Cid>,
    ) -> Result<SlicedRelayBlock, AuthorityApiError> {
        if filter.is_full() {
            return Ok(SlicedRelayBlock {
                causal_seq,
                meta: stored.meta.clone(),
                block_nonce: stored.block_nonce,
                ciphertexts: stored.ciphertexts.clone(),
                merkle_proof: None,
                projected_parents,
                compacted_anchors,
            });
        }

        let mut selected_indices = Vec::new();
        let mut selected_docs = Vec::new();
        let mut selected_ciphertexts = Vec::new();
        let mut ct_cursor = 0usize;

        for (idx, doc) in stored.meta.docs.iter().enumerate() {
            let has_ct = !matches!(doc.op_kind, DocOpKindMeta::DeleteDoc);
            let matched = filter.matches(&doc.collection, doc.scope.as_deref());
            if matched {
                let idx_u32 = u32::try_from(idx).map_err(|_| {
                    AuthorityApiError::invalid_request("doc index exceeds u32::MAX")
                })?;
                selected_indices.push(idx_u32);
                selected_docs.push(doc.clone());
                if has_ct {
                    selected_ciphertexts.push(stored.ciphertexts[ct_cursor].clone());
                }
            }
            if has_ct {
                ct_cursor += 1;
            }
        }

        if selected_docs.len() == stored.meta.docs.len() {
            return Ok(SlicedRelayBlock {
                causal_seq,
                meta: stored.meta.clone(),
                block_nonce: stored.block_nonce,
                ciphertexts: stored.ciphertexts.clone(),
                merkle_proof: None,
                projected_parents,
                compacted_anchors,
            });
        }

        let merkle_proof = build_docs_merkle_proof(&stored.leaf_hashes, &selected_indices)
            .map_err(|e| {
                AuthorityApiError::invalid_request(format!(
                    "failed to build Merkle proof for EventBlock {}: {e}",
                    stored.meta.cid
                ))
            })?;
        Ok(SlicedRelayBlock {
            causal_seq,
            meta: EventBlockMeta {
                cid: stored.meta.cid,
                hlc_ts: stored.meta.hlc_ts,
                node_id: stored.meta.node_id,
                parents: stored.meta.parents.clone(),
                doc_count: stored.meta.doc_count,
                docs: selected_docs,
            },
            block_nonce: stored.block_nonce,
            ciphertexts: selected_ciphertexts,
            merkle_proof: Some(merkle_proof),
            projected_parents,
            compacted_anchors,
        })
    }

    /// Computes the sorted global maximal **EventBlock** **Cid**s at or below `horizon_hlc`.
    #[must_use]
    pub fn horizon_frontier(&self, horizon_hlc: Hlc) -> Vec<Cid> {
        if horizon_hlc == Hlc::ZERO {
            return Vec::new();
        }
        let mut candidates: BTreeSet<Cid> = self.compacted_frontier.clone();
        let mut superseded: HashSet<Cid> = HashSet::new();

        for stored in self.causal_log.values() {
            if stored.meta.hlc_ts <= horizon_hlc {
                candidates.insert(stored.meta.cid);
                for &parent_cid in &stored.meta.parents {
                    superseded.insert(parent_cid);
                }
            }
        }

        candidates
            .into_iter()
            .filter(|cid| !superseded.contains(cid))
            .collect()
    }

    /// Prunes `causal_log` entries and slice-index postings with `hlc_ts <= horizon_hlc`,
    /// updates `max_pruned_seq`, records `horizon_frontier` and retained boundary anchors, and
    /// advances `self.horizon_hlc`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, 400) if `horizon_hlc < self.horizon_hlc`
    /// or `horizon_hlc.physical_ms() == u64::MAX`.
    pub fn prune_up_to_horizon(
        &mut self,
        horizon_hlc: Hlc,
    ) -> Result<HorizonPruneSummary, AuthorityApiError> {
        if horizon_hlc.physical_ms() == u64::MAX {
            return Err(AuthorityApiError::invalid_request(
                "horizon_hlc physical_ms u64::MAX is reserved",
            ));
        }
        if horizon_hlc < self.horizon_hlc {
            return Err(AuthorityApiError::invalid_request(format!(
                "horizon_hlc {horizon_hlc:?} cannot move backward below {:?}",
                self.horizon_hlc
            )));
        }
        if horizon_hlc == Hlc::ZERO {
            return Ok(HorizonPruneSummary {
                horizon_hlc,
                horizon_frontier: Vec::new(),
                boundary_anchors: self.compacted_anchors(),
                pruned_cids: Vec::new(),
                max_pruned_seq: self.max_pruned_seq,
            });
        }

        let horizon_frontier = self.horizon_frontier(horizon_hlc);
        let pruned_seqs: Vec<u64> = self
            .causal_log
            .iter()
            .filter(|(_, b)| b.meta.hlc_ts <= horizon_hlc)
            .map(|(&seq, _)| seq)
            .collect();
        let pruned_cid_set: HashSet<Cid> = pruned_seqs
            .iter()
            .map(|seq| self.causal_log[seq].meta.cid)
            .collect();

        let mut boundary_anchor_set: BTreeSet<Cid> = horizon_frontier.iter().copied().collect();
        for stored in self.causal_log.values() {
            if stored.meta.hlc_ts > horizon_hlc {
                for &parent_cid in &stored.meta.parents {
                    if pruned_cid_set.contains(&parent_cid)
                        || self.compacted_anchors.contains(&parent_cid)
                    {
                        boundary_anchor_set.insert(parent_cid);
                    }
                }
            }
        }
        for entry in self.staging.values() {
            if entry.block.meta.hlc_ts > horizon_hlc {
                for &parent_cid in &entry.block.meta.parents {
                    if pruned_cid_set.contains(&parent_cid)
                        || self.compacted_anchors.contains(&parent_cid)
                    {
                        boundary_anchor_set.insert(parent_cid);
                    }
                }
            }
        }

        let mut pruned_cids = Vec::with_capacity(pruned_seqs.len());
        for seq in pruned_seqs {
            if let Some(removed) = self.causal_log.remove(&seq) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.ciphertext_bytes());
                self.cid_to_seq.remove(&removed.meta.cid);
                self.max_pruned_seq = self.max_pruned_seq.max(seq);
                for doc in &removed.meta.docs {
                    if let Some(&col_id) = self.collection_ids.get(&doc.collection) {
                        if let Some(set) = self.by_collection.get_mut(&col_id) {
                            set.remove(&seq);
                            if set.is_empty() {
                                self.by_collection.remove(&col_id);
                            }
                        }
                        let scope_id = doc
                            .scope
                            .as_deref()
                            .and_then(|s| self.scope_ids.get(s).copied());
                        if let Some(set) = self.by_slice.get_mut(&(col_id, scope_id)) {
                            set.remove(&seq);
                            if set.is_empty() {
                                self.by_slice.remove(&(col_id, scope_id));
                            }
                        }
                    }
                }
                pruned_cids.push(removed.meta.cid);
            }
        }

        // Drop any stale staged entries at or below horizon and rebuild reverse_waiters cleanly.
        let stale_staged: Vec<Cid> = self
            .staging
            .iter()
            .filter(|(_, e)| e.block.meta.hlc_ts <= horizon_hlc)
            .map(|(&cid, _)| cid)
            .collect();
        if !stale_staged.is_empty() {
            for cid in stale_staged {
                if let Some(removed) = self.staging.remove(&cid) {
                    self.total_bytes = self
                        .total_bytes
                        .saturating_sub(removed.block.ciphertext_bytes());
                }
            }
            self.reverse_waiters.clear();
            let staged_parents: Vec<(Cid, Vec<Cid>)> = self
                .staging
                .iter()
                .map(|(&cid, entry)| (cid, entry.block.meta.parents.clone()))
                .collect();
            for (child_cid, parents) in staged_parents {
                for parent_cid in parents {
                    if !self.cid_to_seq.contains_key(&parent_cid)
                        && !self.compacted_anchors.contains(&parent_cid)
                        && !boundary_anchor_set.contains(&parent_cid)
                    {
                        self.reverse_waiters
                            .entry(parent_cid)
                            .or_default()
                            .push(child_cid);
                    }
                }
            }
        }

        self.compacted_frontier = horizon_frontier.iter().copied().collect();
        self.compacted_anchors.extend(&boundary_anchor_set);
        for &cid in &pruned_cids {
            if !self.compacted_anchors.contains(&cid) {
                self.known_hlcs.remove(&cid);
            }
        }
        self.horizon_hlc = horizon_hlc;

        Ok(HorizonPruneSummary {
            horizon_hlc,
            horizon_frontier,
            boundary_anchors: boundary_anchor_set.into_iter().collect(),
            pruned_cids,
            max_pruned_seq: self.max_pruned_seq,
        })
    }
}

fn compute_content_sha256(block: &EncryptedRelayBlock) -> Result<[u8; 32], AuthorityApiError> {
    let meta_bytes = encode_event_block_meta(&block.meta).map_err(|e| {
        AuthorityApiError::invalid_request(format!(
            "EventBlock {} metadata encoding failed: {e}",
            block.meta.cid
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(b"loam:relaycontent:v1:");
    hasher.update((meta_bytes.len() as u64).to_be_bytes());
    hasher.update(&meta_bytes);
    hasher.update(block.block_nonce);
    hasher.update((block.ciphertexts.len() as u64).to_be_bytes());
    for ct in &block.ciphertexts {
        hasher.update((ct.len() as u64).to_be_bytes());
        hasher.update(ct);
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;

    use loam_core::{
        Cid, CollectionFilter, CoreError, DocOp, EncryptedRelayBlock, EncryptionContext,
        EventBlock, Hlc, Id, ManualClock, MapKey, NodeId, PayloadCipher, RelayPushRequest,
        SyncFilter, Value,
    };
    use sha2::{Digest, Sha256};

    use super::CausalRouter;

    struct UnitCipher;

    impl PayloadCipher for UnitCipher {
        fn encrypt_doc(
            &self,
            ctx: &EncryptionContext<'_>,
            plaintext: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            let mut key_stream = Sha256::new();
            key_stream.update(ctx.block_nonce);
            key_stream.update(ctx.doc_index.to_be_bytes());
            key_stream.update(aad);
            let mask: [u8; 32] = key_stream.finalize().into();
            Ok(plaintext
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ mask[i % 32])
                .collect())
        }

        fn decrypt_doc(
            &self,
            ctx: &EncryptionContext<'_>,
            ciphertext: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            self.encrypt_doc(ctx, ciphertext, aad)
        }

        fn hash_map_path(
            &self,
            collection: &str,
            scope: Option<&str>,
            doc_id: &str,
            field_name: &str,
            path: &[&MapKey],
        ) -> Result<[u8; 16], CoreError> {
            let mut hasher = Sha256::new();
            hasher.update(collection.as_bytes());
            hasher.update(scope.unwrap_or("").as_bytes());
            hasher.update(doc_id.as_bytes());
            hasher.update(field_name.as_bytes());
            for seg in path {
                hasher.update(format!("{seg:?}").as_bytes());
            }
            let digest: [u8; 32] = hasher.finalize().into();
            let mut out = [0u8; 16];
            out.copy_from_slice(&digest[..16]);
            Ok(out)
        }
    }

    fn make_enc(
        parents: Vec<Cid>,
        doc_id: &str,
        scope: &str,
        hlc_ms: u64,
        nonce_byte: u8,
    ) -> EncryptedRelayBlock {
        let id = Id::raw("tasks", doc_id);
        let block = EventBlock::new_scoped(
            parents,
            BTreeMap::from([(
                id.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text(scope.to_string())),
                    ("title".to_string(), Value::Text(doc_id.to_string())),
                ])),
            )]),
            BTreeMap::from([(id, scope.to_string())]),
            Hlc::new(hlc_ms, 0),
            NodeId([0x01; 32]),
        )
        .expect("event block");
        EncryptedRelayBlock::from_event_block(&block, [nonce_byte; 16], &UnitCipher)
            .expect("encrypted block")
    }

    fn push_one(router: &mut CausalRouter, block: EncryptedRelayBlock) {
        router
            .push_encrypted_blocks(&RelayPushRequest {
                node_id: NodeId([0x01; 32]),
                blocks: vec![block],
            })
            .expect("push ok");
    }

    #[test]
    fn diamond_merge_projection_deduplicates_and_sorts_and_tags_compacted_anchors() {
        let mut router = CausalRouter::new(None, Arc::new(ManualClock::new(10_000)));
        let e1 = make_enc(vec![], "t1", "proj:A", 100, 1);
        let e5 = make_enc(vec![], "t5", "proj:A", 110, 2);
        let e2 = make_enc(vec![e1.meta.cid, e5.meta.cid], "t2", "proj:B", 200, 3);
        let e3 = make_enc(vec![e2.meta.cid], "t3", "proj:A", 300, 4);

        for b in [e1.clone(), e5.clone(), e2.clone(), e3.clone()] {
            push_one(&mut router, b);
        }

        let filter = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("filter"),
        ])
        .expect("sync filter");

        let mut expected = vec![e1.meta.cid, e5.meta.cid];
        expected.sort_unstable();

        let mut memo = HashMap::new();
        let (proj, anchors) =
            router.project_parents_with_memo(&e3.meta.parents, &filter, &mut memo, None);
        assert_eq!(proj, expected);
        assert!(anchors.is_empty());

        // Prune through 250 so E1 and E5 become compacted boundary anchors.
        router.prune_up_to_horizon(Hlc::new(250, 0)).expect("prune");
        let mut memo2 = HashMap::new();
        let (proj2, anchors2) =
            router.project_parents_with_memo(&e3.meta.parents, &filter, &mut memo2, None);
        assert_eq!(proj2, vec![e2.meta.cid]);
        assert_eq!(anchors2, vec![e2.meta.cid]);
    }

    #[test]
    fn memoized_projection_avoids_exponential_traversal_on_dense_out_of_scope_dag() {
        let mut router = CausalRouter::new(None, Arc::new(ManualClock::new(100_000)));
        let root_a = make_enc(vec![], "root", "proj:A", 10, 1);
        push_one(&mut router, root_a.clone());

        // Construct a 40-layer diamond DAG of out-of-scope proj:B blocks (2^40 paths to root_a).
        let mut prev_layer = vec![root_a.meta.cid];
        let mut hlc = 20u64;
        for layer in 0..40u64 {
            let left = make_enc(
                prev_layer.clone(),
                &format!("l{layer}"),
                "proj:B",
                hlc,
                (layer as u8).wrapping_mul(2).wrapping_add(2),
            );
            let right = make_enc(
                prev_layer.clone(),
                &format!("r{layer}"),
                "proj:B",
                hlc + 1,
                (layer as u8).wrapping_mul(2).wrapping_add(3),
            );
            hlc += 2;
            push_one(&mut router, left.clone());
            push_one(&mut router, right.clone());
            prev_layer = vec![left.meta.cid, right.meta.cid];
        }

        let tip = make_enc(prev_layer, "tip", "proj:A", hlc + 10, 0xFF);
        push_one(&mut router, tip.clone());

        let filter = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("filter"),
        ])
        .expect("sync filter");

        let mut memo = HashMap::new();
        let mut visits = 0usize;
        let (proj, _) = router.project_parents_with_memo(
            &tip.meta.parents,
            &filter,
            &mut memo,
            Some(&mut visits),
        );
        assert_eq!(proj, vec![root_a.meta.cid]);
        assert!(
            visits <= 125,
            "expected linear memoized visits (<= 125), got {visits}"
        );
    }

    #[test]
    fn cycles_and_hlc_monotonicity_violations_reject_batch_atomically() {
        let mut router = CausalRouter::new(None, Arc::new(ManualClock::new(10_000)));
        let node = NodeId([0x01; 32]);

        // Non-root Hlc::ZERO.
        let fake_parent = Cid([0xAA; 32]);
        let zero_child = make_enc(vec![fake_parent], "z", "proj:A", 0, 1);
        let err = router
            .push_encrypted_blocks(&RelayPushRequest {
                node_id: node,
                blocks: vec![zero_child],
            })
            .expect_err("non-root Hlc::ZERO must fail");
        assert_eq!(err.error.code, "causal_violation");
        assert_eq!(err.http_status(), 400);
        assert_eq!(router.latest_causal_seq(), 0);

        // Self-parent.
        let self_id = Id::raw("tasks", "self");
        let self_block = EventBlock::new_scoped(
            vec![],
            BTreeMap::from([(
                self_id.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:A".to_string())),
                    ("title".to_string(), Value::Text("s".to_string())),
                ])),
            )]),
            BTreeMap::from([(self_id, "proj:A".to_string())]),
            Hlc::new(100, 0),
            node,
        )
        .expect("base");
        let mut self_meta = self_block.to_meta(Some(&UnitCipher)).expect("meta");
        self_meta.parents = vec![self_block.cid];
        // Recompute valid cid over self-parented metadata is a fixed-point impossibility; use fake cid
        // check via equal-HLC parent->child and staged cycle tests instead, plus verify invalid cid
        // is rejected atomically.
        assert!(
            router
                .push_encrypted_blocks(&RelayPushRequest {
                    node_id: node,
                    blocks: vec![EncryptedRelayBlock {
                        meta: self_meta,
                        block_nonce: [9; 16],
                        ciphertexts: vec![vec![1]],
                    }],
                })
                .is_err()
        );

        // Equal / reversed HLC between parent and child in same batch.
        let p = make_enc(vec![], "p", "proj:A", 200, 2);
        let c_eq = make_enc(vec![p.meta.cid], "ceq", "proj:A", 200, 3);
        let c_rev = make_enc(vec![p.meta.cid], "crev", "proj:A", 199, 4);
        for bad in [c_eq, c_rev] {
            let err = router
                .push_encrypted_blocks(&RelayPushRequest {
                    node_id: node,
                    blocks: vec![p.clone(), bad],
                })
                .expect_err("must reject non-strict HLC edge");
            assert_eq!(err.error.code, "causal_violation");
            assert_eq!(router.latest_causal_seq(), 0);
            assert_eq!(router.staged_count(), 0);
        }

        // Staged child rejects late-arriving parent with hlc >= child.hlc.
        let missing = make_enc(vec![], "m", "proj:A", 300, 5);
        let staged_child = make_enc(vec![missing.meta.cid], "sc", "proj:A", 250, 6);
        push_one(&mut router, staged_child);
        assert_eq!(router.staged_count(), 1);
        let err = router
            .push_encrypted_blocks(&RelayPushRequest {
                node_id: node,
                blocks: vec![missing],
            })
            .expect_err("late parent with hlc >= staged child must fail");
        assert_eq!(err.error.code, "causal_violation");
        assert_eq!(router.latest_causal_seq(), 0);
        assert_eq!(router.staged_count(), 1);
    }

    #[test]
    fn horizon_frontier_emits_exact_sorted_global_maximal_cids_across_branches_and_pruning() {
        let mut router = CausalRouter::new(None, Arc::new(ManualClock::new(10_000)));
        assert!(router.horizon_frontier(Hlc::ZERO).is_empty());

        let b1 = make_enc(vec![], "b1", "proj:A", 100, 1);
        let b2 = make_enc(vec![b1.meta.cid], "b2", "proj:A", 200, 2);
        let b3 = make_enc(vec![], "b3", "proj:B", 180, 3);
        let b4 = make_enc(vec![b2.meta.cid], "b4", "proj:A", 350, 4);

        for b in [b1, b2.clone(), b3.clone(), b4] {
            push_one(&mut router, b);
        }

        let mut expected = vec![b2.meta.cid, b3.meta.cid];
        expected.sort_unstable();
        assert_eq!(router.horizon_frontier(Hlc::new(200, 0)), expected);

        let summary = router
            .prune_up_to_horizon(Hlc::new(200, 0))
            .expect("prune 200");
        assert_eq!(summary.horizon_frontier, expected);
        assert_eq!(summary.pruned_cids.len(), 3);
        assert_eq!(summary.max_pruned_seq, 3);
        assert_eq!(router.horizon_frontier(Hlc::new(200, 0)), expected);
    }
}
