use loam_authority::Authority;
use loam_core::{
    AuthorityRecord, AuthorityStatusResponse, BootstrapRequest, BootstrapResponse,
    CompactedDocCheckpointResponse, ConsensusAckResponse, ConsensusKvPutRequest, Hlc, HorizonState,
    Id, JoinNodeResponse, RelayPullRequest, RelayPullResponse, SyncFilter,
};

use super::{FastForwardReport, LoamAuthority};
use crate::error::LoamError;
use crate::sync::IngestReport;

/// Default page size used for bound `pull`, `cold_start`, `fast_forward`, and
/// `expand_filter_from_authority` requests.
pub const DEFAULT_AUTHORITY_PAGE_LIMIT: u32 = 256;

/// Default maximum number of **EventBlock**s sent per bound `push` batch.
pub const DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS: usize = 256;

/// Default target ciphertext byte cap per bound `push` batch (8 MiB).
pub const DEFAULT_AUTHORITY_PUSH_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Summary returned by [`LoamAuthority::push`].
///
/// # Examples
///
/// ```
/// use loam_db::AuthorityPushReport;
///
/// let report = AuthorityPushReport::default();
/// assert_eq!(report.blocks_pushed, 0);
/// assert_eq!(report.latest_causal_seq, None);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthorityPushReport {
    /// Total locally originated **EventBlock**s uploaded across all batches.
    pub blocks_pushed: usize,
    /// Number of newly sequenced blocks reported by the **Authority**.
    pub accepted_count: u64,
    /// Number of blocks already known to the **Authority** with matching digests.
    pub duplicate_count: u64,
    /// Number of blocks staged on the **Authority** waiting on missing causal parents.
    pub staged_count: u64,
    /// Final `latest_causal_seq` returned by the **Authority** (`None` when nothing was pushed).
    pub latest_causal_seq: Option<u64>,
}

/// Summary returned by [`LoamAuthority::sync`].
///
/// # Examples
///
/// ```
/// use loam_core::HorizonState;
/// use loam_db::{AuthorityPushReport, AuthoritySyncReport, IngestReport};
///
/// let report = AuthoritySyncReport {
///     push: AuthorityPushReport::default(),
///     pull: IngestReport::default(),
///     kv_records_applied: 0,
///     horizon: HorizonState::default(),
/// };
/// assert_eq!(report.kv_records_applied, 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritySyncReport {
    /// Upload statistics from the push phase.
    pub push: AuthorityPushReport,
    /// Ingestion statistics from the pull phase.
    pub pull: IngestReport,
    /// Number of `_loam_authority` KV records returned and applied during `sync_kv`.
    pub kv_records_applied: usize,
    /// Latest two-stage **Stability Horizon** state returned by `ack`.
    pub horizon: HorizonState,
}

fn fetch_bootstrap_pages(
    auth: &dyn Authority,
    filter: &SyncFilter,
    limit: u32,
) -> Result<Vec<BootstrapResponse>, LoamError> {
    let mut pages = Vec::new();
    let mut cut_seq = None;
    let mut cursor = None;
    loop {
        let page = auth.bootstrap(&BootstrapRequest {
            filter: filter.clone(),
            cut_seq,
            cursor: cursor.clone(),
            limit,
        })?;
        if page.next_cursor.is_some() && page.next_cursor == cursor {
            return Err(LoamError::Authority(
                "bootstrap returned repeated next_cursor without progress".to_string(),
            ));
        }
        cut_seq = Some(page.cut_seq);
        cursor = page.next_cursor.clone();
        pages.push(page);
        if cursor.is_none() {
            break;
        }
    }
    Ok(pages)
}

impl LoamAuthority<'_> {
    /// Fetches discovery metadata from the bound [`Authority`] (`GET /v1/authority/status`).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] is bound via
    /// [`crate::LoamConfig::with_authority`], or [`LoamError::AuthorityApi`] on protocol or
    /// transport failure.
    pub fn status(&self) -> Result<AuthorityStatusResponse, LoamError> {
        let auth = self.db.require_authority()?;
        Ok(auth.status()?)
    }

    /// Registers or re-joins this replica with the bound [`Authority`] and pins `authority_id`
    /// locally.
    ///
    /// Does not call [`Self::sync_kv`] so `join` and [`Self::cold_start`] remain composable in
    /// either order on a clean replica.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] is bound or `authority_id` disagrees
    /// with a prior pin, [`LoamError::AuthorityApi`] on **Authority** rejection/transport failure,
    /// or [`LoamError`] if local metadata persistence fails.
    pub fn join(&mut self) -> Result<JoinNodeResponse, LoamError> {
        let auth = self.db.require_authority()?;
        let node_id = self.db.config().node_id;
        let req = self.prepare_join()?;
        let resp = auth.join_node(node_id, &req)?;
        self.apply_join(&resp)?;
        Ok(resp)
    }

    /// Deregisters this replica from the bound [`Authority`]
    /// (`DELETE /v1/authority/consensus/nodes/{node_id}`).
    ///
    /// Call [`Self::leave`] (in `SyncMode::Full`) or [`Self::leave_and_reset_to_full`]
    /// (in `SyncMode::Partial`) to clear local **Authority** metadata afterward.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] is bound, or
    /// [`LoamError::AuthorityApi`] on **Authority** rejection/transport failure.
    pub fn leave_node(&self) -> Result<(), LoamError> {
        let auth = self.db.require_authority()?;
        auth.remove_node(self.db.config().node_id)?;
        Ok(())
    }

    /// Fetches all Causal-Cut Bootstrap pages for the active [`SyncFilter`] from the bound
    /// [`Authority`] and initializes a clean replica atomically.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] or [`loam_core::PayloadCipher`] is
    /// configured, pagination stalls, or the replica is not clean; [`LoamError::AuthorityApi`] on
    /// **Authority** rejection/transport failure; or [`LoamError`] on decryption or persistence
    /// failure.
    pub fn cold_start(&mut self) -> Result<(), LoamError> {
        let auth = self.db.require_authority()?;
        let _ = self.db.require_cipher()?;
        let filter = self.db.sync_mode().filter().clone();
        let pages = fetch_bootstrap_pages(auth.as_ref(), &filter, DEFAULT_AUTHORITY_PAGE_LIMIT)?;
        self.cold_start_from_bootstrap(&pages)
    }

    /// Fetches all Causal-Cut Bootstrap pages for the active [`SyncFilter`] from the bound
    /// [`Authority`] and fast-forwards this replica atomically, archiving evicted local blocks
    /// into `_loam_rejected_log`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] or [`loam_core::PayloadCipher`] is
    /// configured, pagination stalls, or the bootstrap cut regresses behind the stored horizon;
    /// [`LoamError::AuthorityApi`] on **Authority** rejection/transport failure; or [`LoamError`]
    /// on decryption or persistence failure.
    pub fn fast_forward(&mut self) -> Result<FastForwardReport, LoamError> {
        let auth = self.db.require_authority()?;
        let _ = self.db.require_cipher()?;
        let filter = self.db.sync_mode().filter().clone();
        let pages = fetch_bootstrap_pages(auth.as_ref(), &filter, DEFAULT_AUTHORITY_PAGE_LIMIT)?;
        self.fast_forward_to_bootstrap(&pages)
    }

    /// Encrypts and uploads all unpushed locally originated **EventBlock**s to the bound
    /// [`Authority`] in bounded batches, advancing `authority_last_pushed_hlc` after each
    /// acknowledged batch.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] or [`loam_core::PayloadCipher`] is
    /// configured or the push cursor fails to advance, [`LoamError::AuthorityApi`] on
    /// **Authority** rejection/transport failure, or [`LoamError`] on encryption or persistence
    /// failure.
    pub fn push(&mut self) -> Result<AuthorityPushReport, LoamError> {
        let auth = self.db.require_authority()?;
        let _ = self.db.require_cipher()?;
        let mut report = AuthorityPushReport::default();
        loop {
            let Some(req) = self.prepare_push_batch(
                None,
                DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS,
                DEFAULT_AUTHORITY_PUSH_BATCH_BYTES,
            )?
            else {
                break;
            };
            let prev_pushed = self.last_pushed_hlc()?;
            let max_hlc = req
                .blocks
                .iter()
                .map(|b| b.meta.hlc_ts)
                .max()
                .ok_or_else(|| {
                    LoamError::Authority("prepare_push_batch returned an empty batch".to_string())
                })?;
            if max_hlc <= prev_pushed {
                return Err(LoamError::Authority(format!(
                    "push batch max_hlc {max_hlc:?} did not advance past last_pushed_hlc {prev_pushed:?}"
                )));
            }
            let batch_len = req.blocks.len();
            let resp = auth.push_blocks(&req)?;
            self.record_pushed_hlc(max_hlc)?;
            report.blocks_pushed = report.blocks_pushed.saturating_add(batch_len);
            report.accepted_count = report.accepted_count.saturating_add(resp.accepted_count);
            report.duplicate_count = report.duplicate_count.saturating_add(resp.duplicate_count);
            report.staged_count = report.staged_count.saturating_add(resp.staged_count);
            report.latest_causal_seq = Some(resp.latest_causal_seq);
        }
        Ok(report)
    }

    /// Pulls, decrypts, verifies, and applies all matching **EventBlock**s after
    /// `authority_last_pulled_seq` from the bound [`Authority`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] or [`loam_core::PayloadCipher`] is
    /// configured or the pull cursor stalls while `has_more` is `true`,
    /// [`LoamError::AuthorityApi`] on **Authority** rejection/transport failure, or [`LoamError`]
    /// on decryption, verification, or persistence failure.
    pub fn pull(&mut self) -> Result<IngestReport, LoamError> {
        let auth = self.db.require_authority()?;
        let _ = self.db.require_cipher()?;
        let filter = self.db.sync_mode().filter().clone();
        let mut total = IngestReport::default();
        loop {
            let after_seq = self.last_pulled_seq()?;
            let resp = auth.pull_blocks(&RelayPullRequest {
                after_seq,
                limit: DEFAULT_AUTHORITY_PAGE_LIMIT,
                filter: filter.clone(),
            })?;
            let has_more = resp.has_more;
            let next_seq = resp.next_seq;
            let page_report = self.apply_relay_blocks(&resp)?;
            total.applied = total.applied.saturating_add(page_report.applied);
            total.duplicates = total.duplicates.saturating_add(page_report.duplicates);
            if !has_more {
                break;
            }
            if next_seq <= after_seq {
                return Err(LoamError::Authority(
                    "pull_blocks returned has_more=true without advancing next_seq".to_string(),
                ));
            }
        }
        total.pending = self.db.reactor_status().pending;
        Ok(total)
    }

    /// Sends a two-stage **Stability Horizon** acknowledgement to the bound [`Authority`] and
    /// applies the returned [`HorizonState`] locally.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] is bound,
    /// [`LoamError::AuthorityApi`] on **Authority** rejection/transport failure, or [`LoamError`]
    /// if local horizon persistence fails.
    pub fn ack(&mut self) -> Result<ConsensusAckResponse, LoamError> {
        let auth = self.db.require_authority()?;
        let req = self.prepare_ack()?;
        let resp = auth.ack(&req)?;
        self.apply_horizon(resp.horizon.clone())?;
        Ok(resp)
    }

    /// Incrementally pulls `_loam_authority` consensus KV records newer than
    /// [`Self::max_consensus_version`] from the bound [`Authority`] and applies them atomically.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] is bound,
    /// [`LoamError::AuthorityApi`] on **Authority** rejection/transport failure, or [`LoamError`]
    /// if applying records fails.
    pub fn sync_kv(&mut self) -> Result<usize, LoamError> {
        let auth = self.db.require_authority()?;
        let since = self.max_consensus_version()?;
        let list = auth.list_kv(None, (since > 0).then_some(since))?;
        self.apply_records(&list.records)?;
        Ok(list.records.len())
    }

    /// Performs a linearizable CAS write on an application consensus KV key via the bound
    /// [`Authority`].
    ///
    /// When the returned record version immediately follows [`Self::max_consensus_version`], the
    /// record is applied locally without an extra round-trip; otherwise a best-effort
    /// [`Self::sync_kv`] fills intervening peer revisions without skipping versions.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] is bound,
    /// [`LoamError::AuthorityApi`] on CAS/validation/transport failure, or [`LoamError`] if a
    /// contiguous local record apply fails.
    pub fn put_kv(
        &mut self,
        key: &str,
        expected_version: u64,
        value: impl Into<String>,
    ) -> Result<AuthorityRecord, LoamError> {
        let auth = self.db.require_authority()?;
        let prev_max = self.max_consensus_version()?;
        let rec = auth.put_kv(
            key,
            &ConsensusKvPutRequest {
                expected_version,
                value: value.into(),
            },
        )?;
        if rec.version == prev_max.saturating_add(1) {
            self.apply_records(std::slice::from_ref(&rec))?;
        } else {
            let _ = self.sync_kv();
        }
        Ok(rec)
    }

    /// Performs a linearizable CAS delete on an application consensus KV key via the bound
    /// [`Authority`].
    ///
    /// Uses the same contiguous-version rule as [`Self::put_kv`] so local
    /// [`Self::max_consensus_version`] never skips intervening revisions written by other peers.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] is bound,
    /// [`LoamError::AuthorityApi`] on CAS/validation/transport failure, or [`LoamError`] if a
    /// contiguous local record apply fails.
    pub fn delete_kv(
        &mut self,
        key: &str,
        expected_version: u64,
    ) -> Result<AuthorityRecord, LoamError> {
        let auth = self.db.require_authority()?;
        let prev_max = self.max_consensus_version()?;
        let rec = auth.delete_kv(key, expected_version)?;
        if rec.version == prev_max.saturating_add(1) {
            self.apply_records(std::slice::from_ref(&rec))?;
        } else {
            let _ = self.sync_kv();
        }
        Ok(rec)
    }

    /// Runs one full synchronization cycle against the bound [`Authority`]:
    /// [`Self::push`] -> [`Self::pull`] -> [`Self::sync_kv`] -> [`Self::ack`].
    ///
    /// # Errors
    ///
    /// Returns the first [`LoamError`] encountered during push, pull, KV sync, or ack.
    pub fn sync(&mut self) -> Result<AuthoritySyncReport, LoamError> {
        let push = self.push()?;
        let pull = self.pull()?;
        let kv_records_applied = self.sync_kv()?;
        let ack = self.ack()?;
        Ok(AuthoritySyncReport {
            push,
            pull,
            kv_records_applied,
            horizon: ack.horizon,
        })
    }

    /// Builds and uploads an optional `CompactedDocCheckpoint` for `id` at the locally committed
    /// **Stability Horizon**, returning `Ok(None)` if the bound [`Authority`] has no pre-horizon
    /// chunks remaining for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] or [`loam_core::PayloadCipher`] is
    /// configured or no non-zero **Stability Horizon** is committed locally,
    /// [`LoamError::AuthorityApi`] on **Authority** rejection/transport failure, or [`LoamError`]
    /// if checkpoint preparation fails.
    pub fn upload_doc_checkpoint(
        &mut self,
        id: &Id,
    ) -> Result<Option<CompactedDocCheckpointResponse>, LoamError> {
        let auth = self.db.require_authority()?;
        let _ = self.db.require_cipher()?;
        let Some(horizon) = self.horizon()? else {
            return Err(LoamError::Authority(
                "cannot upload_doc_checkpoint without a committed Stability Horizon".to_string(),
            ));
        };
        let horizon_hlc = horizon.horizon_hlc;
        if horizon_hlc == Hlc::ZERO {
            return Err(LoamError::Authority(
                "cannot upload_doc_checkpoint at Hlc::ZERO".to_string(),
            ));
        }
        let hash_resp =
            auth.doc_pre_horizon_chunk_set_hash(id.collection(), id.as_str(), horizon_hlc)?;
        let Some(expected_hash) = hash_resp.expected_chunk_set_hash else {
            return Ok(None);
        };
        let req = self.prepare_doc_checkpoint(id, horizon_hlc, expected_hash)?;
        Ok(Some(auth.apply_checkpoint(&req)?))
    }

    /// Expands the active partial [`SyncFilter`] by fetching delta bootstrap pages for `added` and
    /// catching up existing-slice pulls through `cut_seq` from the bound [`Authority`], then
    /// overlaying both atomically via [`Self::expand_filter`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`Authority`] or [`loam_core::PayloadCipher`] is
    /// configured, the replica is not in `SyncMode::Partial`, `added` is [`SyncFilter::Full`], or
    /// pagination stalls; [`LoamError::Core`] if `added` is invalid; [`LoamError::AuthorityApi`]
    /// on **Authority** rejection/transport failure; or [`LoamError`] on overlay persistence
    /// failure.
    pub fn expand_filter_from_authority(&mut self, added: SyncFilter) -> Result<(), LoamError> {
        let auth = self.db.require_authority()?;
        let _ = self.db.require_cipher()?;
        if !self.db.sync_mode().is_partial() {
            return Err(LoamError::Authority(
                "expand_filter_from_authority requires SyncMode::Partial".to_string(),
            ));
        }
        if matches!(added, SyncFilter::Full) {
            return Err(LoamError::Authority(
                "expand_filter_from_authority cannot add SyncFilter::Full".to_string(),
            ));
        }
        added.validate()?;

        let delta_pages =
            fetch_bootstrap_pages(auth.as_ref(), &added, DEFAULT_AUTHORITY_PAGE_LIMIT)?;
        let target_cut_seq = delta_pages
            .first()
            .ok_or_else(|| LoamError::Authority("bootstrap returned zero pages".to_string()))?
            .cut_seq;

        let existing_filter = self.db.sync_mode().filter().clone();
        let mut existing_pulls: Vec<RelayPullResponse> = Vec::new();
        let mut after_seq = self.last_pulled_seq()?;
        while after_seq < target_cut_seq {
            let mut resp = auth.pull_blocks(&RelayPullRequest {
                after_seq,
                limit: DEFAULT_AUTHORITY_PAGE_LIMIT,
                filter: existing_filter.clone(),
            })?;
            let has_more = resp.has_more;
            let next_seq = resp.next_seq;
            resp.blocks.retain(|b| b.causal_seq <= target_cut_seq);
            if !resp.blocks.is_empty() {
                existing_pulls.push(resp);
            }
            if next_seq >= target_cut_seq {
                break;
            }
            if !has_more {
                return Err(LoamError::Authority(format!(
                    "pull_blocks ended at next_seq {next_seq} before bootstrap cut_seq {target_cut_seq}"
                )));
            }
            if next_seq <= after_seq {
                return Err(LoamError::Authority(
                    "pull_blocks returned has_more=true without advancing next_seq".to_string(),
                ));
            }
            after_seq = next_seq;
        }

        self.expand_filter(added, &delta_pages, &existing_pulls)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use loam_authority::Authority;
    use loam_core::{
        AuthorityApiError, AuthorityRecord, AuthorityStatusResponse, BootstrapCursor,
        BootstrapRequest, BootstrapResponse, ChunkSetHashResponse, CollectionFilter,
        CompactedDocCheckpointRequest, CompactedDocCheckpointResponse, ConsensusAckRequest,
        ConsensusAckResponse, ConsensusKvListResponse, ConsensusKvPutRequest, CoreError, DocOp,
        EncryptionContext, EventBlock, FieldType, Fields, Hlc, HorizonState, Id, JoinNodeRequest,
        JoinNodeResponse, ManualClock, MapKey, NodeId, PayloadCipher, RelayPullRequest,
        RelayPullResponse, RelayPushRequest, RelayPushResponse, SlicedRelayBlock, SyncFilter,
        SyncMode, Value,
    };

    use super::DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS;
    use crate::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};

    struct NoopCipher;

    impl PayloadCipher for NoopCipher {
        fn encrypt_doc(
            &self,
            _ctx: &EncryptionContext<'_>,
            plaintext: &[u8],
            _aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            Ok(plaintext.to_vec())
        }

        fn decrypt_doc(
            &self,
            _ctx: &EncryptionContext<'_>,
            ciphertext: &[u8],
            _aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            Ok(ciphertext.to_vec())
        }

        fn hash_map_path(
            &self,
            _collection: &str,
            _scope: Option<&str>,
            _doc_id: &str,
            _field_name: &str,
            _path: &[&MapKey],
        ) -> Result<[u8; 16], CoreError> {
            Ok([0u8; 16])
        }
    }

    #[derive(Default)]
    struct StubState {
        repeat_bootstrap_cursor: bool,
        stall_pull_cursor: bool,
        bootstrap_cut_seq: u64,
        pull_response: Option<RelayPullResponse>,
        push_batch_sizes: Vec<usize>,
        latest_causal_seq: u64,
        kv_version: u64,
        kv: BTreeMap<String, AuthorityRecord>,
    }

    #[derive(Default)]
    struct StubAuthority {
        state: Mutex<StubState>,
    }

    impl StubAuthority {
        fn with_repeating_bootstrap_cursor() -> Self {
            Self {
                state: Mutex::new(StubState {
                    repeat_bootstrap_cursor: true,
                    ..StubState::default()
                }),
            }
        }

        fn with_stalling_pull_cursor() -> Self {
            Self {
                state: Mutex::new(StubState {
                    stall_pull_cursor: true,
                    ..StubState::default()
                }),
            }
        }

        fn with_expand_cut_and_pull(cut_seq: u64, pull_response: RelayPullResponse) -> Self {
            Self {
                state: Mutex::new(StubState {
                    bootstrap_cut_seq: cut_seq,
                    pull_response: Some(pull_response),
                    ..StubState::default()
                }),
            }
        }

        fn push_batch_sizes(&self) -> Vec<usize> {
            self.state.lock().expect("lock").push_batch_sizes.clone()
        }

        fn seed_external_kv(&self, key: &str, value: &str) {
            let mut st = self.state.lock().expect("lock");
            st.kv_version += 1;
            let v = st.kv_version;
            st.kv.insert(
                key.to_string(),
                AuthorityRecord::live(key, v, value).expect("valid record"),
            );
        }
    }

    impl Authority for StubAuthority {
        fn status(&self) -> Result<AuthorityStatusResponse, AuthorityApiError> {
            let st = self.state.lock().expect("lock");
            Ok(AuthorityStatusResponse {
                protocol_version: 1,
                authority_id: "stub".to_string(),
                horizon: HorizonState::default(),
                latest_causal_seq: st.latest_causal_seq,
                max_pruned_seq: 0,
                kv_revision: st.kv_version,
                max_clock_skew_ms: None,
            })
        }

        fn push_blocks(
            &self,
            req: &RelayPushRequest,
        ) -> Result<RelayPushResponse, AuthorityApiError> {
            let mut st = self.state.lock().expect("lock");
            let count = req.blocks.len();
            st.push_batch_sizes.push(count);
            st.latest_causal_seq = st.latest_causal_seq.saturating_add(count as u64);
            Ok(RelayPushResponse {
                accepted_count: count as u64,
                duplicate_count: 0,
                staged_count: 0,
                latest_causal_seq: st.latest_causal_seq,
                horizon_hlc: Hlc::ZERO,
            })
        }

        fn pull_blocks(
            &self,
            req: &RelayPullRequest,
        ) -> Result<RelayPullResponse, AuthorityApiError> {
            let st = self.state.lock().expect("lock");
            if let Some(resp) = st.pull_response.clone() {
                return Ok(resp);
            }
            if st.stall_pull_cursor {
                return Ok(RelayPullResponse {
                    blocks: vec![],
                    next_seq: req.after_seq,
                    latest_causal_seq: 10,
                    max_pruned_seq: 0,
                    has_more: true,
                });
            }
            Ok(RelayPullResponse {
                blocks: vec![],
                next_seq: req.after_seq,
                latest_causal_seq: req.after_seq,
                max_pruned_seq: 0,
                has_more: false,
            })
        }

        fn bootstrap(
            &self,
            req: &BootstrapRequest,
        ) -> Result<BootstrapResponse, AuthorityApiError> {
            let st = self.state.lock().expect("lock");
            let next_cursor = if st.repeat_bootstrap_cursor {
                req.cursor.clone().or_else(|| {
                    Some(BootstrapCursor {
                        after_collection: "tasks".to_string(),
                        after_doc_id: "d1".to_string(),
                    })
                })
            } else {
                None
            };
            Ok(BootstrapResponse {
                cut_seq: st.bootstrap_cut_seq,
                cut_hlc: Hlc::ZERO,
                horizon_hlc: Hlc::ZERO,
                horizon_frontier: vec![],
                frontier: vec![],
                boundary_anchors: vec![],
                chunks: vec![],
                docs: vec![],
                next_cursor,
            })
        }

        fn apply_checkpoint(
            &self,
            _req: &CompactedDocCheckpointRequest,
        ) -> Result<CompactedDocCheckpointResponse, AuthorityApiError> {
            Err(AuthorityApiError::invalid_request("unused"))
        }

        fn doc_pre_horizon_chunk_set_hash(
            &self,
            _collection: &str,
            _doc_id: &str,
            _horizon_hlc: Hlc,
        ) -> Result<ChunkSetHashResponse, AuthorityApiError> {
            Ok(ChunkSetHashResponse {
                expected_chunk_set_hash: None,
            })
        }

        fn join_node(
            &self,
            _node_id: NodeId,
            _req: &JoinNodeRequest,
        ) -> Result<JoinNodeResponse, AuthorityApiError> {
            Err(AuthorityApiError::invalid_request("unused"))
        }

        fn remove_node(&self, _node_id: NodeId) -> Result<HorizonState, AuthorityApiError> {
            Err(AuthorityApiError::invalid_request("unused"))
        }

        fn ack(
            &self,
            _req: &ConsensusAckRequest,
        ) -> Result<ConsensusAckResponse, AuthorityApiError> {
            Err(AuthorityApiError::invalid_request("unused"))
        }

        fn list_kv(
            &self,
            prefix: Option<&str>,
            since_version: Option<u64>,
        ) -> Result<ConsensusKvListResponse, AuthorityApiError> {
            let st = self.state.lock().expect("lock");
            let records = st
                .kv
                .values()
                .filter(|r| prefix.is_none_or(|p| r.key.starts_with(p)))
                .filter(|r| since_version.is_none_or(|v| r.version > v))
                .cloned()
                .collect();
            Ok(ConsensusKvListResponse {
                kv_revision: st.kv_version,
                records,
            })
        }

        fn get_kv(&self, key: &str) -> Result<AuthorityRecord, AuthorityApiError> {
            let st = self.state.lock().expect("lock");
            st.kv
                .get(key)
                .cloned()
                .ok_or_else(|| AuthorityApiError::kv_not_found("missing"))
        }

        fn put_kv(
            &self,
            key: &str,
            req: &ConsensusKvPutRequest,
        ) -> Result<AuthorityRecord, AuthorityApiError> {
            let mut st = self.state.lock().expect("lock");
            let cur = st.kv.get(key).map_or(0, |r| r.version);
            if cur != req.expected_version {
                return Err(AuthorityApiError::version_conflict("mismatch", cur));
            }
            st.kv_version += 1;
            let rec = AuthorityRecord::live(key, st.kv_version, req.value.clone())
                .expect("valid live kv");
            st.kv.insert(key.to_string(), rec.clone());
            Ok(rec)
        }

        fn delete_kv(
            &self,
            key: &str,
            expected_version: u64,
        ) -> Result<AuthorityRecord, AuthorityApiError> {
            let mut st = self.state.lock().expect("lock");
            let cur = st.kv.get(key).map_or(0, |r| r.version);
            if cur != expected_version {
                return Err(AuthorityApiError::version_conflict("mismatch", cur));
            }
            st.kv_version += 1;
            let rec = AuthorityRecord::tombstone(key, st.kv_version).expect("valid tombstone");
            st.kv.insert(key.to_string(), rec.clone());
            Ok(rec)
        }
    }

    fn tasks_schema() -> CollectionSchema {
        CollectionSchema::new("tasks")
            .scope_field("project_id")
            .field(FieldDef::new("project_id", FieldType::Text, false))
            .field(FieldDef::new("title", FieldType::Text, false))
    }

    #[test]
    fn pagination_guards_abort_repeating_bootstrap_cursor_and_stalling_pull() {
        let repeat_auth = Arc::new(StubAuthority::with_repeating_bootstrap_cursor());
        let mut db_boot = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([3u8; 32]))
                .with_authority(repeat_auth)
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("open boot");
        let err = db_boot
            .authority()
            .cold_start()
            .expect_err("must abort repeating bootstrap cursor");
        assert!(err.to_string().contains("repeated next_cursor"));

        let stall_auth = Arc::new(StubAuthority::with_stalling_pull_cursor());
        let mut db_pull = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([4u8; 32]))
                .with_authority(stall_auth)
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("open pull");
        let err = db_pull
            .authority()
            .pull()
            .expect_err("must abort stalling pull");
        assert!(err.to_string().contains("without advancing next_seq"));
    }

    #[test]
    fn expand_filter_from_authority_rejects_incomplete_pull_and_trims_post_cut_blocks() {
        let filter_a = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:A".into()]).unwrap(),
        ])
        .unwrap();
        let add_b = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:B".into()]).unwrap(),
        ])
        .unwrap();

        // 1. Incomplete pull (`has_more = false` with `next_seq = 2 < cut_seq = 5`) must fail.
        let incomplete_auth = Arc::new(StubAuthority::with_expand_cut_and_pull(
            5,
            RelayPullResponse {
                blocks: vec![],
                next_seq: 2,
                latest_causal_seq: 2,
                max_pruned_seq: 0,
                has_more: false,
            },
        ));
        let mut db_inc = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([7u8; 32]))
                .with_sync_mode(SyncMode::partial(filter_a.clone()).unwrap())
                .with_authority(incomplete_auth)
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("open inc");
        db_inc.register_collection(&tasks_schema()).unwrap();
        db_inc
            .authority()
            .cold_start_from_bootstrap(&[BootstrapResponse {
                cut_seq: 0,
                cut_hlc: Hlc::ZERO,
                horizon_hlc: Hlc::ZERO,
                horizon_frontier: vec![],
                frontier: vec![],
                boundary_anchors: vec![],
                chunks: vec![],
                docs: vec![],
                next_cursor: None,
            }])
            .unwrap();
        let err = db_inc
            .authority()
            .expand_filter_from_authority(add_b.clone())
            .expect_err("incomplete pull must fail");
        assert!(err.to_string().contains("before bootstrap cut_seq"));
        assert_eq!(db_inc.sync_mode().filter(), &filter_a);

        // 2. Blocks with `causal_seq > target_cut_seq` are trimmed before overlay.
        let cipher = Arc::new(NoopCipher);
        let post_cut_id = Id::raw("tasks", "after-cut");
        let post_cut_block = EventBlock::new_scoped(
            vec![],
            BTreeMap::from([(
                post_cut_id.clone(),
                DocOp::Upsert(BTreeMap::from([
                    ("project_id".to_string(), Value::Text("proj:A".to_string())),
                    ("title".to_string(), Value::Text("too new".to_string())),
                ])),
            )]),
            BTreeMap::from([(post_cut_id.clone(), "proj:A".to_string())]),
            Hlc::new(500, 0),
            NodeId([99u8; 32]),
        )
        .expect("post cut block");
        let meta = post_cut_block.to_meta(Some(cipher.as_ref())).expect("meta");
        let nonce = [0x11; 16];
        let enc = loam_core::EncryptedRelayBlock::from_event_block(
            &post_cut_block,
            nonce,
            cipher.as_ref(),
        )
        .expect("encrypt");
        let trim_auth = Arc::new(StubAuthority::with_expand_cut_and_pull(
            5,
            RelayPullResponse {
                blocks: vec![SlicedRelayBlock {
                    causal_seq: 6,
                    meta,
                    block_nonce: nonce,
                    ciphertexts: enc.ciphertexts,
                    merkle_proof: None,
                    projected_parents: vec![],
                    compacted_anchors: vec![],
                }],
                next_seq: 6,
                latest_causal_seq: 6,
                max_pruned_seq: 0,
                has_more: false,
            },
        ));
        let mut db_trim = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([8u8; 32]))
                .with_sync_mode(SyncMode::partial(filter_a).unwrap())
                .with_authority(trim_auth)
                .with_cipher(cipher),
        )
        .expect("open trim");
        db_trim.register_collection(&tasks_schema()).unwrap();
        db_trim
            .authority()
            .cold_start_from_bootstrap(&[BootstrapResponse {
                cut_seq: 0,
                cut_hlc: Hlc::ZERO,
                horizon_hlc: Hlc::ZERO,
                horizon_frontier: vec![],
                frontier: vec![],
                boundary_anchors: vec![],
                chunks: vec![],
                docs: vec![],
                next_cursor: None,
            }])
            .unwrap();
        db_trim
            .authority()
            .expand_filter_from_authority(add_b)
            .expect("expand with trimmed post-cut block");
        assert!(db_trim.get(&post_cut_id).unwrap().is_none());
    }

    #[test]
    fn upload_doc_checkpoint_validates_horizon_and_returns_none_when_no_chunks_remain() {
        let auth = Arc::new(StubAuthority::default());
        let mut db = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([9u8; 32]))
                .with_authority(auth)
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("open");
        let id = Id::raw("tasks", "t1");

        // Missing horizon.
        assert!(matches!(
            db.authority().upload_doc_checkpoint(&id),
            Err(LoamError::Authority(_))
        ));

        // Hlc::ZERO horizon.
        db.authority()
            .apply_horizon(HorizonState::default())
            .unwrap();
        assert!(matches!(
            db.authority().upload_doc_checkpoint(&id),
            Err(LoamError::Authority(_))
        ));

        // Non-zero horizon with `expected_chunk_set_hash = None` -> Ok(None).
        db.authority()
            .apply_horizon(HorizonState {
                horizon_hlc: Hlc::new(100, 0),
                sealed_hlc: Hlc::new(100, 0),
                sealed_seq: 1,
                horizon_frontier: vec![],
            })
            .unwrap();
        assert_eq!(db.authority().upload_doc_checkpoint(&id).unwrap(), None);
    }

    #[test]
    fn push_splits_multiple_batches_and_advances_last_pushed_hlc() {
        let clock = Arc::new(ManualClock::new(1_000));
        let auth = Arc::new(StubAuthority::default());
        let mut db = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([10u8; 32]))
                .with_clock(Arc::clone(&clock))
                .with_authority(Arc::clone(&auth) as Arc<dyn Authority>)
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("open");
        db.register_collection(&tasks_schema()).unwrap();

        let total = DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS + 1;
        for i in 0..total {
            clock.advance_ms(1);
            db.create_raw(
                "tasks",
                &Fields::new()
                    .set("project_id", "proj:A")
                    .set("title", format!("t{i}")),
            )
            .unwrap();
        }
        let expected_hlc = db.current_hlc().unwrap();

        let report = db.authority().push().expect("multi-batch push");
        assert_eq!(report.blocks_pushed, total);
        assert_eq!(report.accepted_count, total as u64);
        assert_eq!(report.latest_causal_seq, Some(total as u64));
        assert_eq!(
            auth.push_batch_sizes(),
            vec![DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS, 1]
        );
        assert_eq!(db.authority().last_pushed_hlc().unwrap(), expected_hlc);
    }

    #[test]
    fn put_kv_and_delete_kv_apply_contiguous_and_backfill_skipped_versions() {
        let auth = Arc::new(StubAuthority::default());
        let mut db = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([5u8; 32]))
                .with_authority(Arc::clone(&auth) as Arc<dyn Authority>),
        )
        .expect("open");

        // Contiguous put applies directly (version 0 -> 1).
        let r1 = db.authority().put_kv("app/a", 0, "1").expect("put a");
        assert_eq!(r1.version, 1);
        assert_eq!(db.authority().max_consensus_version().unwrap(), 1);
        assert_eq!(
            db.authority()
                .consensus_get("app/a")
                .unwrap()
                .unwrap()
                .value,
            Some("1".to_string())
        );

        // Another peer writes version 2; our put writes version 3 -> non-contiguous triggers sync_kv.
        auth.seed_external_kv("app/peer", "2");
        let r3 = db.authority().put_kv("app/b", 0, "3").expect("put b");
        assert_eq!(r3.version, 3);
        assert_eq!(db.authority().max_consensus_version().unwrap(), 3);
        assert_eq!(
            db.authority()
                .consensus_get("app/peer")
                .unwrap()
                .unwrap()
                .value,
            Some("2".to_string())
        );
        assert_eq!(
            db.authority()
                .consensus_get("app/b")
                .unwrap()
                .unwrap()
                .value,
            Some("3".to_string())
        );

        // Another peer writes version 4; our delete writes version 5 -> sync_kv keeps peer key.
        auth.seed_external_kv("app/peer2", "4");
        let d5 = db.authority().delete_kv("app/a", 1).expect("delete a");
        assert_eq!(d5.version, 5);
        assert!(d5.deleted);
        assert_eq!(db.authority().max_consensus_version().unwrap(), 5);
        assert_eq!(
            db.authority()
                .consensus_get("app/peer2")
                .unwrap()
                .unwrap()
                .value,
            Some("4".to_string())
        );
        assert!(
            db.authority()
                .consensus_get("app/a")
                .unwrap()
                .unwrap()
                .deleted
        );
    }
}
