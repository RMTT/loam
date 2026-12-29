mod bootstrap;
mod client;
mod compaction;

use std::collections::BTreeSet;

use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AuthorityRecord, ConsensusAckRequest,
    CoreError, EncryptedRelayBlock, EventBlock, Hlc, HorizonState, JoinNodeRequest,
    JoinNodeResponse, RelayPullResponse, RelayPushRequest, SyncMode, generate_random_nonce,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::doc_state::{DocState, InlineMetaRow, PeerId};
use crate::engine::LoamDb;
use crate::error::LoamError;
use crate::mst_store::{init_mst_tables, reset_mst_empty_in_tx};
use crate::reactor::ProjectedEventBlock;
use crate::schema::{
    CollectionSchema, DOC_ID_COLUMN, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COLUMN, LOAM_HLC_COLUMN,
    LOAM_PEER_COLUMN,
};
use crate::storage::{
    CollectionCatalog, DocMetaStore, META_COMPACTED_ANCHORS, META_COMPACTED_FRONTIER,
    META_LAST_COMPACTED_HLC, META_LAST_CUT_HLC, META_PARTIAL_BOOTSTRAPPED, canonicalize_cids,
    delete_meta_keys, has_local_unpushed_blocks, load_local_unpushed_blocks,
    load_local_unpushed_blocks_limit, load_meta_bytes, load_rejected_blocks, save_frontier,
    save_sync_mode, update_inline_meta_row, upsert_meta_bytes, with_immediate_tx,
};
use crate::sync::IngestReport;

pub use bootstrap::FastForwardReport;
pub use client::{
    AuthorityPushReport, AuthoritySyncReport, DEFAULT_AUTHORITY_PAGE_LIMIT,
    DEFAULT_AUTHORITY_PUSH_BATCH_BLOCKS, DEFAULT_AUTHORITY_PUSH_BATCH_BYTES,
};
pub use compaction::CompactionReport;

pub(super) const META_AUTHORITY_ID: &str = "authority_id";
pub(super) const META_LAST_PULLED_SEQ: &str = "authority_last_pulled_seq";
pub(super) const META_LAST_PUSHED_HLC: &str = "authority_last_pushed_hlc";

/// Read-only handle for inspecting pinned **Authority** identity, **Stability Horizon**,
/// snapshot metadata, and `_loam_authority` consensus KV records against a SQLite snapshot
/// (available on both [`crate::LoamReader::authority`] and [`LoamAuthority`]).
///
/// # Examples
///
/// ```no_run
/// use loam_core::NodeId;
/// use loam_db::LoamDb;
///
/// let db = LoamDb::open("/tmp/loam-auth-reader.sqlite", NodeId([1u8; 32])).unwrap();
/// let reader = db.open_reader().unwrap();
/// assert!(reader.authority().authority_id().unwrap().is_none());
/// ```
#[derive(Clone, Copy)]
pub struct LoamAuthorityReader<'a> {
    conn: &'a Connection,
}

impl<'a> LoamAuthorityReader<'a> {
    pub(crate) const fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    /// Returns the pinned `authority_id` from `_loam_meta`, or `None` if unpinned.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta` cannot be read or contains invalid UTF-8.
    pub fn authority_id(&self) -> Result<Option<String>, LoamError> {
        read_authority_id(self.conn)
    }

    /// Returns the current [`HorizonState`] stored under `_loam/horizon` in `_loam_authority`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains malformed JSON.
    pub fn horizon(&self) -> Result<Option<HorizonState>, LoamError> {
        let Some(rec) = self.consensus_get(AUTHORITY_HORIZON_KEY)? else {
            return Ok(None);
        };
        if rec.deleted {
            return Ok(None);
        }
        let raw = rec.value.ok_or_else(|| {
            LoamError::Authority("live '_loam/horizon' record has NULL value".to_string())
        })?;
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| LoamError::Authority(format!("invalid '_loam/horizon' JSON: {e}")))
    }

    /// Fetches a single record from `_loam_authority` by exact `key` (including tombstones).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains an invalid record.
    pub fn consensus_get(&self, key: &str) -> Result<Option<AuthorityRecord>, LoamError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT key, version, deleted, value FROM _loam_authority WHERE key = ?1",
        )?;
        let row: Option<(String, i64, i64, Option<String>)> = stmt
            .query_row(params![key], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        row.map(decode_authority_row).transpose()
    }

    /// Lists records in `_loam_authority` ordered by `key`, optionally filtered by `prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains an invalid record.
    pub fn consensus_list(&self, prefix: Option<&str>) -> Result<Vec<AuthorityRecord>, LoamError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT key, version, deleted, value FROM _loam_authority ORDER BY key ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let rec = decode_authority_row(row?)?;
            if prefix.is_none_or(|p| rec.key.starts_with(p)) {
                records.push(rec);
            }
        }
        Ok(records)
    }

    /// Returns the persisted `authority_last_pulled_seq` cursor from `_loam_meta` (`0` initially).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta` cannot be read or contains malformed cursor bytes.
    pub fn last_pulled_seq(&self) -> Result<u64, LoamError> {
        read_last_pulled_seq(self.conn)
    }

    /// Returns all quarantined and fast-forward-archived **EventBlock**s persisted in
    /// `_loam_rejected_log` in ascending `(hlc_ts, cid)` order.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_rejected_log` cannot be queried or decoded.
    pub fn rejected_blocks(&self) -> Result<Vec<EventBlock>, LoamError> {
        load_rejected_blocks(self.conn)
    }

    /// Returns the highest `version` currently stored in `_loam_authority` (`0` when empty),
    /// suitable as `since_version` for incremental `GET /v1/authority/consensus/kv` polling.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains a negative version.
    pub fn max_consensus_version(&self) -> Result<u64, LoamError> {
        let raw: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM _loam_authority",
            [],
            |r| r.get(0),
        )?;
        u64::try_from(raw)
            .map_err(|_| LoamError::Authority(format!("negative _loam_authority version {raw}")))
    }
}

/// Write-capable handle returned by [`LoamDb::authority`] for **Authority** discovery pinning,
/// blind-relay push/pull, two-stage **Stability Horizon** progression, `_loam_authority` consensus
/// KV synchronization, horizon compaction, snapshots, and clean departure (`leave`).
///
/// # Examples
///
/// ```
/// use loam_core::NodeId;
/// use loam_db::LoamDb;
///
/// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// db.authority().pin_authority_id("auth-1").unwrap();
/// assert_eq!(db.authority().authority_id().unwrap().as_deref(), Some("auth-1"));
/// ```
pub struct LoamAuthority<'a> {
    pub(super) db: &'a mut LoamDb,
}

impl<'a> LoamAuthority<'a> {
    pub(crate) const fn new(db: &'a mut LoamDb) -> Self {
        Self { db }
    }

    #[must_use]
    const fn as_reader(&self) -> LoamAuthorityReader<'_> {
        LoamAuthorityReader::new(&self.db.conn)
    }

    /// Returns the pinned `authority_id` from `_loam_meta`, or `None` if unpinned.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta` cannot be read or contains invalid UTF-8.
    pub fn authority_id(&self) -> Result<Option<String>, LoamError> {
        self.as_reader().authority_id()
    }

    /// Returns the current [`HorizonState`] stored under `_loam/horizon` in `_loam_authority`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains malformed JSON.
    pub fn horizon(&self) -> Result<Option<HorizonState>, LoamError> {
        self.as_reader().horizon()
    }

    /// Fetches a single record from `_loam_authority` by exact `key` (including tombstones).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains an invalid record.
    pub fn consensus_get(&self, key: &str) -> Result<Option<AuthorityRecord>, LoamError> {
        self.as_reader().consensus_get(key)
    }

    /// Lists records in `_loam_authority` ordered by `key`, optionally filtered by `prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains an invalid record.
    pub fn consensus_list(&self, prefix: Option<&str>) -> Result<Vec<AuthorityRecord>, LoamError> {
        self.as_reader().consensus_list(prefix)
    }

    /// Returns the persisted `authority_last_pulled_seq` cursor from `_loam_meta` (`0` initially).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta` cannot be read or contains malformed cursor bytes.
    pub fn last_pulled_seq(&self) -> Result<u64, LoamError> {
        self.as_reader().last_pulled_seq()
    }

    /// Returns all quarantined and fast-forward-archived **EventBlock**s persisted in
    /// `_loam_rejected_log` in ascending `(hlc_ts, cid)` order.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_rejected_log` cannot be queried or decoded.
    pub fn rejected_blocks(&self) -> Result<Vec<EventBlock>, LoamError> {
        self.as_reader().rejected_blocks()
    }

    /// Returns the highest `version` currently stored in `_loam_authority` (`0` when empty).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains a negative version.
    pub fn max_consensus_version(&self) -> Result<u64, LoamError> {
        self.as_reader().max_consensus_version()
    }

    /// Pins `authority_id` in `_loam_meta` if unset, or verifies it matches the existing pin.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if `authority_id` is empty or differs from the pinned
    /// Authority, or [`LoamError::Sqlite`] if persistence fails.
    pub fn pin_authority_id(&mut self, authority_id: &str) -> Result<(), LoamError> {
        if authority_id.is_empty() {
            return Err(LoamError::Authority(
                "authority_id cannot be empty".to_string(),
            ));
        }
        with_immediate_tx(&self.db.conn, |conn| {
            pin_authority_id_in_tx(conn, authority_id)
        })
    }

    /// Returns the highest persisted `authority_last_pushed_hlc` cursor from `_loam_meta`
    /// (`Hlc::ZERO` initially).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta` cannot be read or contains malformed HLC bytes.
    pub fn last_pushed_hlc(&self) -> Result<Hlc, LoamError> {
        read_last_pushed_hlc(&self.db.conn)
    }

    /// Advances the persisted `authority_last_pushed_hlc` cursor to `max(prev, pushed_hlc)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_meta` cannot be read or updated.
    pub fn record_pushed_hlc(&mut self, pushed_hlc: Hlc) -> Result<(), LoamError> {
        with_immediate_tx(&self.db.conn, |conn| {
            let prev = read_last_pushed_hlc(conn)?;
            let next = prev.max(pushed_hlc);
            upsert_meta_bytes(conn, META_LAST_PUSHED_HLC, &next.to_bytes())
        })
    }

    /// Builds a [`JoinNodeRequest`] reflecting this replica's current `horizon_hlc`,
    /// `pushed_hlc`, and `pulled_seq`.
    ///
    /// When operating in `SyncMode::Partial` or with a configured [`loam_core::PayloadCipher`],
    /// `pushed_hlc` is held at the committed `horizon_hlc` while any unpushed locally originated
    /// **EventBlock** exists (matching [`Self::prepare_ack`]).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if Authority metadata or history HLC queries fail.
    pub fn prepare_join(&self) -> Result<JoinNodeRequest, LoamError> {
        let horizon_hlc = self.horizon()?.map_or(Hlc::ZERO, |h| h.horizon_hlc);
        let pushed_hlc = self.effective_pushed_hlc(horizon_hlc)?;
        let pulled_seq = self.last_pulled_seq()?;
        Ok(JoinNodeRequest {
            protocol_version: AUTHORITY_PROTOCOL_VERSION,
            horizon_hlc,
            pushed_hlc,
            pulled_seq,
        })
    }

    /// Builds a [`RelayPushRequest`] containing all unpushed locally originated **EventBlock**s
    /// (`node_id == local_node_id AND hlc_ts > authority_last_pushed_hlc AND is_materialized = 1`)
    /// in ascending `(hlc_ts, cid)` order, encrypted with the configured [`loam_core::PayloadCipher`],
    /// or `None` if none qualify.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.authority().prepare_push().is_err()); // requires PayloadCipher
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`loam_core::PayloadCipher`] is configured, or
    /// [`LoamError`] if `_loam_history_log` reading or per-document encryption fails.
    pub fn prepare_push(&self) -> Result<Option<RelayPushRequest>, LoamError> {
        let cipher = self.db.require_cipher()?;
        let after = self.last_pushed_hlc()?;
        let blocks = load_local_unpushed_blocks(&self.db.conn, self.db.config().node_id, after)?;
        if blocks.is_empty() {
            return Ok(None);
        }
        let mut encrypted = Vec::with_capacity(blocks.len());
        for block in &blocks {
            let block_nonce = generate_random_nonce();
            encrypted.push(EncryptedRelayBlock::from_event_block(
                block,
                block_nonce,
                cipher.as_ref(),
            )?);
        }
        Ok(Some(RelayPushRequest {
            node_id: self.db.config().node_id,
            blocks: encrypted,
        }))
    }

    /// Builds a bounded [`RelayPushRequest`] containing unpushed locally originated
    /// **EventBlock**s with `hlc_ts > after_hlc.unwrap_or(last_pushed_hlc)` capped at
    /// `max_blocks` blocks and roughly `max_bytes` ciphertext bytes (always admitting at least the
    /// first block so oversized single blocks still make forward progress).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.authority().prepare_push_batch(None, 16, 65_536).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`loam_core::PayloadCipher`] is configured, or
    /// [`LoamError`] if `_loam_history_log` reading or per-document encryption fails.
    pub fn prepare_push_batch(
        &self,
        after_hlc: Option<Hlc>,
        max_blocks: usize,
        max_bytes: usize,
    ) -> Result<Option<RelayPushRequest>, LoamError> {
        let cipher = self.db.require_cipher()?;
        let after = match after_hlc {
            Some(hlc) => hlc,
            None => self.last_pushed_hlc()?,
        };
        // TODO: Encrypt directly from stored `_loam_history_log.ops_blob` (which already holds
        // canonical `(salt, doc_op_bytes)`) into `EncryptedRelayBlock` instead of decoding full
        // `EventBlock` maps and re-encoding `DocOp`s on push.
        let blocks = load_local_unpushed_blocks_limit(
            &self.db.conn,
            self.db.config().node_id,
            after,
            max_blocks.max(1),
        )?;
        if blocks.is_empty() {
            return Ok(None);
        }
        let mut encrypted = Vec::with_capacity(blocks.len());
        let mut total_bytes = 0usize;
        for block in &blocks {
            let block_nonce = generate_random_nonce();
            let env = EncryptedRelayBlock::from_event_block(block, block_nonce, cipher.as_ref())?;
            let entry_bytes: usize = env.ciphertexts.iter().map(Vec::len).sum();
            if !encrypted.is_empty() && total_bytes.saturating_add(entry_bytes) > max_bytes {
                break;
            }
            total_bytes = total_bytes.saturating_add(entry_bytes);
            encrypted.push(env);
        }
        Ok(Some(RelayPushRequest {
            node_id: self.db.config().node_id,
            blocks: encrypted,
        }))
    }

    fn effective_pushed_hlc(&self, horizon_hlc: Hlc) -> Result<Hlc, LoamError> {
        let has_unpushed = (self.db.sync_mode().is_partial() || self.db.config().cipher.is_some())
            && has_local_unpushed_blocks(
                &self.db.conn,
                self.db.config().node_id,
                self.last_pushed_hlc()?,
            )?;
        if has_unpushed {
            Ok(horizon_hlc)
        } else {
            Ok(self.db.current_hlc()?.max(horizon_hlc))
        }
    }

    /// Builds a [`ConsensusAckRequest`] reporting this replica's `(pushed_hlc, pulled_seq)`.
    ///
    /// When operating in `SyncMode::Partial` or with a configured [`loam_core::PayloadCipher`],
    /// `pushed_hlc` is held at the committed `horizon_hlc` while any unpushed locally originated
    /// **EventBlock** exists (`node_id == local_node_id AND hlc_ts > authority_last_pushed_hlc
    /// AND is_materialized = 1`), and advances to `current_hlc.max(horizon_hlc)` once pushed.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if Authority metadata or history HLC queries fail.
    pub fn prepare_ack(&self) -> Result<ConsensusAckRequest, LoamError> {
        let horizon_hlc = self.horizon()?.map_or(Hlc::ZERO, |h| h.horizon_hlc);
        let pushed_hlc = self.effective_pushed_hlc(horizon_hlc)?;
        let pulled_seq = self.last_pulled_seq()?;
        Ok(ConsensusAckRequest {
            node_id: self.db.config().node_id,
            pushed_hlc,
            pulled_seq,
        })
    }

    /// Validates a [`JoinNodeResponse`] against this replica's `node_id` and pins `authority_id`
    /// (rejecting any mismatch with a previously pinned Authority).
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] on `node_id` or `authority_id` mismatch.
    pub fn apply_join(&mut self, resp: &JoinNodeResponse) -> Result<(), LoamError> {
        if resp.node_id != self.db.config().node_id {
            return Err(LoamError::Authority(format!(
                "JoinNodeResponse node_id {} does not match local node_id {}",
                resp.node_id,
                self.db.config().node_id
            )));
        }
        self.pin_authority_id(&resp.authority_id)
    }

    /// Decrypts, cryptographically verifies (AAD, `payload_commitment`, Merkle multiproof, active
    /// `SyncFilter`, and `Cid`), ingests, and materializes a [`RelayPullResponse`] atomically
    /// using each block's `projected_parents` and `compacted_anchors`, then advances
    /// `authority_last_pulled_seq` to `max(prev, resp.next_seq)` (even on empty 0-match windows).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::{NodeId, RelayPullResponse};
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// let resp = RelayPullResponse {
    ///     blocks: vec![],
    ///     next_seq: 0,
    ///     latest_causal_seq: 0,
    ///     max_pruned_seq: 0,
    ///     has_more: false,
    /// };
    /// assert!(db.authority().apply_relay_blocks(&resp).is_err()); // requires PayloadCipher
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`loam_core::PayloadCipher`] is configured or any
    /// block contains a document outside the active `SyncFilter`, or [`LoamError`] if decryption,
    /// verification, causal validation, or SQLite persistence fails.
    pub fn apply_relay_blocks(
        &mut self,
        resp: &RelayPullResponse,
    ) -> Result<IngestReport, LoamError> {
        let cipher = self.db.require_cipher()?;
        let filter = self.db.sync_mode().filter();
        let mut projected: Vec<ProjectedEventBlock> = Vec::with_capacity(resp.blocks.len());
        for sliced in &resp.blocks {
            let block = sliced.decrypt_event_block(cipher.as_ref())?;
            for doc_key in block.mutations.keys() {
                let scope = block.scopes.get(doc_key).map(String::as_str);
                if !filter.matches(doc_key.collection(), scope) {
                    return Err(LoamError::Authority(format!(
                        "pulled EventBlock {} contains Document '{doc_key}' (scope {scope:?}) outside active SyncFilter",
                        block.cid
                    )));
                }
            }
            projected.push(ProjectedEventBlock::with_projection(
                block,
                sliced.projected_parents.clone(),
                sliced.compacted_anchors.clone(),
            ));
        }
        let report = self.db.load_projected_blocks_atomic(projected)?;

        with_immediate_tx(&self.db.conn, |conn| {
            let prev = read_last_pulled_seq(conn)?;
            if resp.next_seq > prev {
                upsert_meta_bytes(conn, META_LAST_PULLED_SEQ, &resp.next_seq.to_be_bytes())?;
            }
            Ok(())
        })?;
        Ok(report)
    }

    /// Applies synced [`AuthorityRecord`]s into `_loam_authority` atomically (`version >= existing`),
    /// incrementally promotes materialized rows and history blocks to `is_stable = 1`, retires
    /// superseded pre-horizon tips, and anchors `horizon_frontier` whenever `_loam/horizon`
    /// advances or supplies new frontier anchors.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if any record fails validation, `_loam/horizon` is deleted or would
    /// regress, or SQLite persistence fails.
    pub fn apply_records(&mut self, records: &[AuthorityRecord]) -> Result<(), LoamError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut parsed_horizon_rec: Option<(u64, HorizonState)> = None;
        for rec in records {
            rec.validate()?;
            if rec.key == AUTHORITY_HORIZON_KEY {
                if rec.deleted {
                    return Err(LoamError::Authority(
                        "cannot delete '_loam/horizon'".to_string(),
                    ));
                }
                let raw = rec.value.as_deref().ok_or_else(|| {
                    LoamError::Authority("live '_loam/horizon' record has NULL value".to_string())
                })?;
                let parsed: HorizonState = serde_json::from_str(raw).map_err(|e| {
                    LoamError::Authority(format!("invalid '_loam/horizon' JSON: {e}"))
                })?;
                if parsed.horizon_hlc.physical_ms == u64::MAX {
                    return Err(LoamError::Core(CoreError::InvalidHlc(
                        "HLC physical_ms u64::MAX is reserved".to_string(),
                    )));
                }
                if parsed_horizon_rec
                    .as_ref()
                    .is_none_or(|(prev_v, _)| rec.version >= *prev_v)
                {
                    parsed_horizon_rec = Some((rec.version, parsed));
                }
            }
        }

        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                let (old_version, old_horizon) = read_horizon_row(conn)?;
                let old_hlc = old_horizon.as_ref().map_or(Hlc::ZERO, |h| h.horizon_hlc);

                let mut preserve_horizon_value: Option<String> = None;
                if let Some((new_ver, ref new_horizon)) = parsed_horizon_rec
                    && new_ver >= old_version.unwrap_or(0)
                    && new_horizon.horizon_hlc < old_hlc
                {
                    if old_version == Some(0)
                        && let Some(ref existing) = old_horizon
                    {
                        preserve_horizon_value =
                            Some(serde_json::to_string(existing).map_err(|e| {
                                LoamError::Authority(format!(
                                    "failed to serialize HorizonState: {e}"
                                ))
                            })?);
                    } else {
                        return Err(LoamError::Authority(format!(
                            "cannot regress Stability Horizon from {:?} to {:?}",
                            old_hlc, new_horizon.horizon_hlc
                        )));
                    }
                }

                {
                    let mut stmt = conn.prepare_cached(
                        "INSERT INTO _loam_authority (key, version, deleted, value)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(key) DO UPDATE SET
                             version = excluded.version,
                             deleted = excluded.deleted,
                             value = excluded.value
                         WHERE excluded.version >= _loam_authority.version",
                    )?;
                    for rec in records {
                        let version_i64 = i64::try_from(rec.version).map_err(|_| {
                            LoamError::Authority(format!(
                                "AuthorityRecord version {} exceeds i64::MAX",
                                rec.version
                            ))
                        })?;
                        let val_override = if rec.key == AUTHORITY_HORIZON_KEY {
                            preserve_horizon_value.as_deref().or(rec.value.as_deref())
                        } else {
                            rec.value.as_deref()
                        };
                        stmt.execute(params![
                            rec.key,
                            version_i64,
                            i64::from(rec.deleted),
                            val_override,
                        ])?;
                    }
                }

                let (_, updated_horizon) = read_horizon_row(conn)?;
                let Some(updated) = updated_horizon else {
                    return Ok(None);
                };
                let new_hlc = updated.horizon_hlc;
                let canon_frontier = canonicalize_cids(&updated.horizon_frontier);
                if new_hlc > old_hlc && new_hlc > Hlc::ZERO {
                    let doc_meta = db
                        .cache
                        .doc_meta
                        .ensure_loaded(|| DocMetaStore::load(conn))?;
                    project_horizon_stability_in_tx(conn, &db.catalog, doc_meta, new_hlc)?;
                    let (next_frontier, should_retire) = LoamDb::apply_horizon_frontier_in_tx(
                        conn,
                        db.reactor.known_hlcs(),
                        new_hlc,
                        Hlc::ZERO,
                        &canon_frontier,
                    )?;
                    return Ok(Some((
                        new_hlc,
                        canon_frontier,
                        next_frontier,
                        should_retire,
                    )));
                }
                if new_hlc == old_hlc && !canon_frontier.is_empty() {
                    let (next_frontier, should_retire) = LoamDb::apply_horizon_frontier_in_tx(
                        conn,
                        db.reactor.known_hlcs(),
                        new_hlc,
                        Hlc::ZERO,
                        &canon_frontier,
                    )?;
                    if should_retire {
                        return Ok(Some((new_hlc, canon_frontier, next_frontier, true)));
                    }
                }
                Ok(None)
            },
            |db, update| {
                if let Some((hlc, canon_frontier, next_frontier, should_retire)) = update {
                    db.cache.frontier = next_frontier;
                    if should_retire {
                        db.reactor.seed_anchors(hlc, canon_frontier);
                    }
                    db.cache.hlc.observe(hlc);
                }
                Ok(())
            },
        )
    }

    /// Updates `_loam/horizon` in `_loam_authority`, projects `is_stable = 1`, retires superseded
    /// pre-horizon tips, and anchors `horizon.horizon_frontier` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if `horizon.horizon_hlc` regresses behind the stored
    /// horizon, or [`LoamError`] if SQLite or CRDT stamp re-encoding fails.
    pub fn apply_horizon(&mut self, horizon: HorizonState) -> Result<(), LoamError> {
        self.apply_horizon_with_cut(horizon, Hlc::ZERO)
    }

    /// Atomically updates `_loam/horizon` in `_loam_authority`, projects `is_stable = 1` across
    /// replicated rows and history, retires superseded pre-horizon tips from
    /// **MaterializedFrontier**, records `horizon.horizon_frontier` as **Compacted Boundary
    /// Anchor**s, and advances `last_cut_hlc` / local [`Hlc`] to
    /// `max(local_hlc, cut_hlc, horizon.horizon_hlc)`.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{Hlc, HorizonState, NodeId};
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// let h = HorizonState {
    ///     horizon_hlc: Hlc::new(10, 0),
    ///     sealed_hlc: Hlc::new(10, 0),
    ///     sealed_seq: 1,
    ///     horizon_frontier: Vec::new(),
    /// };
    /// db.authority().apply_horizon_with_cut(h, Hlc::new(20, 0)).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if `horizon.horizon_hlc` regresses behind the stored
    /// horizon, [`LoamError::Core`] if either HLC uses reserved `u64::MAX`, or [`LoamError`] if
    /// SQLite or CRDT stamp re-encoding fails.
    pub fn apply_horizon_with_cut(
        &mut self,
        horizon: HorizonState,
        cut_hlc: Hlc,
    ) -> Result<(), LoamError> {
        if horizon.horizon_hlc.physical_ms == u64::MAX || cut_hlc.physical_ms == u64::MAX {
            return Err(LoamError::Core(CoreError::InvalidHlc(
                "HLC physical_ms u64::MAX is reserved".to_string(),
            )));
        }
        let horizon_json = serde_json::to_string(&horizon)
            .map_err(|e| LoamError::Authority(format!("failed to serialize HorizonState: {e}")))?;
        let canon_frontier = canonicalize_cids(&horizon.horizon_frontier);

        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                let (existing_version, existing_horizon) = read_horizon_row(conn)?;
                let old_hlc = existing_horizon.map_or(Hlc::ZERO, |h| h.horizon_hlc);
                if horizon.horizon_hlc < old_hlc {
                    return Err(LoamError::Authority(format!(
                        "cannot regress Stability Horizon from {:?} to {:?}",
                        old_hlc, horizon.horizon_hlc
                    )));
                }

                let store_version = existing_version.unwrap_or(0);
                let version_i64 = i64::try_from(store_version).map_err(|_| {
                    LoamError::Authority(format!(
                        "horizon record version {store_version} exceeds i64::MAX"
                    ))
                })?;
                conn.execute(
                    "INSERT INTO _loam_authority (key, version, deleted, value)
                     VALUES (?1, ?2, 0, ?3)
                     ON CONFLICT(key) DO UPDATE SET
                         version = excluded.version,
                         deleted = 0,
                         value = excluded.value",
                    params![AUTHORITY_HORIZON_KEY, version_i64, horizon_json],
                )?;

                if horizon.horizon_hlc > Hlc::ZERO {
                    let doc_meta = db
                        .cache
                        .doc_meta
                        .ensure_loaded(|| DocMetaStore::load(conn))?;
                    project_horizon_stability_in_tx(
                        conn,
                        &db.catalog,
                        doc_meta,
                        horizon.horizon_hlc,
                    )?;
                }

                LoamDb::apply_horizon_frontier_in_tx(
                    conn,
                    db.reactor.known_hlcs(),
                    horizon.horizon_hlc,
                    cut_hlc,
                    &canon_frontier,
                )
            },
            |db, (next_frontier, should_retire)| {
                db.cache.frontier = next_frontier;
                if should_retire {
                    db.reactor
                        .seed_anchors(horizon.horizon_hlc, canon_frontier.clone());
                }
                db.cache.hlc.observe(horizon.horizon_hlc.max(cut_hlc));
                Ok(())
            },
        )
    }

    pub(super) fn with_authority_write_tx_post<T, U>(
        &mut self,
        f: impl FnOnce(&mut LoamDb) -> Result<T, LoamError>,
        post_commit: impl FnOnce(&mut LoamDb, T) -> Result<U, LoamError>,
    ) -> Result<U, LoamError> {
        self.db.conn.execute_batch("BEGIN IMMEDIATE;")?;
        match f(self.db) {
            Ok(val) => {
                if let Err(err) = self.db.conn.execute_batch("COMMIT;") {
                    let _ = self.db.conn.execute_batch("ROLLBACK;");
                    self.db.recover_after_rollback();
                    return Err(LoamError::Sqlite(err));
                }
                post_commit(self.db, val)
            }
            Err(err) => {
                let _ = self.db.conn.execute_batch("ROLLBACK;");
                self.db.recover_after_rollback();
                Err(err)
            }
        }
    }

    /// Clears all `_loam_authority` rows and removes `authority_id`,
    /// `authority_last_pulled_seq`, and `authority_last_pushed_hlc` from `_loam_meta` atomically
    /// while leaving all local **Present Table**s, history, and **MST** state intact.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::PartialSyncRequiresAuthority`] if called in `SyncMode::Partial` (use
    /// [`Self::leave_and_reset_to_full`] instead), or [`LoamError::Sqlite`] if the SQLite
    /// transaction fails.
    pub fn leave(&mut self) -> Result<(), LoamError> {
        if self.db.sync_mode().is_partial() {
            return Err(LoamError::PartialSyncRequiresAuthority(
                "cannot leave() in SyncMode::Partial; use leave_and_reset_to_full()".to_string(),
            ));
        }
        with_immediate_tx(&self.db.conn, |conn| {
            conn.execute("DELETE FROM _loam_authority", [])?;
            delete_meta_keys(
                conn,
                &[
                    META_AUTHORITY_ID,
                    META_LAST_PULLED_SEQ,
                    META_LAST_PUSHED_HLC,
                ],
            )?;
            Ok(())
        })
    }

    /// Atomically leaves the pinned **Authority**, clears all **Authority** metadata (including
    /// `partial_bootstrapped`, horizon anchors, and cursors), clears all replicated **Present
    /// Table**s, `_loam_dormant_state`, `_loam_history_log`, and `_loam_rejected_log`, resets the
    /// **MST** empty, and transitions the replica back to `SyncMode::Full` while preserving
    /// local-only (`replicated = false`) **Collection**s.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{NodeId, SyncMode};
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// db.authority().leave_and_reset_to_full().unwrap();
    /// assert_eq!(db.sync_mode(), &SyncMode::Full);
    /// assert!(!db.is_partial_bootstrapped());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite reset or **MST** initialization fails.
    pub fn leave_and_reset_to_full(&mut self) -> Result<(), LoamError> {
        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                let doc_meta = db
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;

                conn.execute("DELETE FROM _loam_authority", [])?;
                delete_meta_keys(
                    conn,
                    &[
                        META_AUTHORITY_ID,
                        META_LAST_PULLED_SEQ,
                        META_LAST_PUSHED_HLC,
                        META_LAST_COMPACTED_HLC,
                        META_LAST_CUT_HLC,
                        META_COMPACTED_FRONTIER,
                        META_COMPACTED_ANCHORS,
                        META_PARTIAL_BOOTSTRAPPED,
                    ],
                )?;

                for schema in db.catalog.schemas().values().filter(|s| s.replicated) {
                    let sql = format!("DELETE FROM \"{}\"", schema.name);
                    conn.execute(&sql, [])?;
                }
                conn.execute("DELETE FROM _loam_dormant_state", [])?;
                conn.execute("DELETE FROM _loam_history_log", [])?;
                conn.execute("DELETE FROM _loam_rejected_log", [])?;

                save_frontier(conn, &BTreeSet::new())?;
                save_sync_mode(conn, &SyncMode::Full)?;
                init_mst_tables(conn, true)?;
                let empty_mst = reset_mst_empty_in_tx(conn)?;
                doc_meta.has_dormant = false;
                Ok(empty_mst)
            },
            |db, empty_mst| {
                db.mst.replace(empty_mst);
                db.cache.frontier.clear();
                db.reactor
                    .reset_from_bootstrap(Hlc::ZERO, std::iter::empty(), std::iter::empty());
                db.set_sync_mode_in_memory(SyncMode::Full)?;
                db.set_partial_bootstrapped_in_memory(false)?;
                Ok(())
            },
        )
    }
}

fn decode_authority_row(
    row: (String, i64, i64, Option<String>),
) -> Result<AuthorityRecord, LoamError> {
    let (key, raw_version, raw_deleted, value) = row;
    let version = u64::try_from(raw_version).map_err(|_| {
        LoamError::Authority(format!(
            "negative version {raw_version} for key '{key}' in _loam_authority"
        ))
    })?;
    let rec = AuthorityRecord {
        key,
        version,
        deleted: raw_deleted != 0,
        value,
    };
    rec.validate()?;
    Ok(rec)
}

fn read_authority_id(conn: &Connection) -> Result<Option<String>, LoamError> {
    let Some(bytes) = load_meta_bytes(conn, META_AUTHORITY_ID)? else {
        return Ok(None);
    };
    let id = String::from_utf8(bytes)
        .map_err(|e| LoamError::Authority(format!("corrupted authority_id in _loam_meta: {e}")))?;
    Ok(Some(id))
}

pub(super) fn read_last_pulled_seq(conn: &Connection) -> Result<u64, LoamError> {
    let Some(bytes) = load_meta_bytes(conn, META_LAST_PULLED_SEQ)? else {
        return Ok(0);
    };
    let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
        LoamError::Authority(format!(
            "malformed authority_last_pulled_seq ({} bytes)",
            bytes.len()
        ))
    })?;
    Ok(u64::from_be_bytes(arr))
}

pub(super) fn read_last_pushed_hlc(conn: &Connection) -> Result<Hlc, LoamError> {
    let Some(bytes) = load_meta_bytes(conn, META_LAST_PUSHED_HLC)? else {
        return Ok(Hlc::ZERO);
    };
    Ok(Hlc::from_slice(&bytes)?)
}

fn pin_authority_id_in_tx(conn: &Connection, authority_id: &str) -> Result<(), LoamError> {
    if let Some(existing) = read_authority_id(conn)? {
        if existing != authority_id {
            return Err(LoamError::Authority(format!(
                "replica is pinned to authority_id '{existing}', cannot use '{authority_id}' without leave()"
            )));
        }
        return Ok(());
    }
    upsert_meta_bytes(conn, META_AUTHORITY_ID, authority_id.as_bytes())
}

pub(super) fn read_horizon_row(
    conn: &Connection,
) -> Result<(Option<u64>, Option<HorizonState>), LoamError> {
    let reader = LoamAuthorityReader::new(conn);
    let Some(rec) = reader.consensus_get(AUTHORITY_HORIZON_KEY)? else {
        return Ok((None, None));
    };
    let version = rec.version;
    if rec.deleted {
        return Ok((Some(version), None));
    }
    let raw = rec.value.ok_or_else(|| {
        LoamError::Authority("live '_loam/horizon' record has NULL value".to_string())
    })?;
    let parsed: HorizonState = serde_json::from_str(&raw)
        .map_err(|e| LoamError::Authority(format!("invalid '_loam/horizon' JSON: {e}")))?;
    Ok((Some(version), Some(parsed)))
}

// TODO: Drop stored `is_stable` flags across `_loam_history_log`, Present Tables (`_loam_flags` /
// `_loam_deltas`), `DocStamps`/`DocState`/`MapStampNode`, and `_loam_dormant_state`, deriving
// stability from `hlc_ts <= _loam_meta['stable_horizon_hlc']` instead. This turns `apply_horizon`
// from an O(N) multi-table sweep into O(1) and lets `<collection>_meta` compare 10-byte BE HLC
// blobs in SQL with zero UDFs. Edge cases to handle:
// 1. Preserve `_loam_meta['stable_horizon_hlc']` across `leave()` (clear only on
//    `leave_and_reset_to_full()`).
// 2. Quarantine tentative P2P blocks with `hlc_ts <= stable_horizon_hlc` immediately once set
//    (not only after compaction) so unratified pre-horizon blocks are never treated as stable.
// 3. Omit `stable_horizon_hlc` when horizon is `Hlc::ZERO` so zero/empty rows are not marked stable.
fn project_horizon_stability_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut DocMetaStore,
    horizon: Hlc,
) -> Result<(), LoamError> {
    let horizon_bytes = horizon.to_bytes();

    // 1. Mark all history blocks at or below the Stability Horizon as causally stable.
    {
        let mut stmt = conn.prepare_cached(
            "UPDATE _loam_history_log
             SET is_stable = 1
             WHERE hlc_ts <= ?1 AND is_stable = 0",
        )?;
        stmt.execute(params![horizon_bytes.as_slice()])?;
    }

    // 2. Incrementally update replicated Present Tables for rows with `_loam_hlc <= T` and
    //    `(_loam_flags & 1) = 0`.
    let schemas: Vec<CollectionSchema> = catalog
        .schemas()
        .values()
        .filter(|s| s.replicated)
        .cloned()
        .collect();
    for schema in schemas {
        let (_, entry) = catalog.get_entry(&schema.name)?;
        let table = &schema.name;

        // Fast path: uniform rows (`_loam_deltas IS NULL`) share `_loam_hlc <= T` across all
        // stamped columns and carry no tombstones or map sub-keys.
        let fast_sql = format!(
            "UPDATE \"{table}\"
             SET \"{LOAM_FLAGS_COLUMN}\" = (\"{LOAM_FLAGS_COLUMN}\" | 1)
             WHERE \"{LOAM_HLC_COLUMN}\" <= ?1
               AND (\"{LOAM_FLAGS_COLUMN}\" & 1) = 0
               AND \"{LOAM_DELTAS_COLUMN}\" IS NULL"
        );
        conn.execute(&fast_sql, params![horizon_bytes.as_slice()])?;

        // Delta rows (`_loam_deltas IS NOT NULL`) decode inline stamps, promote stamps <= T, and
        // re-encode `_loam_flags` / `_loam_deltas`. Scan all rows with `(_loam_flags & 1) = 0` so
        // hot documents touched after `T` still promote pre-horizon fields and tombstones.
        let select_sql = format!(
            "SELECT \"{DOC_ID_COLUMN}\", \"{LOAM_HLC_COLUMN}\", \"{LOAM_PEER_COLUMN}\", \"{LOAM_FLAGS_COLUMN}\", \"{LOAM_DELTAS_COLUMN}\"
             FROM \"main\".\"{table}\"
             WHERE (\"{LOAM_FLAGS_COLUMN}\" & 1) = 0
               AND \"{LOAM_DELTAS_COLUMN}\" IS NOT NULL"
        );
        let rows: Vec<(String, InlineMetaRow)> = {
            let mut stmt = conn.prepare(&select_sql)?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })?;
            let mut out = Vec::new();
            for item in mapped {
                let (doc_id, hlc_vec, peer_id, flags, deltas) = item?;
                out.push((
                    doc_id,
                    InlineMetaRow {
                        base_hlc: Hlc::from_slice(&hlc_vec)?,
                        base_peer_id: PeerId(peer_id),
                        flags,
                        deltas: Some(deltas),
                    },
                ));
            }
            out
        };

        for (doc_id, inline) in rows {
            let mut stamps = doc_meta.decode_inline_stamps(conn, &inline, &schema)?;
            if stamps.mark_stable_up_to(horizon) {
                let updated = doc_meta.encode_inline_stamps(conn, &stamps, &schema)?;
                update_inline_meta_row(conn, &entry.update_inline_meta_sql, &doc_id, &updated)?;
            }
        }
    }

    // 3. Incrementally update tentative `_loam_dormant_state` rows (`is_stable = 0`) regardless
    //    of `updated_hlc` so hot dormant documents also flatten pre-horizon entries.
    if doc_meta.has_dormant {
        let dormant_rows: Vec<(i64, String, Vec<u8>)> = {
            let mut stmt = conn.prepare_cached(
                "SELECT collection_id, doc_id, state_blob
                 FROM _loam_dormant_state
                 WHERE is_stable = 0",
            )?;
            let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item?);
            }
            out
        };

        if !dormant_rows.is_empty() {
            let mut upd_stmt = conn.prepare_cached(
                "UPDATE _loam_dormant_state
                 SET is_stable = ?1, state_blob = ?2
                 WHERE collection_id = ?3 AND doc_id = ?4",
            )?;
            for (col_id, doc_id, blob) in dormant_rows {
                let mut state = DocState::from_bytes(&blob)?;
                if state.mark_stable_up_to(horizon) {
                    let is_stable = i64::from(state.is_all_stable());
                    let new_blob = state.to_bytes()?;
                    upd_stmt.execute(params![is_stable, new_blob, col_id, doc_id])?;
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use loam_core::{Cid, Hlc, HorizonState, NodeId};

    use crate::LoamDb;
    use crate::storage::{META_LAST_COMPACTED_HLC, META_LAST_CUT_HLC, load_meta_bytes};

    #[test]
    fn apply_horizon_with_cut_rolls_back_atomically_on_mid_tx_failure() {
        let mut db = LoamDb::open_in_memory(NodeId([0x77; 32])).expect("open");
        let anchor_a = Cid([0xA1; 32]);
        let initial_horizon = HorizonState {
            horizon_hlc: Hlc::new(10, 0),
            sealed_hlc: Hlc::new(10, 0),
            sealed_seq: 1,
            horizon_frontier: vec![anchor_a],
        };
        db.authority()
            .apply_horizon_with_cut(initial_horizon.clone(), Hlc::new(15, 0))
            .expect("initial apply_horizon_with_cut");

        let before_frontier = db.sync().frontier().clone();
        let before_compacted = load_meta_bytes(&db.conn, META_LAST_COMPACTED_HLC)
            .expect("read compacted hlc")
            .expect("compacted hlc set");
        let before_cut = load_meta_bytes(&db.conn, META_LAST_CUT_HLC)
            .expect("read cut hlc")
            .expect("cut hlc set");

        // Abort mid-transaction when updating `_loam_meta['last_cut_hlc']`, after `_loam_authority`
        // and `materialized_frontier` have already been mutated inside the transaction.
        db.conn
            .execute_batch(
                "CREATE TRIGGER fail_cut_hlc BEFORE UPDATE ON _loam_meta
                 WHEN NEW.key = 'last_cut_hlc'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected mid-tx failure');
                 END;",
            )
            .expect("create trigger");

        let anchor_b = Cid([0xB2; 32]);
        let next_horizon = HorizonState {
            horizon_hlc: Hlc::new(30, 0),
            sealed_hlc: Hlc::new(30, 0),
            sealed_seq: 2,
            horizon_frontier: vec![anchor_b],
        };
        let err = db
            .authority()
            .apply_horizon_with_cut(next_horizon, Hlc::new(40, 0))
            .expect_err("must roll back on trigger abort");
        assert!(err.to_string().contains("injected mid-tx failure"));

        assert_eq!(
            db.authority().horizon().expect("read horizon"),
            Some(initial_horizon),
            "_loam_authority must roll back to prior horizon"
        );
        assert_eq!(
            db.sync().frontier(),
            before_frontier,
            "in-memory and persisted frontier must remain unchanged"
        );
        assert_eq!(
            load_meta_bytes(&db.conn, META_LAST_COMPACTED_HLC)
                .expect("read compacted hlc")
                .expect("compacted hlc present"),
            before_compacted,
            "last_compacted_hlc must roll back"
        );
        assert_eq!(
            load_meta_bytes(&db.conn, META_LAST_CUT_HLC)
                .expect("read cut hlc")
                .expect("cut hlc present"),
            before_cut,
            "last_cut_hlc must roll back"
        );
    }

    #[test]
    fn repeated_apply_horizon_at_unchanged_state_preserves_opaque_post_horizon_frontier_tip() {
        use std::sync::Arc;

        use loam_core::{
            BootstrapResponse, CollectionFilter, CoreError, EncryptionContext, MapKey,
            PayloadCipher, SyncFilter, SyncMode,
        };

        use crate::LoamConfig;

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

        let filter = SyncFilter::partial(vec![CollectionFilter::whole("tasks").unwrap()]).unwrap();
        let mut db = LoamDb::open_in_memory_with_config(
            LoamConfig::new(NodeId([0x42; 32]))
                .with_sync_mode(SyncMode::partial(filter).unwrap())
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("open partial");

        let horizon_tip = Cid([0x11; 32]);
        let opaque_post_tip = Cid([0x22; 32]);
        db.authority()
            .cold_start_from_bootstrap(&[BootstrapResponse {
                cut_seq: 5,
                cut_hlc: Hlc::new(2_000, 0),
                horizon_hlc: Hlc::new(1_000, 0),
                horizon_frontier: vec![horizon_tip],
                frontier: vec![opaque_post_tip],
                boundary_anchors: vec![],
                chunks: vec![],
                docs: vec![],
                next_cursor: None,
            }])
            .expect("bootstrap");

        assert_eq!(db.sync().frontier(), vec![opaque_post_tip]);

        // Repeated heartbeat carrying unchanged (horizon_hlc, horizon_frontier) must not drop
        // opaque_post_tip even though it is absent from _loam_history_log / known_hlcs.
        let unchanged = HorizonState {
            horizon_hlc: Hlc::new(1_000, 0),
            sealed_hlc: Hlc::new(1_000, 0),
            sealed_seq: 5,
            horizon_frontier: vec![horizon_tip],
        };
        db.authority()
            .apply_horizon(unchanged.clone())
            .expect("repeated apply_horizon");
        assert_eq!(db.sync().frontier(), vec![opaque_post_tip]);

        let rec = loam_core::AuthorityRecord::live(
            loam_core::AUTHORITY_HORIZON_KEY,
            2,
            serde_json::to_string(&unchanged).unwrap(),
        )
        .unwrap();
        db.authority()
            .apply_records(&[rec])
            .expect("repeated apply_records");
        assert_eq!(db.sync().frontier(), vec![opaque_post_tip]);
    }
}
