mod snapshot;

use std::sync::Arc;

use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_PROTOCOL_VERSION, AUTHORITY_SNAPSHOT_KEY, AuthorityRecord,
    ConsensusAckRequest, EventBlock, Hlc, HorizonState, JoinNodeRequest, JoinNodeResponse,
    RelayBlockEnvelope, RelayPullResponse, RelayPushRequest, SnapshotMeta,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::doc_state::{DocState, InlineMetaRow, PeerId};
use crate::engine::LoamDb;
use crate::error::LoamError;
use crate::schema::{
    CollectionSchema, DOC_ID_COLUMN, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COLUMN, LOAM_HLC_COLUMN,
    LOAM_PEER_COLUMN,
};
use crate::storage::{
    CollectionCatalog, DocMetaStore, delete_meta_keys, load_history_blocks_after_hlc,
    load_meta_bytes, load_rejected_blocks, update_inline_meta_row, upsert_meta_bytes,
    with_immediate_tx,
};
use crate::sync::IngestReport;

pub use snapshot::{CompactionReport, FastForwardReport};

const META_AUTHORITY_ID: &str = "authority_id";
const META_LAST_PULLED_SEQ: &str = "authority_last_pulled_seq";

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

    /// Returns the latest [`SnapshotMeta`] stored under `_loam/snapshot` in `_loam_authority`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains malformed JSON.
    pub fn snapshot_meta(&self) -> Result<Option<SnapshotMeta>, LoamError> {
        let Some(rec) = self.consensus_get(AUTHORITY_SNAPSHOT_KEY)? else {
            return Ok(None);
        };
        if rec.deleted {
            return Ok(None);
        }
        let raw = rec.value.ok_or_else(|| {
            LoamError::Authority("live '_loam/snapshot' record has NULL value".to_string())
        })?;
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|e| LoamError::Authority(format!("invalid '_loam/snapshot' JSON: {e}")))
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

    /// Returns the latest [`SnapshotMeta`] stored under `_loam/snapshot` in `_loam_authority`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_authority` cannot be queried or contains malformed JSON.
    pub fn snapshot_meta(&self) -> Result<Option<SnapshotMeta>, LoamError> {
        self.as_reader().snapshot_meta()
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
        let _write_guard = self.db.reactor.lock_write();
        with_immediate_tx(&self.db.conn, |conn| {
            pin_authority_id_in_tx(conn, authority_id)
        })
    }

    /// Builds a [`RelayPushRequest`] containing all local/relayed **EventBlock**s strictly above
    /// the current `horizon_hlc` in ascending `(hlc_ts, cid)` order, or `None` if none qualify.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if `_loam_history_log` or binary block encoding fails.
    pub fn prepare_push(&self) -> Result<Option<RelayPushRequest>, LoamError> {
        let horizon_hlc = self.horizon()?.map_or(Hlc::ZERO, |h| h.horizon_hlc);
        let blocks = load_history_blocks_after_hlc(&self.db.conn, horizon_hlc)?;
        if blocks.is_empty() {
            return Ok(None);
        }
        let mut envelopes = Vec::with_capacity(blocks.len());
        for block in &blocks {
            envelopes.push(RelayBlockEnvelope::from_event_block(block)?);
        }
        Ok(Some(RelayPushRequest {
            node_id: self.db.config().node_id,
            blocks: envelopes,
        }))
    }

    /// Builds a [`JoinNodeRequest`] reflecting this replica's current `horizon_hlc`,
    /// `snapshot_sha256`, `pushed_hlc`, and `pulled_seq`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if Authority metadata or history HLC queries fail.
    pub fn prepare_join(&self) -> Result<JoinNodeRequest, LoamError> {
        let horizon_hlc = self.horizon()?.map_or(Hlc::ZERO, |h| h.horizon_hlc);
        let snapshot_sha256 = self.snapshot_meta()?.map(|s| s.snapshot_sha256);
        let pushed_hlc = self.db.current_hlc()?.max(horizon_hlc);
        let pulled_seq = self.last_pulled_seq()?;
        Ok(JoinNodeRequest {
            protocol_version: AUTHORITY_PROTOCOL_VERSION,
            horizon_hlc,
            snapshot_sha256,
            pushed_hlc,
            pulled_seq,
        })
    }

    /// Builds a [`ConsensusAckRequest`] reporting this replica's `(pushed_hlc, pulled_seq)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if Authority metadata or history HLC queries fail.
    pub fn prepare_ack(&self) -> Result<ConsensusAckRequest, LoamError> {
        let horizon_hlc = self.horizon()?.map_or(Hlc::ZERO, |h| h.horizon_hlc);
        let pushed_hlc = self.db.current_hlc()?.max(horizon_hlc);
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

    /// Verifies, ingests, and materializes a [`RelayPullResponse`] atomically and advances the
    /// persisted `authority_last_pulled_seq` cursor to `max(prev, resp.next_seq)`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if any envelope fails decoding/CID verification, causal validation
    /// fails, or SQLite persistence fails.
    pub fn apply_relay_blocks(
        &mut self,
        resp: &RelayPullResponse,
    ) -> Result<IngestReport, LoamError> {
        let mut blocks: Vec<EventBlock> = Vec::with_capacity(resp.blocks.len());
        for env in &resp.blocks {
            blocks.push(env.decode_event_block()?);
        }
        let report = self.db.load_blocks_atomic(blocks)?;

        let _write_guard = self.db.reactor.lock_write();
        with_immediate_tx(&self.db.conn, |conn| {
            let prev = read_last_pulled_seq(conn)?;
            if resp.next_seq > prev {
                upsert_meta_bytes(conn, META_LAST_PULLED_SEQ, &resp.next_seq.to_be_bytes())?;
            }
            Ok(())
        })?;
        Ok(report)
    }

    /// Applies synced [`AuthorityRecord`]s into `_loam_authority` atomically (`version >= existing`)
    /// and incrementally promotes materialized rows and history blocks to `is_stable = 1` whenever
    /// `_loam/horizon` advances.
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
                if parsed_horizon_rec
                    .as_ref()
                    .is_none_or(|(prev_v, _)| rec.version >= *prev_v)
                {
                    parsed_horizon_rec = Some((rec.version, parsed));
                }
            } else if rec.key == AUTHORITY_SNAPSHOT_KEY && !rec.deleted {
                let raw = rec.value.as_deref().ok_or_else(|| {
                    LoamError::Authority("live '_loam/snapshot' record has NULL value".to_string())
                })?;
                let _: SnapshotMeta = serde_json::from_str(raw).map_err(|e| {
                    LoamError::Authority(format!("invalid '_loam/snapshot' JSON: {e}"))
                })?;
            }
        }

        let advanced_hlc = self.with_authority_write_tx(|db| {
            let conn = &db.conn;
            let (old_version, old_horizon) = read_horizon_row(conn)?;
            let old_hlc = old_horizon.map_or(Hlc::ZERO, |h| h.horizon_hlc);

            if let Some((new_ver, new_horizon)) = parsed_horizon_rec
                && new_ver >= old_version.unwrap_or(0)
                && new_horizon.horizon_hlc < old_hlc
            {
                return Err(LoamError::Authority(format!(
                    "cannot regress Stability Horizon from {:?} to {:?}",
                    old_hlc, new_horizon.horizon_hlc
                )));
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
                    stmt.execute(params![
                        rec.key,
                        version_i64,
                        i64::from(rec.deleted),
                        rec.value.as_deref(),
                    ])?;
                }
            }

            let (_, updated_horizon) = read_horizon_row(conn)?;
            let new_hlc = updated_horizon.map_or(Hlc::ZERO, |h| h.horizon_hlc);
            if new_hlc > old_hlc && new_hlc > Hlc::ZERO {
                let doc_meta = db
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;
                project_horizon_stability_in_tx(conn, &db.catalog, doc_meta, new_hlc)?;
                return Ok(Some(new_hlc));
            }
            Ok(None)
        })?;
        if let Some(hlc) = advanced_hlc {
            self.db.cache.hlc.observe(hlc);
        }
        Ok(())
    }

    /// Updates `_loam/horizon` in `_loam_authority` and incrementally projects `is_stable = 1`
    /// across `_loam_history_log`, live replicated **Present Table** rows (`_loam_hlc <= T`), and
    /// `_loam_dormant_state`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if `horizon.horizon_hlc` regresses behind the stored
    /// horizon, or [`LoamError`] if SQLite or CRDT stamp re-encoding fails.
    pub fn apply_horizon(&mut self, horizon: HorizonState) -> Result<(), LoamError> {
        let horizon_json = serde_json::to_string(&horizon)
            .map_err(|e| LoamError::Authority(format!("failed to serialize HorizonState: {e}")))?;

        self.with_authority_write_tx(|db| {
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
                project_horizon_stability_in_tx(conn, &db.catalog, doc_meta, horizon.horizon_hlc)?;
            }
            Ok(())
        })?;
        self.db.cache.hlc.observe(horizon.horizon_hlc);
        Ok(())
    }

    pub(super) fn with_authority_write_tx<T>(
        &mut self,
        f: impl FnOnce(&mut LoamDb) -> Result<T, LoamError>,
    ) -> Result<T, LoamError> {
        let reactor = Arc::clone(&self.db.reactor);
        let _write_guard = reactor.lock_write();
        self.db.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let tx_res = (|| -> Result<T, LoamError> {
            self.db.sync_from_worker_in_tx()?;
            f(self.db)
        })();
        match tx_res {
            Ok(val) => {
                if let Err(err) = self.db.conn.execute_batch("COMMIT;") {
                    let _ = self.db.conn.execute_batch("ROLLBACK;");
                    self.db.recover_after_rollback();
                    return Err(LoamError::Sqlite(err));
                }
                Ok(val)
            }
            Err(err) => {
                let _ = self.db.conn.execute_batch("ROLLBACK;");
                self.db.recover_after_rollback();
                Err(err)
            }
        }
    }

    /// Clears all `_loam_authority` rows and removes `authority_id` and
    /// `authority_last_pulled_seq` from `_loam_meta` atomically while leaving all local
    /// **Present Table**s, history, and **MST** state intact.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Sqlite`] if the SQLite transaction fails.
    pub fn leave(&mut self) -> Result<(), LoamError> {
        let _write_guard = self.db.reactor.lock_write();
        with_immediate_tx(&self.db.conn, |conn| {
            conn.execute("DELETE FROM _loam_authority", [])?;
            delete_meta_keys(conn, &[META_AUTHORITY_ID, META_LAST_PULLED_SEQ])?;
            Ok(())
        })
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

fn read_last_pulled_seq(conn: &Connection) -> Result<u64, LoamError> {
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
        // re-encode `_loam_flags` / `_loam_deltas`.
        let select_sql = format!(
            "SELECT \"{DOC_ID_COLUMN}\", \"{LOAM_HLC_COLUMN}\", \"{LOAM_PEER_COLUMN}\", \"{LOAM_FLAGS_COLUMN}\", \"{LOAM_DELTAS_COLUMN}\"
             FROM \"{table}\"
             WHERE \"{LOAM_HLC_COLUMN}\" <= ?1
               AND (\"{LOAM_FLAGS_COLUMN}\" & 1) = 0
               AND \"{LOAM_DELTAS_COLUMN}\" IS NOT NULL"
        );
        let rows: Vec<(String, InlineMetaRow)> = {
            let mut stmt = conn.prepare(&select_sql)?;
            let mapped = stmt.query_map(params![horizon_bytes.as_slice()], |r| {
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

    // 3. Incrementally update `_loam_dormant_state` rows with `updated_hlc <= T` and `is_stable = 0`.
    if doc_meta.has_dormant {
        let dormant_rows: Vec<(i64, String, Vec<u8>)> = {
            let mut stmt = conn.prepare_cached(
                "SELECT collection_id, doc_id, state_blob
                 FROM _loam_dormant_state
                 WHERE updated_hlc <= ?1 AND is_stable = 0",
            )?;
            let mapped = stmt.query_map(params![horizon_bytes.as_slice()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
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
