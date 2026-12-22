use std::collections::{BTreeMap, BTreeSet, HashSet};

use loam_core::codec::decode_parents;
use loam_core::{
    AUTHORITY_HORIZON_KEY, BootstrapResponse, Cid, CollectionFilter, CompactedDocCheckpointRequest,
    DOMAIN_TAG_CHECKPOINT, DocOp, DocOpMeta, EncryptionContext, EventBlock, Hlc, HorizonState, Id,
    LoamMap, LwwStamp, PayloadCipher, RelayPullResponse, SyncFilter, SyncMode, Value,
    compute_checkpoint_cid, compute_payload_commitment, encode_doc_op_bytes, generate_random_nonce,
};
use rusqlite::{Connection, params};

use super::{
    LoamAuthority, META_LAST_PULLED_SEQ, META_LAST_PUSHED_HLC, read_horizon_row,
    read_last_pulled_seq, read_last_pushed_hlc,
};
use crate::doc_state::{DocState, FieldWinner, MapEntryState, MapState, merge_stamp_slot};
use crate::error::LoamError;
use crate::mst_store::reset_mst_empty_in_tx;
use crate::reactor::validate_and_capture_remote_scope;
use crate::schema::{CollectionSchema, DOC_ID_COLUMN};
use crate::storage::{
    CatalogEntry, CollectionCatalog, DocMetaStore, META_COMPACTED_ANCHORS, META_COMPACTED_FRONTIER,
    canonicalize_cids, decode_stored_ops_blob, history_contains_cid,
    insert_history_block_with_projected_parents, insert_rejected_block_in_tx, load_frontier,
    load_has_dormant, load_last_compacted_hlc, load_last_cut_hlc, load_local_tentative_blocks,
    load_local_unpushed_blocks, merge_compacted_anchors, save_compacted_cids, save_frontier,
    save_last_compacted_hlc, save_last_cut_hlc, save_partial_bootstrapped, save_sync_mode,
    upsert_meta_bytes,
};

/// Summary returned by [`LoamAuthority::fast_forward_to_bootstrap`].
///
/// # Examples
///
/// ```
/// use loam_core::Hlc;
/// use loam_db::FastForwardReport;
///
/// let report = FastForwardReport {
///     horizon_hlc: Hlc::new(1_000, 0),
///     evicted_blocks: Vec::new(),
/// };
/// assert!(report.evicted_blocks.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastForwardReport {
    /// **Stability Horizon** restored by the Causal-Cut Bootstrap.
    pub horizon_hlc: Hlc,
    /// Local tentative and unpushed **EventBlock**s archived into `_loam_rejected_log` during
    /// fast-forward reset so the host application can inspect or replay user intent cleanly above
    /// `horizon_hlc`.
    pub evicted_blocks: Vec<EventBlock>,
}

struct VerifiedBootstrapCut {
    cut_seq: u64,
    cut_hlc: Hlc,
    horizon_hlc: Hlc,
    horizon_frontier: Vec<Cid>,
    frontier: Vec<Cid>,
    boundary_anchors: Vec<Cid>,
    docs: BTreeMap<Id, DocState>,
}

impl VerifiedBootstrapCut {
    fn all_anchors(&self) -> Vec<Cid> {
        let mut anchors = Vec::with_capacity(
            self.horizon_frontier.len() + self.boundary_anchors.len() + self.frontier.len(),
        );
        anchors.extend_from_slice(&self.horizon_frontier);
        anchors.extend_from_slice(&self.boundary_anchors);
        anchors.extend_from_slice(&self.frontier);
        canonicalize_cids(&anchors)
    }
}

impl LoamAuthority<'_> {
    /// Cold-starts a clean replica from a complete paginated set of Causal-Cut Bootstrap
    /// [`BootstrapResponse`] pages (including empty `cut_seq = 0` **Authority** state).
    ///
    /// Decrypts and verifies every [`loam_core::BootstrapDocChunk`] against the configured
    /// [`PayloadCipher`], validates scope and filter invariants, projects live **Present Table**
    /// rows and dormant tombstones atomically, seeds reactor anchors, advances local [`Hlc`] to
    /// `max(local_hlc, cut_hlc, horizon_hlc)`, and sets `partial_bootstrapped = true` in
    /// `SyncMode::Partial`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.authority().cold_start_from_bootstrap(&[]).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`PayloadCipher`] is configured, `pages` is empty,
    /// pagination is incomplete, pinned cut headers disagree across pages, or the replica already
    /// holds replicated data/history/snapshots/horizon.
    pub fn cold_start_from_bootstrap(
        &mut self,
        pages: &[BootstrapResponse],
    ) -> Result<(), LoamError> {
        let cipher = self.db.require_cipher()?;
        let filter = self.db.sync_mode().filter().clone();
        let cut = validate_and_collect_bootstrap_pages(
            pages,
            cipher.as_ref(),
            &self.db.catalog,
            &filter,
        )?;
        let horizon_state = HorizonState {
            horizon_hlc: cut.horizon_hlc,
            sealed_hlc: cut.horizon_hlc,
            sealed_seq: cut.cut_seq,
            horizon_frontier: cut.horizon_frontier.clone(),
        };
        let horizon_json = serde_json::to_string(&horizon_state)
            .map_err(|e| LoamError::Authority(format!("failed to serialize HorizonState: {e}")))?;
        let is_partial = self.db.sync_mode().is_partial();
        let frontier_set: BTreeSet<Cid> = cut.frontier.iter().copied().collect();
        let all_anchors = cut.all_anchors();

        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                ensure_clean_cold_start_replica(conn, &db.catalog)?;
                let doc_meta = db
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;

                project_doc_states_in_tx(conn, &db.catalog, doc_meta, &cut.docs)?;
                persist_bootstrap_watermarks_in_tx(
                    conn,
                    &cut,
                    &frontier_set,
                    &all_anchors,
                    &horizon_json,
                    is_partial,
                )?;
                let empty_mst = if is_partial {
                    None
                } else {
                    Some(reset_mst_empty_in_tx(conn)?)
                };
                doc_meta.has_dormant = load_has_dormant(conn)?;
                Ok(empty_mst)
            },
            |db, empty_mst| {
                if let Some(mst) = empty_mst {
                    db.mst.replace(mst);
                }
                db.cache.frontier = frontier_set.clone();
                db.cache.hlc.observe(cut.horizon_hlc.max(cut.cut_hlc));
                db.reactor.reset_from_bootstrap(
                    cut.horizon_hlc,
                    all_anchors.clone(),
                    std::iter::empty(),
                );
                if is_partial {
                    db.set_partial_bootstrapped_in_memory(true)?;
                }
                Ok(())
            },
        )
    }

    /// Force-fast-forwards a lagging or permanently rejected replica (e.g., after a cross-scope
    /// `scope_conflict` push rejection) to a complete set of Causal-Cut Bootstrap
    /// [`BootstrapResponse`] pages.
    ///
    /// Archives all local unratified tentative and unpushed local **EventBlock**s into
    /// `_loam_rejected_log` (with reason `"fast_forward_evicted"`) and returns them in
    /// [`FastForwardReport`], replaces replicated **Present Table**s, `_loam_dormant_state`, and
    /// `_loam_history_log`, preserves `replicated = false` **Collection**s and `_loam_authority`
    /// app KV records, advances local [`Hlc`] to `max(local_hlc, cut_hlc, horizon_hlc)`, and sets
    /// `partial_bootstrapped = true` in `SyncMode::Partial`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.authority().fast_forward_to_bootstrap(&[]).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`PayloadCipher`] is configured, `pages` is invalid
    /// or incomplete, or `cut.horizon_hlc` regresses behind the stored horizon.
    pub fn fast_forward_to_bootstrap(
        &mut self,
        pages: &[BootstrapResponse],
    ) -> Result<FastForwardReport, LoamError> {
        let cipher = self.db.require_cipher()?;
        let filter = self.db.sync_mode().filter().clone();
        let cut = validate_and_collect_bootstrap_pages(
            pages,
            cipher.as_ref(),
            &self.db.catalog,
            &filter,
        )?;
        let horizon_state = HorizonState {
            horizon_hlc: cut.horizon_hlc,
            sealed_hlc: cut.horizon_hlc,
            sealed_seq: cut.cut_seq,
            horizon_frontier: cut.horizon_frontier.clone(),
        };
        let horizon_json = serde_json::to_string(&horizon_state)
            .map_err(|e| LoamError::Authority(format!("failed to serialize HorizonState: {e}")))?;
        let is_partial = self.db.sync_mode().is_partial();
        let local_node_id = self.db.config().node_id;
        let frontier_set: BTreeSet<Cid> = cut.frontier.iter().copied().collect();
        let all_anchors = cut.all_anchors();

        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                let (_, existing_horizon) = read_horizon_row(conn)?;
                let old_hlc = existing_horizon.map_or(Hlc::ZERO, |h| h.horizon_hlc);
                if cut.horizon_hlc < old_hlc {
                    return Err(LoamError::Authority(format!(
                        "cannot fast_forward_to_bootstrap behind stored Stability Horizon {:?} -> {:?}",
                        old_hlc, cut.horizon_hlc
                    )));
                }

                let last_pushed = read_last_pushed_hlc(conn)?;
                let mut evicted_map: BTreeMap<Cid, EventBlock> = BTreeMap::new();
                for block in load_local_tentative_blocks(conn, local_node_id)? {
                    evicted_map.entry(block.cid).or_insert(block);
                }
                for block in load_local_unpushed_blocks(conn, local_node_id, last_pushed)? {
                    evicted_map.entry(block.cid).or_insert(block);
                }
                let mut evicted_blocks: Vec<EventBlock> = evicted_map.into_values().collect();
                evicted_blocks.sort_unstable_by_key(|b| (b.hlc_ts, b.cid));
                for block in &evicted_blocks {
                    insert_rejected_block_in_tx(conn, block, "fast_forward_evicted")?;
                }

                for schema in db.catalog.schemas().values().filter(|s| s.replicated) {
                    let sql = format!("DELETE FROM \"{}\"", schema.name);
                    conn.execute(&sql, [])?;
                }
                conn.execute("DELETE FROM _loam_dormant_state", [])?;
                conn.execute("DELETE FROM _loam_history_log", [])?;

                let doc_meta = db
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;
                project_doc_states_in_tx(conn, &db.catalog, doc_meta, &cut.docs)?;
                persist_bootstrap_watermarks_in_tx(
                    conn,
                    &cut,
                    &frontier_set,
                    &all_anchors,
                    &horizon_json,
                    is_partial,
                )?;
                let empty_mst = if is_partial {
                    None
                } else {
                    Some(reset_mst_empty_in_tx(conn)?)
                };
                doc_meta.has_dormant = load_has_dormant(conn)?;
                Ok((empty_mst, evicted_blocks))
            },
            |db, (empty_mst, evicted_blocks)| {
                if let Some(mst) = empty_mst {
                    db.mst.replace(mst);
                }
                db.cache.frontier = frontier_set.clone();
                db.cache.hlc.observe(cut.horizon_hlc.max(cut.cut_hlc));
                db.reactor.reset_from_bootstrap(
                    cut.horizon_hlc,
                    all_anchors.clone(),
                    std::iter::empty(),
                );
                if is_partial {
                    db.set_partial_bootstrapped_in_memory(true)?;
                }
                Ok(FastForwardReport {
                    horizon_hlc: cut.horizon_hlc,
                    evicted_blocks,
                })
            },
        )
    }

    /// Builds a single-ciphertext [`CompactedDocCheckpointRequest`] summarizing all live fields of
    /// `id` whose winning LWW stamp is `<= horizon_hlc`, encrypted under
    /// [`DOMAIN_TAG_CHECKPOINT`] and tagged with `expected_chunk_set_hash` for optimistic CAS
    /// replacement on the **Authority**.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::{Hlc, Id, NodeId};
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(
    ///     db.authority()
    ///         .prepare_doc_checkpoint(&Id::raw("tasks", "t1"), Hlc::new(10, 0), [0u8; 32])
    ///         .is_err()
    /// );
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no [`PayloadCipher`] is configured, `horizon_hlc` is
    /// `Hlc::ZERO` or reserved, or `id` does not exist / has no live pre-horizon fields to
    /// checkpoint.
    pub fn prepare_doc_checkpoint(
        &mut self,
        id: &Id,
        horizon_hlc: Hlc,
        expected_chunk_set_hash: [u8; 32],
    ) -> Result<CompactedDocCheckpointRequest, LoamError> {
        let cipher = self.db.require_cipher()?;
        if horizon_hlc == Hlc::ZERO || horizon_hlc.physical_ms == u64::MAX {
            return Err(LoamError::Authority(
                "prepare_doc_checkpoint requires a non-zero, non-reserved horizon_hlc".to_string(),
            ));
        }

        let (schema, entry) = self.db.catalog.get_entry(id.collection())?;
        if !schema.replicated {
            return Err(LoamError::InvalidSchema(format!(
                "cannot prepare checkpoint for local-only Collection '{}'",
                schema.name
            )));
        }
        let schema = schema.clone();
        let entry = entry.clone();
        let conn = &self.db.conn;
        let doc_meta_store = self
            .db
            .cache
            .doc_meta
            .ensure_loaded(|| DocMetaStore::load(conn))?;
        let state = load_doc_state_opt(conn, doc_meta_store, &schema, &entry, id.as_str())?
            .ok_or_else(|| {
                LoamError::Authority(format!("Document '{id}' not found locally for checkpoint"))
            })?;

        let pre_horizon_tomb = state
            .tombstone
            .map(|t| t.stamp)
            .filter(|s| s.hlc_ts <= horizon_hlc);
        let mut fields = BTreeMap::new();
        for (name, fw) in &state.fields {
            if fw.stamp.hlc_ts <= horizon_hlc && pre_horizon_tomb.is_none_or(|t| fw.stamp > t) {
                fields.insert(name.clone(), fw.value.clone());
            }
        }
        for (name, map_entry) in &state.map_fields {
            if let Some(val) =
                resolve_map_entry_pre_horizon(map_entry, pre_horizon_tomb, horizon_hlc)
            {
                fields.insert(name.clone(), val);
            }
        }
        if fields.is_empty() {
            return Err(LoamError::Authority(format!(
                "Document '{id}' has no live pre-horizon fields at or below {horizon_hlc:?}"
            )));
        }

        let scope = if let Some(scope_col) = schema.scope_field.as_deref() {
            state
                .scope
                .clone()
                .or_else(|| match state.resolved_field(scope_col) {
                    Some(Value::Text(s)) => Some(s),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    LoamError::ImmutableScope(format!(
                        "missing scope value while preparing checkpoint for '{id}'"
                    ))
                })?
                .into()
        } else {
            None
        };

        let op = DocOp::Upsert(fields);
        let op_bytes = encode_doc_op_bytes(&op)?;
        let payload_salt = generate_random_nonce();
        let block_nonce = generate_random_nonce();
        let payload_commitment = compute_payload_commitment(payload_salt, &op_bytes);
        let doc_meta = DocOpMeta::from_doc_op(id, scope, &op, payload_commitment)?;
        let node_id = self.db.config().node_id;
        let checkpoint_cid =
            compute_checkpoint_cid(horizon_hlc, node_id, expected_chunk_set_hash, &doc_meta)?;
        let ctx = EncryptionContext {
            cid: checkpoint_cid,
            hlc_ts: horizon_hlc,
            node_id,
            collection: &doc_meta.collection,
            doc_id: &doc_meta.doc_id,
            scope: doc_meta.scope.as_deref(),
            block_nonce,
            doc_index: 0,
            domain_tag: DOMAIN_TAG_CHECKPOINT,
        };
        let ciphertext =
            loam_core::seal_doc_payload(cipher.as_ref(), &ctx, &doc_meta, payload_salt, &op_bytes)?;

        Ok(CompactedDocCheckpointRequest {
            checkpoint_cid,
            horizon_hlc,
            node_id,
            expected_chunk_set_hash,
            block_nonce,
            doc_meta,
            ciphertext,
        })
    }

    /// Expands the active partial [`SyncFilter`] in one atomic SQLite transaction by overlaying
    /// `delta_bootstrap_pages` (at `cut_seq`) and any `existing_slice_pulls` (to recover
    /// previously stripped entries from multi-doc **EventBlock**s) via non-destructive CRDT/LWW
    /// merge while preserving all unpushed local writes and combining `cut_seq` frontier tips with
    /// unpushed local tips.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::{NodeId, SyncFilter};
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.authority().expand_filter(SyncFilter::partial(vec![]).unwrap(), &[], &[]).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if not in `SyncMode::Partial`, no [`PayloadCipher`] is
    /// configured, `added` is [`SyncFilter::Full`], or `delta_bootstrap_pages` are invalid or
    /// regress behind the stored horizon.
    pub fn expand_filter(
        &mut self,
        added: SyncFilter,
        delta_bootstrap_pages: &[BootstrapResponse],
        existing_slice_pulls: &[RelayPullResponse],
    ) -> Result<(), LoamError> {
        if !self.db.sync_mode().is_partial() {
            return Err(LoamError::Authority(
                "expand_filter requires SyncMode::Partial".to_string(),
            ));
        }
        let cipher = self.db.require_cipher()?;
        let merged_filter = merge_sync_filters(self.db.sync_mode().filter(), &added)?;
        let cut = validate_and_collect_bootstrap_pages(
            delta_bootstrap_pages,
            cipher.as_ref(),
            &self.db.catalog,
            &merged_filter,
        )?;

        let mut recovered_blocks: Vec<(EventBlock, Vec<Cid>)> = Vec::new();
        for pull in existing_slice_pulls {
            for sliced in &pull.blocks {
                let block = sliced.decrypt_event_block(cipher.as_ref())?;
                for doc_key in block.mutations.keys() {
                    let (schema, _) = self.db.catalog.get_entry(doc_key.collection())?;
                    if !schema.replicated {
                        return Err(LoamError::InvalidSchema(format!(
                            "cannot overlay local-only Collection '{}' during expand_filter",
                            schema.name
                        )));
                    }
                    let scope = block.scopes.get(doc_key).map(String::as_str);
                    if !merged_filter.matches(doc_key.collection(), scope) {
                        return Err(LoamError::Authority(format!(
                            "expand_filter slice block {} contains Document '{doc_key}' (scope {scope:?}) outside expanded SyncFilter",
                            block.cid
                        )));
                    }
                }
                recovered_blocks.push((block, sliced.projected_parents.clone()));
            }
        }
        recovered_blocks.sort_unstable_by_key(|(b, _)| (b.hlc_ts, b.cid));

        let horizon_state = HorizonState {
            horizon_hlc: cut.horizon_hlc,
            sealed_hlc: cut.horizon_hlc,
            sealed_seq: cut.cut_seq,
            horizon_frontier: cut.horizon_frontier.clone(),
        };
        let horizon_json = serde_json::to_string(&horizon_state)
            .map_err(|e| LoamError::Authority(format!("failed to serialize HorizonState: {e}")))?;
        let next_mode = SyncMode::partial(merged_filter.clone())?;
        let local_node_id = self.db.config().node_id;
        let all_anchors = cut.all_anchors();

        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                let (existing_version, existing_horizon) = read_horizon_row(conn)?;
                let old_hlc = existing_horizon.map_or(Hlc::ZERO, |h| h.horizon_hlc);
                if cut.horizon_hlc < old_hlc {
                    return Err(LoamError::Authority(format!(
                        "cannot expand_filter with older Stability Horizon {:?} < {:?}",
                        cut.horizon_hlc, old_hlc
                    )));
                }
                let prev_pulled_seq = read_last_pulled_seq(conn)?;
                if cut.cut_seq < prev_pulled_seq {
                    return Err(LoamError::Authority(format!(
                        "cannot expand_filter with cut_seq {} behind last_pulled_seq {prev_pulled_seq}",
                        cut.cut_seq
                    )));
                }

                let doc_meta = db
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;

                // 1. Non-destructive CRDT/LWW overlay of delta bootstrap documents.
                for (doc_key, incoming) in &cut.docs {
                    let (schema, entry) = db.catalog.get_entry(doc_key.collection())?;
                    let mut state =
                        load_doc_state_opt(conn, doc_meta, schema, entry, doc_key.as_str())?
                            .unwrap_or_default();
                    merge_doc_states(&mut state, incoming, schema, doc_key)?;
                    persist_doc_state_in_tx(
                        conn,
                        doc_meta,
                        schema,
                        entry,
                        doc_key.as_str(),
                        &state,
                    )?;
                }

                // 2. Non-destructive CRDT/LWW overlay of re-fetched multi-doc sliced blocks
                //    (recovering previously stripped entries whose block CID may already exist).
                for (block, projected_parents) in &recovered_blocks {
                    let stamp = LwwStamp::new(block.hlc_ts, block.node_id);
                    let is_stable = block.hlc_ts <= cut.horizon_hlc;
                    for (doc_key, op) in &block.mutations {
                        let scope = block.scopes.get(doc_key).map(String::as_str);
                        let (schema, entry) = db.catalog.get_entry(doc_key.collection())?;
                        let mut state =
                            load_doc_state_opt(conn, doc_meta, schema, entry, doc_key.as_str())?
                                .unwrap_or_default();
                        validate_and_capture_remote_scope(schema, doc_key, op, scope, &mut state)?;
                        state.apply_doc_op(op, stamp, is_stable);
                        persist_doc_state_in_tx(
                            conn,
                            doc_meta,
                            schema,
                            entry,
                            doc_key.as_str(),
                            &state,
                        )?;
                    }
                    if !history_contains_cid(conn, block.cid)? {
                        let peer_id = doc_meta.intern_peer(conn, block.node_id)?;
                        insert_history_block_with_projected_parents(
                            conn,
                            &mut db.zstd_compressor,
                            block,
                            peer_id,
                            true,
                            Some(projected_parents.as_slice()),
                        )?;
                    }
                }

                // 3. Combine cut_seq frontier with unpushed local tip CIDs.
                let last_pushed = read_last_pushed_hlc(conn)?;
                let unpushed = load_local_unpushed_blocks(conn, local_node_id, last_pushed)?;
                let mut unpushed_parents: HashSet<Cid> = HashSet::new();
                for block in &unpushed {
                    for &p in &block.parents {
                        unpushed_parents.insert(p);
                    }
                }
                let mut next_frontier: BTreeSet<Cid> = cut.frontier.iter().copied().collect();
                for &p in &unpushed_parents {
                    next_frontier.remove(&p);
                }
                for block in &unpushed {
                    if !unpushed_parents.contains(&block.cid) {
                        next_frontier.insert(block.cid);
                    }
                }

                save_frontier(conn, &next_frontier)?;
                save_compacted_cids(conn, META_COMPACTED_FRONTIER, &cut.horizon_frontier)?;
                merge_compacted_anchors(conn, &all_anchors)?;
                let prev_compacted = load_last_compacted_hlc(conn)?;
                if cut.horizon_hlc > prev_compacted {
                    save_last_compacted_hlc(conn, cut.horizon_hlc)?;
                }
                let prev_cut = load_last_cut_hlc(conn)?;
                let effective_cut = prev_cut.max(cut.cut_hlc);
                if effective_cut > prev_cut {
                    save_last_cut_hlc(conn, effective_cut)?;
                }
                upsert_meta_bytes(conn, META_LAST_PULLED_SEQ, &cut.cut_seq.to_be_bytes())?;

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

                save_sync_mode(conn, &next_mode)?;
                save_partial_bootstrapped(conn, true)?;
                doc_meta.has_dormant = load_has_dormant(conn)?;
                Ok(next_frontier)
            },
            |db, next_frontier| {
                db.cache.frontier = next_frontier;
                db.cache.hlc.observe(cut.horizon_hlc.max(cut.cut_hlc));
                db.reactor = crate::reactor::ReactorState::load(&db.conn)?;
                db.set_sync_mode_in_memory(next_mode.clone())?;
                db.set_partial_bootstrapped_in_memory(true)?;
                Ok(())
            },
        )
    }

    /// Shrinks the active partial [`SyncFilter`] offline without emitting CRDT `DeleteDoc`
    /// tombstones, returning the resulting [`SyncFilter`] (an empty `SyncFilter::Partial(vec![])`
    /// is allowed).
    ///
    /// Rejects with [`LoamError::UnpushedLocalWrites`] if any unpushed locally originated
    /// **EventBlock** (including multi-doc blocks spanning both kept and removed slices) touches
    /// a slice matched by `removed`. Otherwise drops local rows/dormant state outside the
    /// remaining filter and prunes history blocks that only touch removed slices, anchoring any
    /// dropped **Cid**s still referenced by surviving blocks or the **Materialized Frontier**.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use loam_core::{NodeId, SyncFilter};
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.authority().shrink_filter(SyncFilter::partial(vec![]).unwrap()).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if not in `SyncMode::Partial` or `removed` cannot be
    /// subtracted cleanly, [`LoamError::UnpushedLocalWrites`] if unpushed local blocks touch
    /// removed slices, or [`LoamError::Sqlite`] if persistence fails.
    pub fn shrink_filter(&mut self, removed: SyncFilter) -> Result<SyncFilter, LoamError> {
        if !self.db.sync_mode().is_partial() {
            return Err(LoamError::Authority(
                "shrink_filter requires SyncMode::Partial".to_string(),
            ));
        }
        let remaining_filter = subtract_sync_filter(self.db.sync_mode().filter(), &removed)?;
        let next_mode = SyncMode::partial(remaining_filter.clone())?;
        let local_node_id = self.db.config().node_id;

        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                let last_pushed = read_last_pushed_hlc(conn)?;
                let unpushed = load_local_unpushed_blocks(conn, local_node_id, last_pushed)?;
                for block in &unpushed {
                    for doc_key in block.mutations.keys() {
                        let scope = block.scopes.get(doc_key).map(String::as_str);
                        if removed.matches(doc_key.collection(), scope) {
                            return Err(LoamError::UnpushedLocalWrites(format!(
                                "unpushed local EventBlock {} touches removed slice '{doc_key}'",
                                block.cid
                            )));
                        }
                    }
                }

                let doc_meta = db
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;

                let schemas: Vec<CollectionSchema> = db
                    .catalog
                    .schemas()
                    .values()
                    .filter(|s| s.replicated)
                    .cloned()
                    .collect();
                for schema in &schemas {
                    let (_, entry) = db.catalog.get_entry(&schema.name)?;
                    drop_unsubscribed_rows_in_tx(conn, doc_meta, schema, entry, &remaining_filter)?;
                }

                // Prune history blocks whose mutations all fall outside `remaining_filter`.
                let current_frontier = load_frontier(conn)?;
                let referenced_dropped =
                    prune_unsubscribed_history_in_tx(conn, &current_frontier, &remaining_filter)?;
                if !referenced_dropped.is_empty() {
                    merge_compacted_anchors(conn, &referenced_dropped)?;
                }

                save_sync_mode(conn, &next_mode)?;
                doc_meta.has_dormant = load_has_dormant(conn)?;
                Ok(())
            },
            |db, ()| {
                db.reactor = crate::reactor::ReactorState::load(&db.conn)?;
                db.set_sync_mode_in_memory(next_mode.clone())?;
                Ok(remaining_filter.clone())
            },
        )
    }
}

fn validate_and_collect_bootstrap_pages(
    pages: &[BootstrapResponse],
    cipher: &dyn PayloadCipher,
    catalog: &CollectionCatalog,
    filter: &SyncFilter,
) -> Result<VerifiedBootstrapCut, LoamError> {
    let Some(first) = pages.first() else {
        return Err(LoamError::Authority(
            "bootstrap pages cannot be empty".to_string(),
        ));
    };
    if first.horizon_hlc.physical_ms == u64::MAX || first.cut_hlc.physical_ms == u64::MAX {
        return Err(LoamError::Authority(
            "bootstrap HLC physical_ms u64::MAX is reserved".to_string(),
        ));
    }
    if pages.last().is_some_and(|p| p.next_cursor.is_some()) {
        return Err(LoamError::Authority(
            "incomplete bootstrap pagination: final page still has next_cursor".to_string(),
        ));
    }

    let mut all_chunks = Vec::new();
    let mut all_docs_meta = Vec::new();
    for page in pages {
        if page.cut_seq != first.cut_seq
            || page.cut_hlc != first.cut_hlc
            || page.horizon_hlc != first.horizon_hlc
            || page.horizon_frontier != first.horizon_frontier
            || page.frontier != first.frontier
            || page.boundary_anchors != first.boundary_anchors
        {
            return Err(LoamError::Authority(
                "bootstrap page headers disagree on pinned cut state".to_string(),
            ));
        }
        all_chunks.extend_from_slice(&page.chunks);
        all_docs_meta.extend_from_slice(&page.docs);
    }
    all_chunks.sort_unstable_by_key(|c| (c.hlc_ts, c.cid, c.doc_index));

    let mut docs: BTreeMap<Id, DocState> = BTreeMap::new();
    for chunk in &all_chunks {
        let (schema, _) = catalog.get_entry(&chunk.doc_meta.collection)?;
        if !schema.replicated {
            return Err(LoamError::InvalidSchema(format!(
                "cannot bootstrap local-only Collection '{}'",
                schema.name
            )));
        }
        if !filter.matches(&chunk.doc_meta.collection, chunk.doc_meta.scope.as_deref()) {
            return Err(LoamError::Authority(format!(
                "bootstrap chunk '{}:{}' is outside active SyncFilter",
                chunk.doc_meta.collection, chunk.doc_meta.doc_id
            )));
        }
        let (_salt, op) = chunk.decrypt(cipher)?;
        let doc_key = Id::raw(
            chunk.doc_meta.collection.clone(),
            chunk.doc_meta.doc_id.clone(),
        );
        let state = docs.entry(doc_key.clone()).or_default();
        validate_and_capture_remote_scope(
            schema,
            &doc_key,
            &op,
            chunk.doc_meta.scope.as_deref(),
            state,
        )?;
        let is_stable = chunk.hlc_ts <= first.horizon_hlc;
        state.apply_doc_op(&op, LwwStamp::new(chunk.hlc_ts, chunk.node_id), is_stable);
    }

    for meta in &all_docs_meta {
        meta.validate()?;
        let (schema, _) = catalog.get_entry(&meta.collection)?;
        if !schema.replicated {
            return Err(LoamError::InvalidSchema(format!(
                "cannot bootstrap local-only Collection '{}'",
                schema.name
            )));
        }
        if !filter.matches(&meta.collection, meta.scope.as_deref()) {
            return Err(LoamError::Authority(format!(
                "bootstrap doc metadata '{}:{}' is outside active SyncFilter",
                meta.collection, meta.doc_id
            )));
        }
        let doc_key = Id::raw(meta.collection.clone(), meta.doc_id.clone());
        let state = docs.entry(doc_key.clone()).or_default();
        validate_doc_meta_scope(schema, &doc_key, meta.scope.as_deref(), state)?;
        if let Some(tomb) = meta.tombstone {
            state.apply_delete(tomb, tomb.hlc_ts <= first.horizon_hlc);
        }
    }

    Ok(VerifiedBootstrapCut {
        cut_seq: first.cut_seq,
        cut_hlc: first.cut_hlc,
        horizon_hlc: first.horizon_hlc,
        horizon_frontier: canonicalize_cids(&first.horizon_frontier),
        frontier: canonicalize_cids(&first.frontier),
        boundary_anchors: canonicalize_cids(&first.boundary_anchors),
        docs,
    })
}

fn validate_doc_meta_scope(
    schema: &CollectionSchema,
    doc_key: &Id,
    meta_scope: Option<&str>,
    state: &mut DocState,
) -> Result<(), LoamError> {
    if schema.scope_field.is_none() {
        if meta_scope.is_some() {
            return Err(LoamError::ImmutableScope(format!(
                "unscoped Collection '{}' must not carry bootstrap scope metadata for '{doc_key}'",
                schema.name
            )));
        }
        return Ok(());
    }
    let Some(scope) = meta_scope.filter(|s| !s.is_empty()) else {
        return Err(LoamError::ImmutableScope(format!(
            "missing non-empty bootstrap scope metadata for scoped Document '{doc_key}'"
        )));
    };
    if let Some(existing) = state.scope.as_deref()
        && existing != scope
    {
        return Err(LoamError::ImmutableScope(format!(
            "Document '{doc_key}' bootstrap scope mismatch: existing '{existing}', meta '{scope}'"
        )));
    }
    state.scope = Some(scope.to_string());
    Ok(())
}

fn ensure_clean_cold_start_replica(
    conn: &Connection,
    catalog: &CollectionCatalog,
) -> Result<(), LoamError> {
    let has_history: i64 =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM _loam_history_log)", [], |r| {
            r.get(0)
        })?;
    if has_history != 0 {
        return Err(LoamError::Authority(
            "cold_start_from_bootstrap requires an empty _loam_history_log".to_string(),
        ));
    }
    if read_horizon_row(conn)?.1.is_some() {
        return Err(LoamError::Authority(
            "cold_start_from_bootstrap cannot run on a replica with a committed Stability Horizon"
                .to_string(),
        ));
    }
    let has_dormant: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM _loam_dormant_state)",
        [],
        |r| r.get(0),
    )?;
    if has_dormant != 0 {
        return Err(LoamError::Authority(
            "cold_start_from_bootstrap requires an empty _loam_dormant_state".to_string(),
        ));
    }
    for schema in catalog.schemas().values().filter(|s| s.replicated) {
        let sql = format!("SELECT EXISTS(SELECT 1 FROM \"{}\")", schema.name);
        let has_rows: i64 = conn.query_row(&sql, [], |r| r.get(0))?;
        if has_rows != 0 {
            return Err(LoamError::Authority(format!(
                "cold_start_from_bootstrap requires empty replicated Collection '{}'",
                schema.name
            )));
        }
    }
    Ok(())
}

fn project_doc_states_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut DocMetaStore,
    docs: &BTreeMap<Id, DocState>,
) -> Result<(), LoamError> {
    for (doc_key, state) in docs {
        let (schema, entry) = catalog.get_entry(doc_key.collection())?;
        let summary = state.evaluate(schema);
        if summary.is_live {
            let live_stamps = state.to_live_stamps(schema);
            let inline_meta = doc_meta.encode_inline_stamps(conn, &live_stamps, schema)?;
            entry.upsert_live_doc(conn, schema, doc_key.as_str(), &inline_meta, state)?;
        } else if !state.is_empty() {
            let state_bytes = state.to_bytes()?;
            doc_meta.upsert_dormant_row(conn, entry.id, doc_key.as_str(), summary, &state_bytes)?;
        }
    }
    Ok(())
}

fn persist_bootstrap_watermarks_in_tx(
    conn: &Connection,
    cut: &VerifiedBootstrapCut,
    frontier_set: &BTreeSet<Cid>,
    all_anchors: &[Cid],
    horizon_json: &str,
    is_partial: bool,
) -> Result<(), LoamError> {
    save_frontier(conn, frontier_set)?;
    save_compacted_cids(conn, META_COMPACTED_FRONTIER, &cut.horizon_frontier)?;
    save_compacted_cids(conn, META_COMPACTED_ANCHORS, all_anchors)?;
    save_last_compacted_hlc(conn, cut.horizon_hlc)?;
    let prev_cut = load_last_cut_hlc(conn)?;
    save_last_cut_hlc(conn, prev_cut.max(cut.cut_hlc))?;
    upsert_meta_bytes(conn, META_LAST_PULLED_SEQ, &cut.cut_seq.to_be_bytes())?;
    upsert_meta_bytes(conn, META_LAST_PUSHED_HLC, &cut.horizon_hlc.to_bytes())?;
    if is_partial {
        save_partial_bootstrapped(conn, true)?;
    }

    let (existing_version, _) = read_horizon_row(conn)?;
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
    Ok(())
}

fn load_doc_state_opt(
    conn: &Connection,
    doc_meta: &mut DocMetaStore,
    schema: &CollectionSchema,
    entry: &CatalogEntry,
    doc_id: &str,
) -> Result<Option<DocState>, LoamError> {
    if let Some(live) = entry.load_live_doc_state(conn, doc_meta, schema, doc_id)? {
        return Ok(Some(live));
    }
    if let Some(blob) = doc_meta.load_dormant_blob(conn, entry.id, doc_id)? {
        return Ok(Some(DocState::from_bytes(&blob)?));
    }
    Ok(None)
}

fn persist_doc_state_in_tx(
    conn: &Connection,
    doc_meta: &mut DocMetaStore,
    schema: &CollectionSchema,
    entry: &CatalogEntry,
    doc_id: &str,
    state: &DocState,
) -> Result<(), LoamError> {
    let summary = state.evaluate(schema);
    if summary.is_live {
        let live_stamps = state.to_live_stamps(schema);
        let inline_meta = doc_meta.encode_inline_stamps(conn, &live_stamps, schema)?;
        entry.upsert_live_doc(conn, schema, doc_id, &inline_meta, state)?;
        doc_meta.delete_dormant_row(conn, entry.id, doc_id)?;
    } else {
        entry.delete_live_doc(conn, doc_id)?;
        if !state.is_empty() {
            let state_bytes = state.to_bytes()?;
            doc_meta.upsert_dormant_row(conn, entry.id, doc_id, summary, &state_bytes)?;
        } else {
            doc_meta.delete_dormant_row(conn, entry.id, doc_id)?;
        }
    }
    Ok(())
}

fn merge_doc_states(
    dst: &mut DocState,
    src: &DocState,
    schema: &CollectionSchema,
    doc_key: &Id,
) -> Result<(), LoamError> {
    let existing_scope = dst.scope.clone().or_else(|| {
        schema
            .scope_field
            .as_deref()
            .and_then(|c| match dst.resolved_field(c) {
                Some(Value::Text(s)) => Some(s),
                _ => None,
            })
    });
    match (existing_scope.as_deref(), src.scope.as_deref()) {
        (Some(a), Some(b)) if a != b => {
            return Err(LoamError::ImmutableScope(format!(
                "Document '{doc_key}' scope conflict during expand_filter overlay: '{a}' vs '{b}'"
            )));
        }
        (None, Some(b)) => {
            dst.scope = Some(b.to_string());
        }
        (Some(a), _) if dst.scope.is_none() => {
            dst.scope = Some(a.to_string());
        }
        _ => {}
    }

    if let Some(tomb) = src.tombstone {
        merge_stamp_slot(&mut dst.tombstone, tomb);
    }

    for (field, src_fw) in &src.fields {
        merge_field_winner(
            dst.fields
                .entry(field.clone())
                .or_insert_with(|| src_fw.clone()),
            src_fw,
        );
    }

    for (field, src_map) in &src.map_fields {
        let dst_map = dst.map_fields.entry(field.clone()).or_default();
        merge_map_entry_state(dst_map, src_map);
    }
    Ok(())
}

fn merge_field_winner(dst: &mut FieldWinner, src: &FieldWinner) {
    if src.stamp > dst.stamp {
        *dst = src.clone();
    } else if src.stamp == dst.stamp && src.is_stable {
        dst.is_stable = true;
    }
}

fn merge_map_entry_state(dst: &mut MapEntryState, src: &MapEntryState) {
    if let Some(src_scalar) = &src.scalar {
        match &mut dst.scalar {
            Some(dst_scalar) => merge_field_winner(dst_scalar, src_scalar),
            None => dst.scalar = Some(src_scalar.clone()),
        }
    }
    if let Some(tomb) = src.tombstone {
        merge_stamp_slot(&mut dst.tombstone, tomb);
    }
    if let Some(src_nested) = &src.nested {
        let dst_nested = dst.nested.get_or_insert_with(MapState::default);
        if let Some(st) = src_nested.stamp {
            merge_stamp_slot(&mut dst_nested.stamp, st);
        }
        for (k, src_child) in &src_nested.entries {
            let dst_child = dst_nested.entries.entry(k.clone()).or_default();
            merge_map_entry_state(dst_child, src_child);
        }
    }
}

fn resolve_map_entry_pre_horizon(
    entry: &MapEntryState,
    ancestor_cutoff: Option<LwwStamp>,
    horizon_hlc: Hlc,
) -> Option<Value> {
    let own_tomb = entry
        .tombstone
        .map(|t| t.stamp)
        .filter(|s| s.hlc_ts <= horizon_hlc);
    let effective_tomb = match (ancestor_cutoff, own_tomb) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let live_scalar = entry
        .scalar
        .as_ref()
        .filter(|s| s.stamp.hlc_ts <= horizon_hlc)
        .filter(|s| effective_tomb.is_none_or(|t| s.stamp > t));
    let child_cutoff = match (effective_tomb, live_scalar.map(|s| s.stamp)) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if let Some(nested) = &entry.nested {
        let mut live_entries = BTreeMap::new();
        for (k, child) in &nested.entries {
            if let Some(val) = resolve_map_entry_pre_horizon(child, child_cutoff, horizon_hlc) {
                live_entries.insert(k.clone(), val);
            }
        }
        let own_map_write = nested
            .stamp
            .map(|s| s.stamp)
            .filter(|s| s.hlc_ts <= horizon_hlc)
            .is_some_and(|w| child_cutoff.is_none_or(|c| w > c));
        if !live_entries.is_empty() || own_map_write {
            return Some(Value::Map(LoamMap::from(live_entries)));
        }
    }

    live_scalar.map(|s| s.value.clone())
}

fn merge_sync_filters(existing: &SyncFilter, added: &SyncFilter) -> Result<SyncFilter, LoamError> {
    let (SyncFilter::Partial(cur_list), SyncFilter::Partial(add_list)) = (existing, added) else {
        return Err(LoamError::Authority(
            "expand_filter only supports SyncFilter::Partial".to_string(),
        ));
    };
    let mut by_col: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();
    for rule in cur_list.iter().chain(add_list.iter()) {
        rule.validate()?;
        by_col
            .entry(rule.collection.clone())
            .and_modify(|slot| match (&mut *slot, &rule.scopes) {
                (None, _) | (_, None) => *slot = None,
                (Some(dst), Some(src)) => dst.extend(src.iter().cloned()),
            })
            .or_insert_with(|| rule.scopes.clone());
    }
    let merged: Vec<CollectionFilter> = by_col
        .into_iter()
        .map(|(collection, scopes)| CollectionFilter { collection, scopes })
        .collect();
    Ok(SyncFilter::partial(merged)?)
}

fn subtract_sync_filter(
    existing: &SyncFilter,
    removed: &SyncFilter,
) -> Result<SyncFilter, LoamError> {
    let (SyncFilter::Partial(cur_list), SyncFilter::Partial(rem_list)) = (existing, removed) else {
        return Err(LoamError::Authority(
            "shrink_filter only supports SyncFilter::Partial".to_string(),
        ));
    };
    let mut by_col: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();
    for rule in cur_list {
        rule.validate()?;
        by_col
            .entry(rule.collection.clone())
            .and_modify(|slot| match (&mut *slot, &rule.scopes) {
                (None, _) | (_, None) => *slot = None,
                (Some(dst), Some(src)) => dst.extend(src.iter().cloned()),
            })
            .or_insert_with(|| rule.scopes.clone());
    }

    for rule in rem_list {
        rule.validate()?;
        let Some(slot) = by_col.get_mut(&rule.collection) else {
            continue;
        };
        match (&mut *slot, &rule.scopes) {
            (_, None) => {
                by_col.remove(&rule.collection);
            }
            (None, Some(rem_scopes)) if !rem_scopes.is_empty() => {
                return Err(LoamError::Authority(format!(
                    "cannot subtract specific scopes from whole-collection filter '{}'",
                    rule.collection
                )));
            }
            (None, Some(_)) => {}
            (Some(cur_scopes), Some(rem_scopes)) => {
                for s in rem_scopes {
                    cur_scopes.remove(s);
                }
                if cur_scopes.is_empty() {
                    by_col.remove(&rule.collection);
                }
            }
        }
    }

    let remaining: Vec<CollectionFilter> = by_col
        .into_iter()
        .map(|(collection, scopes)| CollectionFilter { collection, scopes })
        .collect();
    Ok(SyncFilter::partial(remaining)?)
}

fn drop_unsubscribed_rows_in_tx(
    conn: &Connection,
    doc_meta: &mut DocMetaStore,
    schema: &CollectionSchema,
    entry: &CatalogEntry,
    remaining_filter: &SyncFilter,
) -> Result<(), LoamError> {
    if let Some(scope_col) = schema.scope_field.as_deref() {
        let to_delete: Vec<String> = {
            let sql = format!(
                "SELECT \"{DOC_ID_COLUMN}\", \"{scope_col}\" FROM \"{}\"",
                schema.name
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (doc_id, scope) = row?;
                if !remaining_filter.matches(&schema.name, scope.as_deref()) {
                    out.push(doc_id);
                }
            }
            out
        };
        for doc_id in to_delete {
            entry.delete_live_doc(conn, &doc_id)?;
        }

        if doc_meta.has_dormant {
            let dormant_to_delete: Vec<String> = {
                let mut stmt = conn.prepare_cached(
                    "SELECT doc_id, state_blob FROM _loam_dormant_state WHERE collection_id = ?1",
                )?;
                let rows = stmt.query_map(params![entry.id.0], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?;
                let mut out = Vec::new();
                for row in rows {
                    let (doc_id, blob) = row?;
                    let state = DocState::from_bytes(&blob)?;
                    let scope =
                        state
                            .scope
                            .clone()
                            .or_else(|| match state.resolved_field(scope_col) {
                                Some(Value::Text(s)) => Some(s),
                                _ => None,
                            });
                    if !remaining_filter.matches(&schema.name, scope.as_deref()) {
                        out.push(doc_id);
                    }
                }
                out
            };
            for doc_id in dormant_to_delete {
                doc_meta.delete_dormant_row(conn, entry.id, &doc_id)?;
            }
        }
    } else if !remaining_filter.matches(&schema.name, None) {
        let sql = format!("DELETE FROM \"{}\"", schema.name);
        conn.execute(&sql, [])?;
        conn.execute(
            "DELETE FROM _loam_dormant_state WHERE collection_id = ?1",
            params![entry.id.0],
        )?;
    }
    Ok(())
}

fn prune_unsubscribed_history_in_tx(
    conn: &Connection,
    current_frontier: &BTreeSet<Cid>,
    remaining_filter: &SyncFilter,
) -> Result<Vec<Cid>, LoamError> {
    struct RowInfo {
        cid: Cid,
        deps: Vec<Cid>,
        keep: bool,
    }
    let rows_info: Vec<RowInfo> = {
        let mut stmt = conn.prepare(
            "SELECT h.cid, h.parents_blob, h.projected_parents_blob, h.ops_blob, h.hlc_ts, p.node_id
             FROM _loam_history_log h
             JOIN _loam_peers p ON p.peer_id = h.peer_id",
        )?;
        let mapped = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in mapped {
            let (cid_b, parents_b, proj_b, stored_ops, hlc_b, node_b) = item?;
            let cid = Cid::from_slice(&cid_b)?;
            let hlc = Hlc::from_slice(&hlc_b)?;
            let node_id = loam_core::NodeId::from_slice(&node_b)?;
            let raw_ops = decode_stored_ops_blob(&stored_ops)?;
            let block = EventBlock::from_stored_parts(cid, &parents_b, &raw_ops, hlc, node_id)?;
            let keep = block.mutations.keys().any(|doc_key| {
                remaining_filter.matches(
                    doc_key.collection(),
                    block.scopes.get(doc_key).map(String::as_str),
                )
            });
            let mut deps = block.parents;
            if let Some(pb) = proj_b {
                deps.extend(decode_parents(&pb)?);
            }
            out.push(RowInfo { cid, deps, keep });
        }
        out
    };

    let dropped_set: HashSet<Cid> = rows_info
        .iter()
        .filter(|r| !r.keep)
        .map(|r| r.cid)
        .collect();
    if dropped_set.is_empty() {
        return Ok(Vec::new());
    }

    let mut referenced_dropped: Vec<Cid> = Vec::new();
    for &fcid in current_frontier {
        if dropped_set.contains(&fcid) {
            referenced_dropped.push(fcid);
        }
    }
    for r in &rows_info {
        if r.keep {
            for &dep in &r.deps {
                if dropped_set.contains(&dep) {
                    referenced_dropped.push(dep);
                }
            }
        }
    }
    let referenced_dropped = canonicalize_cids(&referenced_dropped);

    let mut del_stmt = conn.prepare_cached("DELETE FROM _loam_history_log WHERE cid = ?1")?;
    for cid in &dropped_set {
        del_stmt.execute(params![cid.0.as_slice()])?;
    }
    Ok(referenced_dropped)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use loam_core::{
        BootstrapResponse, CollectionFilter, CoreError, EncryptionContext, FieldType, Fields, Hlc,
        HorizonState, ManualClock, MapKey, NodeId, PayloadCipher, SyncFilter, SyncMode,
    };

    use crate::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};

    struct UnitTestCipher;

    impl PayloadCipher for UnitTestCipher {
        fn encrypt_doc(
            &self,
            _ctx: &EncryptionContext<'_>,
            plaintext: &[u8],
            _aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            Ok(plaintext.iter().map(|b| b ^ 0x5A).collect())
        }

        fn decrypt_doc(
            &self,
            _ctx: &EncryptionContext<'_>,
            ciphertext: &[u8],
            _aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            Ok(ciphertext.iter().map(|b| b ^ 0x5A).collect())
        }

        fn hash_map_path(
            &self,
            collection: &str,
            scope: Option<&str>,
            doc_id: &str,
            field_name: &str,
            path: &[&MapKey],
        ) -> Result<[u8; 16], CoreError> {
            let mut out = [0u8; 16];
            for (i, b) in collection
                .bytes()
                .chain(scope.unwrap_or("").bytes())
                .chain(doc_id.bytes())
                .chain(field_name.bytes())
                .chain(path.iter().flat_map(|k| format!("{k:?}").into_bytes()))
                .enumerate()
            {
                out[i % 16] ^= b.rotate_left((i % 7) as u32);
            }
            Ok(out)
        }
    }

    #[test]
    fn bootstrap_cut_hlc_advances_local_hlc_ahead_of_lagging_wall_clock() {
        let lagging_clock = Arc::new(ManualClock::new(10));
        let filter = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("filter"),
        ])
        .expect("partial filter");
        let cfg = LoamConfig::new(NodeId([0x11; 32]))
            .with_clock(lagging_clock)
            .with_sync_mode(SyncMode::partial(filter).expect("mode"))
            .with_cipher(Arc::new(UnitTestCipher));
        let mut db = LoamDb::open_in_memory_with_config(cfg).expect("open");
        db.register_collection(
            &CollectionSchema::new("tasks")
                .field(FieldDef::new("project_id", FieldType::Text, false))
                .field(FieldDef::new("title", FieldType::Text, false))
                .scope_field("project_id"),
        )
        .expect("register");

        let cut_hlc = Hlc::new(50_000, 7);
        let horizon_hlc = Hlc::new(1_000, 0);
        let page = BootstrapResponse {
            cut_seq: 0,
            cut_hlc,
            horizon_hlc,
            horizon_frontier: vec![],
            frontier: vec![],
            boundary_anchors: vec![],
            chunks: vec![],
            docs: vec![],
            next_cursor: None,
        };
        db.authority()
            .cold_start_from_bootstrap(&[page])
            .expect("bootstrap");

        assert!(db.is_partial_bootstrapped());
        let id = db
            .create_raw(
                "tasks",
                &Fields::new()
                    .set("project_id", "proj:A")
                    .set("title", "new"),
            )
            .expect("local write");
        let meta = db.meta(&id).expect("meta query").expect("meta exists");
        assert!(
            meta.updated_hlc > cut_hlc,
            "local HLC {:?} must advance past opaque frontier cut_hlc {:?}",
            meta.updated_hlc,
            cut_hlc
        );

        // Also verify apply_horizon_with_cut advances HLC above cut_hlc.
        let higher_cut = Hlc::new(90_000, 3);
        db.authority()
            .apply_horizon_with_cut(
                HorizonState {
                    horizon_hlc: Hlc::new(2_000, 0),
                    sealed_hlc: Hlc::new(2_000, 0),
                    sealed_seq: 1,
                    horizon_frontier: vec![],
                },
                higher_cut,
            )
            .expect("apply_horizon_with_cut");
        assert!(db.current_hlc().expect("hlc") >= higher_cut);
    }

    #[test]
    fn shrink_filter_detects_unpushed_multi_doc_block_spanning_kept_and_removed_slices() {
        let filter = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:A".to_string(), "proj:B".to_string()])
                .expect("filter"),
        ])
        .expect("partial filter");
        let cfg = LoamConfig::new(NodeId([0x22; 32]))
            .with_sync_mode(SyncMode::partial(filter).expect("mode"))
            .with_cipher(Arc::new(UnitTestCipher));
        let mut db = LoamDb::open_in_memory_with_config(cfg).expect("open");
        db.register_collection(
            &CollectionSchema::new("tasks")
                .field(FieldDef::new("project_id", FieldType::Text, false))
                .field(FieldDef::new("title", FieldType::Text, false))
                .scope_field("project_id"),
        )
        .expect("register");

        let empty_page = BootstrapResponse {
            cut_seq: 0,
            cut_hlc: Hlc::ZERO,
            horizon_hlc: Hlc::ZERO,
            horizon_frontier: vec![],
            frontier: vec![],
            boundary_anchors: vec![],
            chunks: vec![],
            docs: vec![],
            next_cursor: None,
        };
        db.authority()
            .cold_start_from_bootstrap(&[empty_page])
            .expect("bootstrap");

        // Write a single multi-doc EventBlock spanning BOTH proj:A (kept) and proj:B (removed).
        db.tx(|tx| {
            tx.create_raw(
                "tasks",
                &Fields::new()
                    .set("project_id", "proj:A")
                    .set("title", "keep"),
            )?;
            tx.create_raw(
                "tasks",
                &Fields::new()
                    .set("project_id", "proj:B")
                    .set("title", "remove"),
            )?;
            Ok(())
        })
        .expect("multi-doc local write");

        let remove_b = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:B".to_string()]).expect("filter"),
        ])
        .expect("partial");
        let err = db
            .authority()
            .shrink_filter(remove_b.clone())
            .expect_err("must reject shrink while multi-doc unpushed block touches removed slice");
        assert!(matches!(err, LoamError::UnpushedLocalWrites(_)));

        // Once pushed, shrink succeeds offline and leaves proj:A intact.
        let pushed_hlc = db.current_hlc().expect("current hlc");
        db.authority()
            .record_pushed_hlc(pushed_hlc)
            .expect("record pushed");
        let remaining = db
            .authority()
            .shrink_filter(remove_b)
            .expect("shrink after push");
        assert!(remaining.matches("tasks", Some("proj:A")));
        assert!(!remaining.matches("tasks", Some("proj:B")));
    }
}
