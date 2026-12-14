use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use loam_core::codec::decode_parents;
use loam_core::{
    AUTHORITY_HORIZON_KEY, AUTHORITY_SNAPSHOT_KEY, Cid, EventBlock, Hlc, HorizonState, LwwStamp,
    Mst, MstKey, SNAPSHOT_WIRE_VERSION, SnapshotBlock, SnapshotCollection, SnapshotDocument,
    SnapshotField, SnapshotMapEntry, SnapshotMeta, SnapshotStamp, encode_snapshot_block,
};
use rusqlite::{Connection, params};

use super::{LoamAuthority, META_LAST_PULLED_SEQ, read_horizon_row};
use crate::doc_state::{DocState, FieldStamp, FieldWinner, InlineMetaRow, PeerId};
use crate::error::LoamError;
use crate::map_state::{MapEntryState, MapState};
use crate::mst_store::{reload_mst, remove_mst_keys_in_tx, reset_mst_empty_in_tx};
use crate::schema::{
    CollectionSchema, DOC_ID_COLUMN, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COLUMN, LOAM_HLC_COLUMN,
    LOAM_PEER_COLUMN,
};
use crate::storage::{
    CollectionCatalog, CollectionId, DocMetaStore, META_COMPACTED_ANCHORS, META_COMPACTED_FRONTIER,
    insert_rejected_block_in_tx, load_compacted_cids, load_has_dormant, load_last_compacted_hlc,
    load_latest_snapshot_up_to, load_local_tentative_blocks,
    load_stable_materialized_blocks_in_range, save_compacted_cids, save_frontier,
    save_last_compacted_hlc, update_inline_meta_row, upsert_meta_bytes, upsert_snapshot_row,
};

/// Summary returned by [`LoamAuthority::compact_to_horizon`].
///
/// # Examples
///
/// ```
/// use loam_core::Hlc;
/// use loam_db::CompactionReport;
///
/// let report = CompactionReport {
///     horizon_hlc: Hlc::new(1_000, 0),
///     blocks_removed: 4,
///     dormant_rows_removed: 1,
///     boundary_anchors_retained: 2,
/// };
/// assert_eq!(report.blocks_removed, 4);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionReport {
    /// **Stability Horizon** cutoff applied by compaction.
    pub horizon_hlc: Hlc,
    /// Number of pre-horizon **Causally Stable Event**s purged from `_loam_history_log`.
    pub blocks_removed: usize,
    /// Number of fully compacted pre-horizon rows deleted from `_loam_dormant_state`.
    pub dormant_rows_removed: usize,
    /// Number of **Compacted Boundary Anchor**s retained for surviving post-horizon blocks.
    pub boundary_anchors_retained: usize,
}

/// Summary returned by [`LoamAuthority::fast_forward_to_snapshot`].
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
    /// **Stability Horizon** restored by the fast-forward **SnapshotBlock**.
    pub horizon_hlc: Hlc,
    /// Local **Tentative Event**s archived into `_loam_rejected_log` during fast-forward reset so
    /// the host application can inspect or replay user intent cleanly above `horizon_hlc`.
    pub evicted_blocks: Vec<EventBlock>,
}

impl LoamAuthority<'_> {
    /// Runs zero-download local horizon compaction up to the committed **Stability Horizon**
    /// (`_loam/horizon`), purging `hlc_ts <= horizon_hlc AND is_stable = 1 AND is_materialized = 1`
    /// blocks from `_loam_history_log`, pruning those keys and unreachable `_mst_nodes` from the
    /// **MST**, flattening pre-horizon tombstones in `_loam_dormant_state` and `_loam_deltas`,
    /// and seeding **Compacted Boundary Anchor**s.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no non-zero **Stability Horizon** has been applied yet,
    /// or [`LoamError`] if SQLite or **MST** compaction fails.
    pub fn compact_to_horizon(&mut self) -> Result<CompactionReport, LoamError> {
        let Some(horizon) = self.horizon()? else {
            return Err(LoamError::Authority(
                "cannot compact_to_horizon without a committed Stability Horizon".to_string(),
            ));
        };
        if horizon.horizon_hlc == Hlc::ZERO {
            return Err(LoamError::Authority(
                "cannot compact_to_horizon at Hlc::ZERO".to_string(),
            ));
        }
        let horizon_hlc = horizon.horizon_hlc;

        let (report, frontier, anchors) = self.with_authority_write_tx(|db| {
            let conn = &db.conn;
            let prior_frontier = load_compacted_cids(conn, META_COMPACTED_FRONTIER)?;
            let prior_anchors = load_compacted_cids(conn, META_COMPACTED_ANCHORS)?;
            let (pre_blocks, surviving_parents) = load_history_partition(conn, horizon_hlc)?;

            let pre_pairs: Vec<(Cid, Vec<Cid>)> = pre_blocks
                .iter()
                .map(|(cid, parents, _)| (*cid, parents.clone()))
                .collect();
            let (frontier, anchors) = compute_snapshot_boundaries(
                &prior_frontier,
                &prior_anchors,
                &pre_pairs,
                &surviving_parents,
            );
            save_compacted_cids(conn, META_COMPACTED_FRONTIER, &frontier)?;
            save_compacted_cids(conn, META_COMPACTED_ANCHORS, &anchors)?;

            let blocks_removed = pre_blocks.len();
            if !pre_blocks.is_empty() {
                let mut del_hist =
                    conn.prepare_cached("DELETE FROM _loam_history_log WHERE cid = ?1")?;
                let mut mst_keys = Vec::with_capacity(pre_blocks.len());
                for (cid, _, key) in &pre_blocks {
                    del_hist.execute(params![cid.0.as_slice()])?;
                    mst_keys.push(*key);
                }
                let mst = db.mst.ensure_loaded(|| reload_mst(conn))?;
                remove_mst_keys_in_tx(conn, mst, mst_keys)?;
            }
            let prev_compacted = load_last_compacted_hlc(conn)?;
            save_last_compacted_hlc(conn, prev_compacted.max(horizon_hlc))?;

            let doc_meta = db
                .cache
                .doc_meta
                .ensure_loaded(|| DocMetaStore::load(conn))?;
            let dormant_rows_removed =
                flatten_tombstones_in_tx(conn, &db.catalog, doc_meta, horizon_hlc)?;

            Ok((
                CompactionReport {
                    horizon_hlc,
                    blocks_removed,
                    dormant_rows_removed,
                    boundary_anchors_retained: anchors.len(),
                },
                frontier,
                anchors,
            ))
        })?;

        let mut seed_cids = frontier;
        seed_cids.extend(anchors);
        let next_gen = self.db.reactor.seed_anchors(horizon_hlc, seed_cids)?;
        self.db.cache.seen_commit_gen = next_gen;
        Ok(report)
    }

    /// Exports a deterministic [`SnapshotBlock`] at the committed **Stability Horizon**, embedding
    /// live replicated **Collection** states as of `horizon_hlc` (excluding any materialized
    /// post-horizon or tentative mutations), snapshot frontier CIDs, and exact
    /// **Compacted Boundary Anchor**s, and persists it into `_loam_snapshots`.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Authority`] if no non-zero **Stability Horizon** is committed or if
    /// local compaction already purged required pre-horizon history without a base snapshot while
    /// post-horizon/tentative blocks are materialized, or [`LoamError`] on I/O/encoding failure.
    pub fn export_snapshot(&mut self) -> Result<SnapshotBlock, LoamError> {
        let Some(horizon) = self.horizon()? else {
            return Err(LoamError::Authority(
                "cannot export_snapshot without a committed Stability Horizon".to_string(),
            ));
        };
        if horizon.horizon_hlc == Hlc::ZERO {
            return Err(LoamError::Authority(
                "cannot export_snapshot at Hlc::ZERO".to_string(),
            ));
        }
        let horizon_hlc = horizon.horizon_hlc;

        self.with_authority_write_tx(|db| {
            let conn = &db.conn;
            let prior_frontier = load_compacted_cids(conn, META_COMPACTED_FRONTIER)?;
            let prior_anchors = load_compacted_cids(conn, META_COMPACTED_ANCHORS)?;
            let (pre_blocks, surviving_parents) = load_history_partition(conn, horizon_hlc)?;
            let pre_pairs: Vec<(Cid, Vec<Cid>)> = pre_blocks
                .iter()
                .map(|(cid, parents, _)| (*cid, parents.clone()))
                .collect();
            let (frontier, boundary_anchors) = compute_snapshot_boundaries(
                &prior_frontier,
                &prior_anchors,
                &pre_pairs,
                &surviving_parents,
            );

            let doc_meta = db
                .cache
                .doc_meta
                .ensure_loaded(|| DocMetaStore::load(conn))?;

            let mut schemas: Vec<CollectionSchema> = db
                .catalog
                .schemas()
                .values()
                .filter(|s| s.replicated)
                .cloned()
                .collect();
            schemas.sort_by(|a, b| a.name.cmp(&b.name));

            let has_materialized_post_or_tentative: i64 = conn.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM _loam_history_log
                     WHERE is_materialized = 1 AND (hlc_ts > ?1 OR is_stable = 0)
                 )",
                params![horizon_hlc.to_bytes().as_slice()],
                |r| r.get(0),
            )?;

            let collections = if has_materialized_post_or_tentative == 0 {
                export_collections_fast_in_tx(conn, &db.catalog, doc_meta, &schemas, horizon_hlc)?
            } else {
                export_collections_reconstruct_in_tx(conn, &db.catalog, &schemas, horizon_hlc)?
            };

            let snapshot = SnapshotBlock {
                version: SNAPSHOT_WIRE_VERSION,
                horizon_hlc,
                frontier,
                boundary_anchors,
                collections,
            };
            let bytes = encode_snapshot_block(&snapshot)?;
            let sha = snapshot.sha256()?;
            upsert_snapshot_row(
                conn,
                horizon_hlc,
                sha,
                &snapshot.frontier,
                &snapshot.boundary_anchors,
                Some(&bytes),
            )?;
            Ok(snapshot)
        })
    }

    /// Cold-starts a clean replica from a [`SnapshotBlock`] after verifying
    /// `snapshot.sha256() == expected_sha256`, projecting live **Collection** rows, resetting the
    /// **MST** empty, recording snapshot metadata in `_loam_snapshots` and `_loam_authority`, and
    /// seeding **Compacted Boundary Anchor**s into the causal reactor.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] atomically without mutating database state if `snapshot` fails
    /// validation or SHA-256 verification, references an unregistered or local-only
    /// **Collection**, or runs on a replica that already holds replicated data, history,
    /// snapshots, dormant rows, or a committed **Stability Horizon**.
    pub fn cold_start_from_snapshot(
        &mut self,
        snapshot: &SnapshotBlock,
        expected_sha256: [u8; 32],
    ) -> Result<(), LoamError> {
        let (bytes, horizon_json, snap_meta_json) =
            prepare_verified_snapshot(snapshot, expected_sha256, &self.db.catalog)?;

        let (empty_mst, frontier_set) = self.with_authority_write_tx(|db| {
            let conn = &db.conn;
            ensure_clean_cold_start_replica(conn, &db.catalog)?;
            let doc_meta = db
                .cache
                .doc_meta
                .ensure_loaded(|| DocMetaStore::load(conn))?;
            project_snapshot_in_tx(
                conn,
                &db.catalog,
                doc_meta,
                snapshot,
                expected_sha256,
                &bytes,
                &horizon_json,
                &snap_meta_json,
            )
        })?;

        self.db.mst.replace(empty_mst);
        self.db.cache.frontier = frontier_set.clone();
        self.db.cache.hlc.observe(snapshot.horizon_hlc);
        let mut anchors = snapshot.frontier.clone();
        anchors.extend_from_slice(&snapshot.boundary_anchors);
        let next_gen = self.db.reactor.reset_from_snapshot(
            snapshot.horizon_hlc,
            frontier_set,
            anchors,
            std::iter::empty(),
        )?;
        self.db.cache.seen_commit_gen = next_gen;
        Ok(())
    }

    /// Force-fast-forwards an evicted or lagging replica to a verified [`SnapshotBlock`],
    /// archiving local unratified **Tentative Event**s into `_loam_rejected_log` and returning
    /// them in [`FastForwardReport`], resetting replicated **Present Table**s,
    /// `_loam_dormant_state`, `_loam_history_log`, **MST**, `PendingPool`, and
    /// `authority_last_pulled_seq = 0` while preserving `replicated = false` collections and
    /// existing `_loam_authority` app KV records.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] atomically without mutating database state if `snapshot` fails
    /// validation or SHA-256 verification, has `snapshot.horizon_hlc` older than the replica's
    /// current horizon, or references an unregistered or local-only **Collection**.
    pub fn fast_forward_to_snapshot(
        &mut self,
        snapshot: &SnapshotBlock,
        expected_sha256: [u8; 32],
    ) -> Result<FastForwardReport, LoamError> {
        let (bytes, horizon_json, snap_meta_json) =
            prepare_verified_snapshot(snapshot, expected_sha256, &self.db.catalog)?;
        let local_node_id = self.db.config().node_id;

        let (empty_mst, frontier_set, evicted_blocks) = self.with_authority_write_tx(|db| {
            let conn = &db.conn;
            let current_horizon = read_horizon_row(conn)?
                .1
                .map_or(Hlc::ZERO, |h| h.horizon_hlc)
                .max(load_last_compacted_hlc(conn)?);
            if snapshot.horizon_hlc < current_horizon {
                return Err(LoamError::Authority(format!(
                    "fast_forward_to_snapshot horizon {:?} is older than current horizon {:?}",
                    snapshot.horizon_hlc, current_horizon
                )));
            }

            let evicted_blocks = load_local_tentative_blocks(conn, local_node_id)?;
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
            doc_meta.has_dormant = false;

            let (empty_mst, frontier_set) = project_snapshot_in_tx(
                conn,
                &db.catalog,
                doc_meta,
                snapshot,
                expected_sha256,
                &bytes,
                &horizon_json,
                &snap_meta_json,
            )?;
            Ok((empty_mst, frontier_set, evicted_blocks))
        })?;

        self.db.mst.replace(empty_mst);
        self.db.cache.frontier = frontier_set.clone();
        self.db.cache.hlc.observe(snapshot.horizon_hlc);
        let mut anchors = snapshot.frontier.clone();
        anchors.extend_from_slice(&snapshot.boundary_anchors);
        let evicted_cids: Vec<Cid> = evicted_blocks.iter().map(|b| b.cid).collect();
        let next_gen = self.db.reactor.reset_from_snapshot(
            snapshot.horizon_hlc,
            frontier_set,
            anchors,
            evicted_cids,
        )?;
        self.db.cache.seen_commit_gen = next_gen;

        Ok(FastForwardReport {
            horizon_hlc: snapshot.horizon_hlc,
            evicted_blocks,
        })
    }
}

fn prepare_verified_snapshot(
    snapshot: &SnapshotBlock,
    expected_sha256: [u8; 32],
    catalog: &CollectionCatalog,
) -> Result<(Vec<u8>, String, String), LoamError> {
    snapshot.validate()?;
    let bytes = encode_snapshot_block(snapshot)?;
    let actual_sha = snapshot.sha256()?;
    if actual_sha != expected_sha256 {
        return Err(LoamError::Authority(
            "SnapshotBlock SHA-256 digest does not match expected_sha256".to_string(),
        ));
    }

    for col in &snapshot.collections {
        let (schema, _) = catalog.get_entry(&col.collection)?;
        if !schema.replicated {
            return Err(LoamError::InvalidSchema(format!(
                "cannot load local-only Collection '{}' from SnapshotBlock",
                schema.name
            )));
        }
    }

    let horizon_state = HorizonState {
        horizon_hlc: snapshot.horizon_hlc,
        sealed_hlc: snapshot.horizon_hlc,
        sealed_seq: 0,
    };
    let horizon_json = serde_json::to_string(&horizon_state)
        .map_err(|e| LoamError::Authority(format!("failed to serialize HorizonState: {e}")))?;
    let snap_meta = SnapshotMeta {
        horizon_hlc: snapshot.horizon_hlc,
        snapshot_sha256: expected_sha256,
    };
    let snap_meta_json = serde_json::to_string(&snap_meta)
        .map_err(|e| LoamError::Authority(format!("failed to serialize SnapshotMeta: {e}")))?;
    Ok((bytes, horizon_json, snap_meta_json))
}

#[allow(clippy::too_many_arguments)]
fn project_snapshot_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut DocMetaStore,
    snapshot: &SnapshotBlock,
    expected_sha256: [u8; 32],
    bytes: &[u8],
    horizon_json: &str,
    snap_meta_json: &str,
) -> Result<(Mst, BTreeSet<Cid>), LoamError> {
    for col in &snapshot.collections {
        let (schema, entry) = catalog.get_entry(&col.collection)?;
        for sdoc in &col.documents {
            let state = doc_state_from_snapshot_doc(sdoc);
            let summary = state.evaluate(schema);
            if summary.is_live {
                let live_stamps = state.to_live_stamps(schema);
                let inline_meta = doc_meta.encode_inline_stamps(conn, &live_stamps, schema)?;
                entry.upsert_live_doc(conn, schema, &sdoc.doc_id, &inline_meta, &state)?;
            } else {
                let state_bytes = state.to_bytes()?;
                doc_meta.upsert_dormant_row(conn, entry.id, &sdoc.doc_id, summary, &state_bytes)?;
            }
        }
    }

    let empty_mst = reset_mst_empty_in_tx(conn)?;
    let frontier_set: BTreeSet<Cid> = snapshot.frontier.iter().copied().collect();
    save_frontier(conn, &frontier_set)?;
    save_compacted_cids(conn, META_COMPACTED_FRONTIER, &snapshot.frontier)?;
    save_compacted_cids(conn, META_COMPACTED_ANCHORS, &snapshot.boundary_anchors)?;
    save_last_compacted_hlc(conn, snapshot.horizon_hlc)?;
    upsert_snapshot_row(
        conn,
        snapshot.horizon_hlc,
        expected_sha256,
        &snapshot.frontier,
        &snapshot.boundary_anchors,
        Some(bytes),
    )?;
    upsert_meta_bytes(conn, META_LAST_PULLED_SEQ, &0u64.to_be_bytes())?;

    for (key, val) in [
        (AUTHORITY_HORIZON_KEY, horizon_json),
        (AUTHORITY_SNAPSHOT_KEY, snap_meta_json),
    ] {
        conn.execute(
            "INSERT INTO _loam_authority (key, version, deleted, value)
             VALUES (?1, 0, 0, ?2)
             ON CONFLICT(key) DO UPDATE SET
                 deleted = 0,
                 value = excluded.value",
            params![key, val],
        )?;
    }
    doc_meta.has_dormant = load_has_dormant(conn)?;
    Ok((empty_mst, frontier_set))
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
            "cold_start_from_snapshot requires an empty _loam_history_log".to_string(),
        ));
    }

    let has_snapshots: i64 =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM _loam_snapshots)", [], |r| {
            r.get(0)
        })?;
    if has_snapshots != 0 {
        return Err(LoamError::Authority(
            "cold_start_from_snapshot cannot run on a replica with existing _loam_snapshots"
                .to_string(),
        ));
    }

    if read_horizon_row(conn)?.1.is_some() {
        return Err(LoamError::Authority(
            "cold_start_from_snapshot cannot run on a replica with a committed Stability Horizon"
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
            "cold_start_from_snapshot requires an empty _loam_dormant_state".to_string(),
        ));
    }

    for schema in catalog.schemas().values().filter(|s| s.replicated) {
        let sql = format!("SELECT EXISTS(SELECT 1 FROM \"{}\")", schema.name);
        let has_rows: i64 = conn.query_row(&sql, [], |r| r.get(0))?;
        if has_rows != 0 {
            return Err(LoamError::Authority(format!(
                "cold_start_from_snapshot requires empty replicated Collection '{}'",
                schema.name
            )));
        }
    }
    Ok(())
}

fn export_collections_fast_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut DocMetaStore,
    schemas: &[CollectionSchema],
    horizon_hlc: Hlc,
) -> Result<Vec<SnapshotCollection>, LoamError> {
    let mut collections = Vec::with_capacity(schemas.len());
    for schema in schemas {
        let (_, entry) = catalog.get_entry(&schema.name)?;
        let mut docs_by_id: BTreeMap<String, SnapshotDocument> = BTreeMap::new();

        let live_ids: Vec<String> = {
            let sql = format!(
                "SELECT \"{DOC_ID_COLUMN}\" FROM \"{}\" ORDER BY \"{DOC_ID_COLUMN}\" ASC",
                schema.name
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut ids = Vec::new();
            for id in rows {
                ids.push(id?);
            }
            ids
        };
        for doc_id in live_ids {
            if let Some(mut state) = entry.load_live_doc_state(conn, doc_meta, schema, &doc_id)? {
                state.flatten_pre_horizon_tombstones(horizon_hlc);
                docs_by_id.insert(doc_id.clone(), snapshot_doc_from_state(doc_id, &state));
            }
        }

        if doc_meta.has_dormant {
            let dormant_rows: Vec<(String, Vec<u8>)> = {
                let mut stmt = conn.prepare_cached(
                    "SELECT doc_id, state_blob
                     FROM _loam_dormant_state
                     WHERE collection_id = ?1
                     ORDER BY doc_id ASC",
                )?;
                let rows = stmt.query_map(params![entry.id.0], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                out
            };
            for (doc_id, blob) in dormant_rows {
                let mut state = DocState::from_bytes(&blob)?;
                state.flatten_pre_horizon_tombstones(horizon_hlc);
                if !state.is_empty() {
                    docs_by_id.insert(doc_id.clone(), snapshot_doc_from_state(doc_id, &state));
                }
            }
        }

        collections.push(SnapshotCollection {
            collection: schema.name.clone(),
            documents: docs_by_id.into_values().collect(),
        });
    }
    Ok(collections)
}

fn export_collections_reconstruct_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    schemas: &[CollectionSchema],
    horizon_hlc: Hlc,
) -> Result<Vec<SnapshotCollection>, LoamError> {
    let base_snap = load_latest_snapshot_up_to(conn, horizon_hlc)?;
    let base_hlc = base_snap.as_ref().map_or(Hlc::ZERO, |(h, _)| *h);
    let last_compacted = load_last_compacted_hlc(conn)?;
    if last_compacted > base_hlc {
        return Err(LoamError::Authority(format!(
            "cannot export_snapshot at {horizon_hlc:?} after local compaction purged history up to {last_compacted:?} without a covering persisted snapshot while post-horizon or tentative mutations are materialized"
        )));
    }

    let replicated_names: HashSet<&str> = schemas.iter().map(|s| s.name.as_str()).collect();
    let mut states_by_col: BTreeMap<String, BTreeMap<String, DocState>> = BTreeMap::new();
    if let Some((_, snap)) = base_snap {
        for col in snap.collections {
            if !replicated_names.contains(col.collection.as_str()) {
                continue;
            }
            let docs = states_by_col.entry(col.collection).or_default();
            for sdoc in col.documents {
                let doc_id = sdoc.doc_id.clone();
                docs.insert(doc_id, doc_state_from_snapshot_doc(&sdoc));
            }
        }
    }

    let blocks = load_stable_materialized_blocks_in_range(conn, base_hlc, horizon_hlc)?;
    for block in &blocks {
        let stamp = LwwStamp::new(block.hlc_ts, block.node_id);
        for (doc_id, op) in &block.mutations {
            let col_name = doc_id.collection();
            if !replicated_names.contains(col_name) {
                continue;
            }
            if !catalog.get_entry(col_name)?.0.replicated {
                continue;
            }
            let state = states_by_col
                .entry(col_name.to_owned())
                .or_default()
                .entry(doc_id.as_str().to_owned())
                .or_default();
            state.apply_doc_op(op, stamp, true);
        }
    }

    let mut collections = Vec::with_capacity(schemas.len());
    for schema in schemas {
        let mut documents = Vec::new();
        if let Some(docs) = states_by_col.remove(&schema.name) {
            for (doc_id, mut state) in docs {
                state.flatten_pre_horizon_tombstones(horizon_hlc);
                if !state.is_empty() {
                    documents.push(snapshot_doc_from_state(doc_id, &state));
                }
            }
        }
        collections.push(SnapshotCollection {
            collection: schema.name.clone(),
            documents,
        });
    }
    Ok(collections)
}

fn compute_snapshot_boundaries(
    prior_frontier: &[Cid],
    prior_anchors: &[Cid],
    pre_horizon_blocks: &[(Cid, Vec<Cid>)],
    surviving_blocks: &[Vec<Cid>],
) -> (Vec<Cid>, Vec<Cid>) {
    let mut pre_set: HashSet<Cid> = HashSet::with_capacity(
        prior_frontier.len() + prior_anchors.len() + pre_horizon_blocks.len(),
    );
    let mut frontier_set: BTreeSet<Cid> = prior_frontier.iter().copied().collect();
    for &cid in prior_frontier {
        pre_set.insert(cid);
    }
    for &cid in prior_anchors {
        pre_set.insert(cid);
    }
    for (cid, _) in pre_horizon_blocks {
        pre_set.insert(*cid);
        frontier_set.insert(*cid);
    }
    for (_, parents) in pre_horizon_blocks {
        for p in parents {
            frontier_set.remove(p);
        }
    }
    let mut anchors_set: BTreeSet<Cid> = BTreeSet::new();
    for parents in surviving_blocks {
        for &p in parents {
            if pre_set.contains(&p) {
                anchors_set.insert(p);
            }
        }
    }
    (
        frontier_set.into_iter().collect(),
        anchors_set.into_iter().collect(),
    )
}

#[allow(clippy::type_complexity)]
fn load_history_partition(
    conn: &Connection,
    horizon_hlc: Hlc,
) -> Result<(Vec<(Cid, Vec<Cid>, MstKey)>, Vec<Vec<Cid>>), LoamError> {
    let mut stmt = conn.prepare(
        "SELECT cid, parents_blob, hlc_ts, is_stable, is_materialized
         FROM _loam_history_log",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
        ))
    })?;
    let mut pre_blocks = Vec::new();
    let mut surviving_parents = Vec::new();
    for row in rows {
        let (cid_bytes, parents_blob, hlc_bytes, is_stable, is_materialized) = row?;
        let cid = Cid::from_slice(&cid_bytes)?;
        let hlc_ts = Hlc::from_slice(&hlc_bytes)?;
        let parents = decode_parents(&parents_blob)?;
        if hlc_ts <= horizon_hlc && is_stable != 0 && is_materialized != 0 {
            pre_blocks.push((cid, parents, MstKey::new(hlc_ts, cid)));
        } else {
            surviving_parents.push(parents);
        }
    }
    Ok((pre_blocks, surviving_parents))
}

fn flatten_tombstones_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut DocMetaStore,
    horizon: Hlc,
) -> Result<usize, LoamError> {
    let schemas: Vec<CollectionSchema> = catalog
        .schemas()
        .values()
        .filter(|s| s.replicated)
        .cloned()
        .collect();
    let mut schema_by_col_id: HashMap<i64, CollectionSchema> =
        HashMap::with_capacity(schemas.len());
    for schema in &schemas {
        let (_, entry) = catalog.get_entry(&schema.name)?;
        schema_by_col_id.insert(entry.id.0, schema.clone());
        let table = &schema.name;
        let select_sql = format!(
            "SELECT \"{DOC_ID_COLUMN}\", \"{LOAM_HLC_COLUMN}\", \"{LOAM_PEER_COLUMN}\", \"{LOAM_FLAGS_COLUMN}\", \"{LOAM_DELTAS_COLUMN}\"
             FROM \"{table}\"
             WHERE \"{LOAM_DELTAS_COLUMN}\" IS NOT NULL"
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
            let mut stamps = doc_meta.decode_inline_stamps(conn, &inline, schema)?;
            if stamps.flatten_pre_horizon_tombstones(horizon) {
                let updated = doc_meta.encode_inline_stamps(conn, &stamps, schema)?;
                update_inline_meta_row(conn, &entry.update_inline_meta_sql, &doc_id, &updated)?;
            }
        }
    }

    let mut dormant_removed = 0usize;
    if doc_meta.has_dormant {
        let dormant_rows: Vec<(i64, String, Vec<u8>)> = {
            let mut stmt = conn.prepare_cached(
                "SELECT collection_id, doc_id, state_blob FROM _loam_dormant_state",
            )?;
            let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item?);
            }
            out
        };
        let mut del_stmt = conn.prepare_cached(
            "DELETE FROM _loam_dormant_state WHERE collection_id = ?1 AND doc_id = ?2",
        )?;
        for (col_id, doc_id, blob) in dormant_rows {
            let mut state = DocState::from_bytes(&blob)?;
            if state.flatten_pre_horizon_tombstones(horizon) {
                if state.is_empty() {
                    del_stmt.execute(params![col_id, doc_id])?;
                    dormant_removed += 1;
                } else {
                    let schema = schema_by_col_id.get(&col_id).ok_or_else(|| {
                        LoamError::Internal(format!(
                            "missing schema for dormant collection_id {col_id}"
                        ))
                    })?;
                    let summary = state.evaluate(schema);
                    let new_blob = state.to_bytes()?;
                    doc_meta.upsert_dormant_row(
                        conn,
                        CollectionId(col_id),
                        &doc_id,
                        summary,
                        &new_blob,
                    )?;
                }
            }
        }
        doc_meta.has_dormant = load_has_dormant(conn)?;
    }

    Ok(dormant_removed)
}

fn snapshot_doc_from_state(doc_id: String, state: &DocState) -> SnapshotDocument {
    let fields = state
        .fields
        .iter()
        .map(|(k, fw)| {
            (
                k.clone(),
                SnapshotField {
                    stamp: fw.stamp,
                    is_stable: fw.is_stable,
                    value: fw.value.clone(),
                },
            )
        })
        .collect();
    let map_fields = state
        .map_fields
        .iter()
        .map(|(k, entry)| (k.clone(), snapshot_map_from_entry(entry)))
        .collect();
    let tombstone = state.tombstone.map(|t| SnapshotStamp {
        stamp: t.stamp,
        is_stable: t.is_stable,
    });
    SnapshotDocument {
        doc_id,
        fields,
        map_fields,
        tombstone,
    }
}

fn snapshot_map_from_entry(entry: &MapEntryState) -> SnapshotMapEntry {
    let scalar = entry.scalar.as_ref().map(|fw| SnapshotField {
        stamp: fw.stamp,
        is_stable: fw.is_stable,
        value: fw.value.clone(),
    });
    let tombstone = entry.tombstone.map(|t| SnapshotStamp {
        stamp: t.stamp,
        is_stable: t.is_stable,
    });
    let (map_stamp, entries) = match &entry.nested {
        Some(n) => (
            n.stamp.map(|ms| SnapshotStamp {
                stamp: ms.stamp,
                is_stable: ms.is_stable,
            }),
            n.entries
                .iter()
                .map(|(k, child)| (k.clone(), snapshot_map_from_entry(child)))
                .collect(),
        ),
        None => (None, BTreeMap::new()),
    };
    SnapshotMapEntry {
        scalar,
        tombstone,
        map_stamp,
        entries,
    }
}

fn doc_state_from_snapshot_doc(doc: &SnapshotDocument) -> DocState {
    let fields = doc
        .fields
        .iter()
        .map(|(k, f)| {
            (
                k.clone(),
                FieldWinner {
                    stamp: f.stamp,
                    value: f.value.clone(),
                    is_stable: f.is_stable,
                },
            )
        })
        .collect();
    let map_fields = doc
        .map_fields
        .iter()
        .map(|(k, e)| (k.clone(), map_entry_from_snapshot(e)))
        .collect();
    let tombstone = doc.tombstone.map(|t| FieldStamp {
        stamp: t.stamp,
        is_stable: t.is_stable,
    });
    DocState {
        fields,
        map_fields,
        tombstone,
    }
}

fn map_entry_from_snapshot(entry: &SnapshotMapEntry) -> MapEntryState {
    let scalar = entry.scalar.as_ref().map(|f| FieldWinner {
        stamp: f.stamp,
        value: f.value.clone(),
        is_stable: f.is_stable,
    });
    let tombstone = entry.tombstone.map(|t| FieldStamp {
        stamp: t.stamp,
        is_stable: t.is_stable,
    });
    let nested = if entry.map_stamp.is_some() || !entry.entries.is_empty() {
        Some(MapState {
            stamp: entry.map_stamp.map(|m| FieldStamp {
                stamp: m.stamp,
                is_stable: m.is_stable,
            }),
            entries: entry
                .entries
                .iter()
                .map(|(k, c)| (k.clone(), map_entry_from_snapshot(c)))
                .collect(),
        })
    } else {
        None
    };
    MapEntryState {
        scalar,
        tombstone,
        nested,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use loam_core::{
        Cid, FieldType, Fields, Hlc, HorizonState, Id, ManualClock, NodeId, SNAPSHOT_WIRE_VERSION,
        SnapshotBlock, Value,
    };

    use super::compute_snapshot_boundaries;
    use crate::{CollectionSchema, FieldDef, LoamConfig, LoamDb, LoamError};

    #[test]
    fn boundary_anchor_extraction_distinguishes_referenced_and_unreferenced_pre_horizon_cids() {
        let c0 = Cid([0x01; 32]);
        let c1 = Cid([0x02; 32]);
        let c2 = Cid([0x03; 32]);
        let c3 = Cid([0x04; 32]);
        let c_prior_anchor = Cid([0x05; 32]);
        let c_surviving_other = Cid([0x99; 32]);

        let pre = vec![(c0, vec![]), (c1, vec![c0]), (c2, vec![c1]), (c3, vec![])];
        let surviving = vec![vec![c0, c2], vec![c_prior_anchor, c_surviving_other]];
        let (frontier, anchors) =
            compute_snapshot_boundaries(&[], &[c_prior_anchor], &pre, &surviving);

        assert_eq!(frontier, vec![c2, c3]);
        assert_eq!(anchors, vec![c0, c2, c_prior_anchor]);

        let (frontier2, anchors2) =
            compute_snapshot_boundaries(&frontier, &anchors, &[], &surviving);
        assert_eq!(frontier2, frontier);
        assert_eq!(anchors2, anchors);
    }

    #[test]
    fn cold_start_from_snapshot_rejects_sha256_mismatch_atomically_without_mutation() {
        let mut db = LoamDb::open_in_memory(NodeId([0x01; 32])).expect("open");
        db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
            "title",
            FieldType::Text,
            false,
        )))
        .expect("register");

        let snap = SnapshotBlock {
            version: SNAPSHOT_WIRE_VERSION,
            horizon_hlc: Hlc::new(1_000, 0),
            frontier: vec![Cid([0xAA; 32])],
            boundary_anchors: vec![Cid([0xBB; 32])],
            collections: Vec::new(),
        };
        let wrong_sha = [0xFF; 32];
        let err = db
            .authority()
            .cold_start_from_snapshot(&snap, wrong_sha)
            .expect_err("wrong sha256 must fail");
        assert!(matches!(err, LoamError::Authority(_)));

        assert!(db.authority().horizon().unwrap().is_none());
        assert!(db.authority().snapshot_meta().unwrap().is_none());
        assert!(db.sync().frontier().is_empty());

        let good_sha = snap.sha256().expect("sha");
        db.put(
            &Id::raw("items", "i1"),
            &Fields::new().set("title", "local"),
        )
        .expect("put local");
        let non_empty_err = db
            .authority()
            .cold_start_from_snapshot(&snap, good_sha)
            .expect_err("non-empty history must fail");
        assert!(matches!(non_empty_err, LoamError::Authority(_)));
        assert!(db.authority().horizon().unwrap().is_none());
    }

    #[test]
    fn cold_start_from_snapshot_rejects_already_initialized_replica_without_history() {
        let mut db = LoamDb::open_in_memory(NodeId([0x01; 32])).expect("open");
        db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
            "title",
            FieldType::Text,
            false,
        )))
        .expect("register");

        let snap1 = SnapshotBlock {
            version: SNAPSHOT_WIRE_VERSION,
            horizon_hlc: Hlc::new(500, 0),
            frontier: vec![Cid([0x01; 32])],
            boundary_anchors: Vec::new(),
            collections: Vec::new(),
        };
        let sha1 = snap1.sha256().expect("sha1");
        db.authority()
            .cold_start_from_snapshot(&snap1, sha1)
            .expect("initial cold start");

        // Second cold_start_from_snapshot with a newer horizon must be rejected atomically even
        // though `_loam_history_log` is still empty.
        let snap2 = SnapshotBlock {
            version: SNAPSHOT_WIRE_VERSION,
            horizon_hlc: Hlc::new(1_000, 0),
            frontier: vec![Cid([0x02; 32])],
            boundary_anchors: Vec::new(),
            collections: Vec::new(),
        };
        let sha2 = snap2.sha256().expect("sha2");
        let err = db
            .authority()
            .cold_start_from_snapshot(&snap2, sha2)
            .expect_err("second cold start must fail");
        assert!(matches!(err, LoamError::Authority(_)));
        assert_eq!(
            db.authority().horizon().unwrap().unwrap().horizon_hlc,
            Hlc::new(500, 0)
        );
        assert_eq!(db.sync().frontier(), vec![Cid([0x01; 32])]);
    }

    #[test]
    fn export_snapshot_reconstructs_exact_horizon_state_excluding_post_horizon_mutations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(1_000));
        let mut db = LoamDb::open_with_config(
            dir.path().join("reconstruct.sqlite"),
            LoamConfig::new(NodeId([0x01; 32])).with_clock(Arc::clone(&clock)),
        )
        .expect("open");
        db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
            "title",
            FieldType::Text,
            false,
        )))
        .expect("register");

        // Pre-horizon baseline: i1="KeepV1", i2="PreDeleteTarget", i3="TombstonedBefore".
        db.put(
            &Id::raw("items", "i1"),
            &Fields::new().set("title", "KeepV1"),
        )
        .expect("put i1");
        clock.set_ms(1_050);
        db.put(
            &Id::raw("items", "i2"),
            &Fields::new().set("title", "PreDeleteTarget"),
        )
        .expect("put i2");
        clock.set_ms(1_080);
        db.put(
            &Id::raw("items", "i3"),
            &Fields::new().set("title", "TombstonedBefore"),
        )
        .expect("put i3");
        clock.set_ms(1_100);
        db.delete(&Id::raw("items", "i3")).expect("del i3 pre");

        // Commit Stability Horizon at 1_100.
        db.authority()
            .apply_horizon(HorizonState {
                horizon_hlc: Hlc::new(1_100, 0),
                sealed_hlc: Hlc::new(1_100, 0),
                sealed_seq: 0,
            })
            .expect("apply 1100");

        // Mutate locally post-horizon: overwrite i1, delete i2, insert i4.
        clock.set_ms(1_200);
        db.put(
            &Id::raw("items", "i1"),
            &Fields::new().set("title", "PostV2"),
        )
        .expect("overwrite i1 post");
        clock.set_ms(1_250);
        db.delete(&Id::raw("items", "i2")).expect("del i2 post");
        clock.set_ms(1_300);
        db.put(
            &Id::raw("items", "i4"),
            &Fields::new().set("title", "PostNew"),
        )
        .expect("put i4 post");

        // export_snapshot() at 1_100 must exclude all > 1_100 mutations AND keep pre-horizon i2!
        let snap = db.authority().export_snapshot().expect("export 1100");
        assert!(snap.validate().is_ok());
        assert_eq!(snap.collections.len(), 1);
        let docs = &snap.collections[0].documents;
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].doc_id, "i1");
        assert_eq!(
            docs[0].fields["title"].value,
            Value::Text("KeepV1".to_string())
        );
        assert_eq!(docs[1].doc_id, "i2");
        assert_eq!(
            docs[1].fields["title"].value,
            Value::Text("PreDeleteTarget".to_string())
        );

        // Running `compact_to_horizon()` without a persisted snapshot while post-horizon
        // mutations are materialized makes reconstructing the pre-horizon baseline impossible.
        clock.set_ms(1_000);
        let mut db2 = LoamDb::open_with_config(
            dir.path().join("reconstruct2.sqlite"),
            LoamConfig::new(NodeId([0x02; 32])).with_clock(Arc::clone(&clock)),
        )
        .expect("open2");
        db2.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
            "title",
            FieldType::Text,
            false,
        )))
        .expect("reg2");
        db2.put(&Id::raw("items", "a"), &Fields::new().set("title", "V1"))
            .expect("put a");
        db2.authority()
            .apply_horizon(HorizonState {
                horizon_hlc: Hlc::new(1_100, 0),
                sealed_hlc: Hlc::new(1_100, 0),
                sealed_seq: 0,
            })
            .expect("horizon 1100");
        clock.set_ms(1_200);
        db2.put(&Id::raw("items", "a"), &Fields::new().set("title", "V2"))
            .expect("put a post");
        db2.authority()
            .compact_to_horizon()
            .expect("compact without snapshot");
        let missing_hist_err = db2
            .authority()
            .export_snapshot()
            .expect_err("cannot export snapshot without base snapshot or pre-horizon history");
        assert!(matches!(missing_hist_err, LoamError::Authority(_)));
    }

    #[test]
    fn fast_forward_to_snapshot_rejects_bad_sha256_or_older_horizon_atomically_without_mutation() {
        let mut db = LoamDb::open_in_memory(NodeId([0x01; 32])).expect("open");
        db.register_collection(&CollectionSchema::new("items").field(FieldDef::new(
            "title",
            FieldType::Text,
            false,
        )))
        .expect("register");
        db.put(
            &Id::raw("items", "local-item"),
            &Fields::new().set("title", "KeepMe"),
        )
        .expect("put local");
        db.authority()
            .apply_horizon(HorizonState {
                horizon_hlc: Hlc::new(2_000, 0),
                sealed_hlc: Hlc::new(2_000, 0),
                sealed_seq: 0,
            })
            .expect("apply 2000");

        let newer_snap = SnapshotBlock {
            version: SNAPSHOT_WIRE_VERSION,
            horizon_hlc: Hlc::new(2_500, 0),
            frontier: vec![Cid([0xAA; 32])],
            boundary_anchors: Vec::new(),
            collections: Vec::new(),
        };
        let wrong_sha_err = db
            .authority()
            .fast_forward_to_snapshot(&newer_snap, [0xFF; 32])
            .expect_err("bad sha256 must fail");
        assert!(matches!(wrong_sha_err, LoamError::Authority(_)));

        let older_snap = SnapshotBlock {
            version: SNAPSHOT_WIRE_VERSION,
            horizon_hlc: Hlc::new(1_500, 0),
            frontier: vec![Cid([0xBB; 32])],
            boundary_anchors: Vec::new(),
            collections: Vec::new(),
        };
        let older_sha = older_snap.sha256().expect("older sha");
        let older_err = db
            .authority()
            .fast_forward_to_snapshot(&older_snap, older_sha)
            .expect_err("older horizon must fail");
        assert!(matches!(older_err, LoamError::Authority(_)));

        // Local state, horizon, and rejected log remain completely unmutated.
        assert_eq!(
            db.get(&Id::raw("items", "local-item"))
                .unwrap()
                .unwrap()
                .get("title"),
            Some(&Value::Text("KeepMe".to_string()))
        );
        assert_eq!(
            db.authority().horizon().unwrap().unwrap().horizon_hlc,
            Hlc::new(2_000, 0)
        );
        assert!(db.authority().rejected_blocks().unwrap().is_empty());
    }
}
