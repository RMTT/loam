use std::collections::{BTreeSet, HashMap, HashSet};

use loam_core::codec::decode_parents;
use loam_core::{Cid, Hlc, MstKey};
use rusqlite::{Connection, params};

use super::LoamAuthority;
use crate::doc_state::{DocState, InlineMetaRow, PeerId};
use crate::error::LoamError;
use crate::mst_store::{reload_mst, remove_mst_keys_in_tx};
use crate::schema::{
    CollectionSchema, DOC_ID_COLUMN, LOAM_DELTAS_COLUMN, LOAM_FLAGS_COLUMN, LOAM_HLC_COLUMN,
    LOAM_PEER_COLUMN,
};
use crate::storage::{
    CollectionCatalog, CollectionId, DocMetaStore, META_COMPACTED_ANCHORS, META_COMPACTED_FRONTIER,
    canonicalize_cids, load_compacted_cids, load_has_dormant, load_last_compacted_hlc,
    load_last_cut_hlc, save_compacted_cids, save_last_compacted_hlc, update_inline_meta_row,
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

impl LoamAuthority<'_> {
    /// Runs zero-download local horizon compaction up to the committed **Stability Horizon**
    /// (`_loam/horizon`), purging `hlc_ts <= horizon_hlc AND is_stable = 1 AND is_materialized = 1`
    /// blocks from `_loam_history_log`, pruning those keys and unreachable `_mst_nodes` from the
    /// **MST** (skipped in `SyncMode::Partial` where `_mst_nodes` is omitted), flattening
    /// pre-horizon tombstones in `_loam_dormant_state` and `_loam_deltas`, and seeding
    /// **Compacted Boundary Anchor**s.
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

        self.with_authority_write_tx_post(
            |db| {
                let conn = &db.conn;
                let prior_frontier = load_compacted_cids(conn, META_COMPACTED_FRONTIER)?;
                let prior_anchors = load_compacted_cids(conn, META_COMPACTED_ANCHORS)?;
                let last_cut_hlc = load_last_cut_hlc(conn)?;
                let (pre_blocks, surviving_parents) =
                    load_history_partition(conn, horizon_hlc, true)?;

                let pre_pairs: Vec<(Cid, Vec<Cid>)> = pre_blocks
                    .iter()
                    .map(|(cid, parents, _)| (*cid, parents.clone()))
                    .collect();
                let (frontier, mut anchors) = compute_compaction_boundaries(
                    &prior_frontier,
                    &prior_anchors,
                    &pre_pairs,
                    &surviving_parents,
                );
                if last_cut_hlc > horizon_hlc && !prior_anchors.is_empty() {
                    anchors.extend_from_slice(&prior_anchors);
                    anchors = canonicalize_cids(&anchors);
                }
                save_compacted_cids(conn, META_COMPACTED_FRONTIER, &frontier)?;
                save_compacted_cids(conn, META_COMPACTED_ANCHORS, &anchors)?;

                let blocks_removed = pre_blocks.len();
                let mut purged_cids = Vec::with_capacity(blocks_removed);
                if !pre_blocks.is_empty() {
                    let mut del_hist =
                        conn.prepare_cached("DELETE FROM _loam_history_log WHERE cid = ?1")?;
                    let mut mst_keys = Vec::with_capacity(blocks_removed);
                    for (cid, _, key) in &pre_blocks {
                        del_hist.execute(params![cid.0.as_slice()])?;
                        mst_keys.push(*key);
                        purged_cids.push(*cid);
                    }
                    if db.sync_mode().is_full() {
                        let mst = db.mst.ensure_loaded(|| reload_mst(conn))?;
                        remove_mst_keys_in_tx(conn, mst, mst_keys)?;
                    }
                }
                let prev_compacted = load_last_compacted_hlc(conn)?;
                save_last_compacted_hlc(conn, prev_compacted.max(horizon_hlc))?;

                let doc_meta = db
                    .cache
                    .doc_meta
                    .ensure_loaded(|| DocMetaStore::load(conn))?;
                let dormant_rows_removed =
                    flatten_tombstones_in_tx(conn, &db.catalog, doc_meta, horizon_hlc)?;

                let mut retained_anchors = frontier;
                retained_anchors.extend(&anchors);
                let report = CompactionReport {
                    horizon_hlc,
                    blocks_removed,
                    dormant_rows_removed,
                    boundary_anchors_retained: anchors.len(),
                };
                Ok((report, purged_cids, retained_anchors))
            },
            |db, (report, purged_cids, retained_anchors)| {
                db.reactor
                    .apply_compaction(horizon_hlc, &purged_cids, &retained_anchors);
                Ok(report)
            },
        )
    }
}

fn compute_compaction_boundaries(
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
    include_unmaterialized_surviving: bool,
) -> Result<(Vec<(Cid, Vec<Cid>, MstKey)>, Vec<Vec<Cid>>), LoamError> {
    let mut stmt = conn.prepare(
        "SELECT cid, parents_blob, projected_parents_blob, hlc_ts, is_stable, is_materialized
         FROM _loam_history_log",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Option<Vec<u8>>>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut pre_blocks = Vec::new();
    let mut surviving_parents = Vec::new();
    for row in rows {
        let (cid_bytes, parents_blob, projected_blob, hlc_bytes, is_stable, is_materialized) = row?;
        let cid = Cid::from_slice(&cid_bytes)?;
        let hlc_ts = Hlc::from_slice(&hlc_bytes)?;
        let mut parents = decode_parents(&parents_blob)?;
        if let Some(pb) = projected_blob {
            parents.extend(decode_parents(&pb)?);
            parents.sort_unstable();
            parents.dedup();
        }
        if hlc_ts <= horizon_hlc && is_stable != 0 && is_materialized != 0 {
            pre_blocks.push((cid, parents, MstKey::new(hlc_ts, cid)));
        } else if is_materialized != 0 || include_unmaterialized_surviving {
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
                if stamps.is_empty() {
                    entry.delete_live_doc(conn, &doc_id)?;
                } else {
                    let updated = doc_meta.encode_inline_stamps(conn, &stamps, schema)?;
                    update_inline_meta_row(conn, &entry.update_inline_meta_sql, &doc_id, &updated)?;
                }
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

#[cfg(test)]
mod tests {
    use loam_core::Cid;

    use super::compute_compaction_boundaries;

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
            compute_compaction_boundaries(&[], &[c_prior_anchor], &pre, &surviving);

        assert_eq!(frontier, vec![c2, c3]);
        assert_eq!(anchors, vec![c0, c2, c_prior_anchor]);

        let (frontier2, anchors2) =
            compute_compaction_boundaries(&frontier, &anchors, &[], &surviving);
        assert_eq!(frontier2, frontier);
        assert_eq!(anchors2, anchors);
    }

    #[test]
    fn compact_to_horizon_retains_post_horizon_bootstrap_anchors_until_horizon_catches_up() {
        use std::sync::Arc;

        use loam_core::{
            BootstrapResponse, CollectionFilter, CoreError, EncryptionContext, Hlc, HorizonState,
            MapKey, NodeId, PayloadCipher, SyncFilter, SyncMode,
        };
        use tempfile::tempdir;

        use crate::storage::{META_COMPACTED_ANCHORS, load_compacted_cids};
        use crate::{LoamConfig, LoamDb};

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

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("anchors.sqlite");
        let filter = SyncFilter::partial(vec![CollectionFilter::whole("tasks").unwrap()]).unwrap();
        let mut db = LoamDb::open_with_config(
            &path,
            LoamConfig::new(NodeId([0x31; 32]))
                .with_sync_mode(SyncMode::partial(filter.clone()).unwrap())
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("open");

        let anchor_post = Cid([0xA7; 32]);
        let frontier_post = Cid([0xB8; 32]);
        db.authority()
            .cold_start_from_bootstrap(&[BootstrapResponse {
                cut_seq: 4,
                cut_hlc: Hlc::new(2_000, 0),
                horizon_hlc: Hlc::new(1_000, 0),
                horizon_frontier: vec![],
                frontier: vec![frontier_post],
                boundary_anchors: vec![anchor_post],
                chunks: vec![],
                docs: vec![],
                next_cursor: None,
            }])
            .expect("bootstrap");

        // While last_cut_hlc (2_000) > horizon_hlc (1_000), unreferenced bootstrap anchors must survive.
        let r1 = db
            .authority()
            .compact_to_horizon()
            .expect("compact at 1000");
        assert!(r1.boundary_anchors_retained >= 2);
        let stored1 = load_compacted_cids(&db.conn, META_COMPACTED_ANCHORS).expect("load anchors");
        assert!(stored1.contains(&anchor_post));
        assert!(stored1.contains(&frontier_post));
        drop(db);

        let mut reopened = LoamDb::open_with_config(
            &path,
            LoamConfig::new(NodeId([0x31; 32]))
                .with_sync_mode(SyncMode::partial(filter).unwrap())
                .with_cipher(Arc::new(NoopCipher)),
        )
        .expect("reopen");
        let stored_reopen =
            load_compacted_cids(&reopened.conn, META_COMPACTED_ANCHORS).expect("load after reopen");
        assert!(stored_reopen.contains(&anchor_post));
        assert!(stored_reopen.contains(&frontier_post));

        // Once horizon catches up to last_cut_hlc (2_000), unreferenced prior anchors prune normally.
        reopened
            .authority()
            .apply_horizon(HorizonState {
                horizon_hlc: Hlc::new(2_000, 0),
                sealed_hlc: Hlc::new(2_000, 0),
                sealed_seq: 4,
                horizon_frontier: vec![],
            })
            .expect("advance horizon to 2000");
        reopened
            .authority()
            .compact_to_horizon()
            .expect("compact at 2000");
        let stored2 = load_compacted_cids(&reopened.conn, META_COMPACTED_ANCHORS)
            .expect("load after catchup");
        assert!(stored2.is_empty());
    }
}
