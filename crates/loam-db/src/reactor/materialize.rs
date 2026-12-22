use std::collections::{BTreeMap, BTreeSet};

use loam_core::{Cid, Id, LwwStamp};
use rusqlite::Connection;

use crate::doc_state::DocState;
use crate::error::LoamError;
use crate::schema::CollectionSchema;
use crate::storage::{
    CatalogEntry, CollectionCatalog, DocMetaStore, load_frontier, load_history_block_by_cid,
    mark_history_block_materialized, save_frontier,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocOrigin {
    Live,
    Dormant,
    Absent,
}

struct CachedDocEntry {
    state: DocState,
    origin: DocOrigin,
}

/// Materializes `batch_cids` into **Present Table**s, `_loam_dormant_state`, `_loam_history_log`,
/// and `_loam_meta['materialized_frontier']` inside the caller's active SQLite transaction.
///
/// Returns the updated **Materialized Frontier** to install in memory once `COMMIT` succeeds.
pub(crate) fn materialize_batch_in_tx(
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut DocMetaStore,
    batch_cids: &[Cid],
) -> Result<BTreeSet<Cid>, LoamError> {
    let mut frontier = load_frontier(conn)?;
    let mut touched_docs: BTreeMap<Id, CachedDocEntry> = BTreeMap::new();

    for &cid in batch_cids {
        let (block, is_stable) = load_history_block_by_cid(conn, cid)?;
        let stamp = LwwStamp::new(block.hlc_ts, block.node_id);

        for (doc_key, op) in &block.mutations {
            let (schema, entry) = catalog.get_entry(doc_key.collection())?;
            if !schema.replicated {
                return Err(LoamError::InvalidSchema(format!(
                    "cannot materialize remote EventBlock into local-only Collection '{}'",
                    schema.name
                )));
            }

            let cached = match touched_docs.entry(doc_key.clone()) {
                std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::btree_map::Entry::Vacant(v) => {
                    let loaded = load_doc_state(conn, doc_meta, schema, entry, doc_key.as_str())?;
                    v.insert(loaded)
                }
            };
            if let Some(scope) = block.scopes.get(doc_key) {
                cached.state.scope = Some(scope.clone());
            } else if cached.state.scope.is_none()
                && let Some(scope_col) = schema.scope_field.as_deref()
                && let Some(loam_core::Value::Text(scope)) = cached.state.resolved_field(scope_col)
            {
                cached.state.scope = Some(scope);
            }
            cached.state.apply_doc_op(op, stamp, is_stable);
        }

        mark_history_block_materialized(conn, cid)?;
        for &parent_cid in &block.parents {
            frontier.remove(&parent_cid);
        }
        frontier.insert(block.cid);
    }

    for (doc_key, cached) in touched_docs {
        let (schema, entry) = catalog.get_entry(doc_key.collection())?;
        let doc_id = doc_key.as_str();
        let summary = cached.state.evaluate(schema);

        if summary.is_live {
            let live_stamps = cached.state.to_live_stamps(schema);
            let inline_meta = doc_meta.encode_inline_stamps(conn, &live_stamps, schema)?;
            entry.upsert_live_doc(conn, schema, doc_id, &inline_meta, &cached.state)?;
            if cached.origin == DocOrigin::Dormant {
                doc_meta.delete_dormant_row(conn, entry.id, doc_id)?;
            }
        } else {
            if cached.origin == DocOrigin::Live {
                entry.delete_live_doc(conn, doc_id)?;
            }
            if !(cached.origin == DocOrigin::Absent && cached.state.is_empty()) {
                let state_bytes = cached.state.to_bytes()?;
                doc_meta.upsert_dormant_row(conn, entry.id, doc_id, summary, &state_bytes)?;
            }
        }
    }

    save_frontier(conn, &frontier)?;
    Ok(frontier)
}

fn load_doc_state(
    conn: &Connection,
    doc_meta: &mut DocMetaStore,
    schema: &CollectionSchema,
    entry: &CatalogEntry,
    doc_id: &str,
) -> Result<CachedDocEntry, LoamError> {
    if let Some(live_state) = entry.load_live_doc_state(conn, doc_meta, schema, doc_id)? {
        return Ok(CachedDocEntry {
            state: live_state,
            origin: DocOrigin::Live,
        });
    }
    if let Some(blob) = doc_meta.load_dormant_blob(conn, entry.id, doc_id)? {
        return Ok(CachedDocEntry {
            state: DocState::from_bytes(&blob)?,
            origin: DocOrigin::Dormant,
        });
    }
    Ok(CachedDocEntry {
        state: DocState::default(),
        origin: DocOrigin::Absent,
    })
}
