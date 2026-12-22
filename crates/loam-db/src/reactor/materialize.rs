use std::collections::{BTreeMap, BTreeSet};

use loam_core::{Cid, DocOp, Id, LwwStamp, Value};
use rusqlite::Connection;

use crate::doc_state::DocState;
use crate::error::LoamError;
use crate::schema::CollectionSchema;
use crate::storage::{
    CatalogEntry, CollectionCatalog, DocMetaStore, load_frontier,
    load_history_block_and_projected_parents_by_cid, mark_history_block_materialized,
    save_frontier,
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
        let (block, is_stable, projected_parents) =
            load_history_block_and_projected_parents_by_cid(conn, cid)?;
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
            validate_and_capture_remote_scope(
                schema,
                doc_key,
                op,
                block.scopes.get(doc_key).map(String::as_str),
                &mut cached.state,
            )?;
            cached.state.apply_doc_op(op, stamp, is_stable);
        }

        mark_history_block_materialized(conn, cid)?;
        let dep_parents = projected_parents.as_deref().unwrap_or(&block.parents);
        for &parent_cid in dep_parents {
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

pub(crate) fn validate_and_capture_remote_scope(
    schema: &CollectionSchema,
    doc_key: &Id,
    op: &DocOp,
    meta_scope: Option<&str>,
    state: &mut DocState,
) -> Result<(), LoamError> {
    let Some(scope_col) = schema.scope_field.as_deref() else {
        if meta_scope.is_some() {
            return Err(LoamError::ImmutableScope(format!(
                "unscoped Collection '{}' must not carry scope metadata for '{doc_key}'",
                schema.name
            )));
        }
        return Ok(());
    };

    let Some(meta_scope) = meta_scope.filter(|s| !s.is_empty()) else {
        return Err(LoamError::ImmutableScope(format!(
            "missing non-empty scope metadata for scoped Document '{doc_key}'"
        )));
    };

    let op_scope_val = match op {
        DocOp::Upsert(fields) => fields.get(scope_col),
        DocOp::Patch { fields, maps } => {
            if maps.contains_key(scope_col) {
                return Err(LoamError::ImmutableScope(format!(
                    "Patch map delta must not target scope field '{scope_col}' for '{doc_key}'"
                )));
            }
            fields.get(scope_col)
        }
        DocOp::DeleteDoc => None,
    };
    if let Some(val) = op_scope_val {
        match val {
            Value::Text(s) if s == meta_scope => {}
            other => {
                return Err(LoamError::ImmutableScope(format!(
                    "EventBlock scope '{meta_scope}' conflicts with DocOp field '{scope_col}' ({other:?}) for '{doc_key}'"
                )));
            }
        }
    }

    let existing_scope = state
        .scope
        .clone()
        .or_else(|| match state.resolved_field(scope_col) {
            Some(Value::Text(s)) => Some(s),
            _ => None,
        });
    if let Some(existing) = existing_scope.as_deref()
        && existing != meta_scope
    {
        return Err(LoamError::ImmutableScope(format!(
            "Document '{doc_key}' scope is immutable: existing '{existing}', remote '{meta_scope}'"
        )));
    }

    state.scope = Some(meta_scope.to_string());
    Ok(())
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
