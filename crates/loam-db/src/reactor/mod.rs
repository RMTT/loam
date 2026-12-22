mod dag;
mod materialize;

use std::collections::BTreeSet;

use loam_core::{Cid, EventBlock};
use rusqlite::Connection;

pub(crate) use self::dag::{AdmittedBlock, ReactorState, compute_retired_frontier};
use self::materialize::materialize_batch_in_tx;
pub(crate) use self::materialize::validate_and_capture_remote_scope;
use crate::error::LoamError;
use crate::storage::{CollectionCatalog, DocMetaStore, RollbackCache, with_immediate_tx};

/// Incoming [`EventBlock`] paired with optional Authority-supplied causal projection metadata
/// for partial-sync ingestion.
///
/// Leaving `projected_parents` as `None` and `compacted_anchors` empty preserves full-node
/// ingestion semantics using [`EventBlock::parents`] unchanged.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{DocOp, EventBlock, Hlc, Id, NodeId, Value};
/// use loam_db::ProjectedEventBlock;
///
/// let block = EventBlock::new(
///     vec![],
///     BTreeMap::from([(
///         Id::raw("items", "1"),
///         DocOp::Upsert(BTreeMap::from([("k".to_string(), Value::Text("v".to_string()))])),
///     )]),
///     Hlc::new(1, 0),
///     NodeId([1u8; 32]),
/// )
/// .unwrap();
/// let projected = ProjectedEventBlock::from_block(block);
/// assert!(projected.projected_parents.is_none());
/// assert!(projected.compacted_anchors.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedEventBlock {
    /// Immutable verified **EventBlock** (original `parents` and `cid` are never rewritten).
    pub block: EventBlock,
    /// Optional sorted/deduplicated projected parent [`Cid`]s used to gate reactor ordering and
    /// retire entries from **MaterializedFrontier** when pulling sliced blocks from an **Authority**.
    pub projected_parents: Option<Vec<Cid>>,
    /// Subset of `projected_parents` (or `block.parents`) certified by the **Authority** as
    /// compacted at or below the replica's local horizon.
    pub compacted_anchors: Vec<Cid>,
}

impl ProjectedEventBlock {
    /// Wraps a full [`EventBlock`] with no projection or compacted-anchor overrides.
    #[must_use]
    pub const fn from_block(block: EventBlock) -> Self {
        Self {
            block,
            projected_parents: None,
            compacted_anchors: Vec::new(),
        }
    }

    /// Wraps a sliced [`EventBlock`] with Authority-computed `projected_parents` and
    /// `compacted_anchors`.
    #[must_use]
    pub const fn with_projection(
        block: EventBlock,
        projected_parents: Vec<Cid>,
        compacted_anchors: Vec<Cid>,
    ) -> Self {
        Self {
            block,
            projected_parents: Some(projected_parents),
            compacted_anchors,
        }
    }
}

/// Default maximum number of **EventBlock**s coalesced into one materialization WAL batch.
pub const DEFAULT_REACTOR_BATCH_BLOCKS: usize = 50;

/// Summary returned by [`crate::LoamDb::ingest_blocks`].
///
/// # Examples
///
/// ```
/// use loam_db::ReactorIngestReport;
///
/// let report = ReactorIngestReport {
///     ready: 1,
///     pending: 2,
///     duplicates: 0,
/// };
/// assert_eq!(report.ready, 1);
/// assert_eq!(report.pending, 2);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReactorIngestReport {
    /// Number of new **EventBlock**s persisted and immediately ready to materialize.
    pub ready: usize,
    /// Number of new **EventBlock**s persisted as unmaterialized (`is_materialized = 0`)
    /// waiting in the pending pool for missing causal parents.
    pub pending: usize,
    /// Number of incoming **EventBlock**s already present in `_loam_history_log` (or duplicated
    /// within the same batch).
    pub duplicates: usize,
}

/// Snapshot of the causal reactor's unmaterialized queue depths returned by
/// [`crate::LoamDb::reactor_status`].
///
/// # Examples
///
/// ```
/// use loam_core::NodeId;
/// use loam_db::{LoamDb, ReactorStatus};
///
/// let db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
/// assert_eq!(db.reactor_status(), ReactorStatus { ready: 0, pending: 0 });
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReactorStatus {
    /// Number of persisted **EventBlock**s whose causal parents are all materialized and that are
    /// queued in `ReadyQueue`.
    pub ready: usize,
    /// Number of persisted **EventBlock**s parked in `PendingPool` waiting on missing causal
    /// parents.
    pub pending: usize,
}

/// Executes one atomic materialization batch of up to `max_blocks` causally ready
/// **EventBlock**s inside a single SQLite `BEGIN IMMEDIATE ... COMMIT` transaction.
pub(crate) fn execute_materialization_batch(
    reactor: &mut ReactorState,
    conn: &Connection,
    catalog: &CollectionCatalog,
    doc_meta: &mut RollbackCache<DocMetaStore>,
    max_blocks: usize,
) -> Result<Option<(usize, BTreeSet<Cid>)>, LoamError> {
    if max_blocks == 0 {
        return Ok(None);
    }

    let batch = reactor.plan_batch(max_blocks);
    if batch.is_empty() {
        return Ok(None);
    }

    let next_frontier = match with_immediate_tx(conn, |conn| {
        let meta_ref = doc_meta.ensure_loaded(|| DocMetaStore::load(conn))?;
        materialize_batch_in_tx(conn, catalog, meta_ref, &batch)
    }) {
        Ok(frontier) => frontier,
        Err(err) => {
            doc_meta.reload_best_effort(|| DocMetaStore::load(conn));
            return Err(err);
        }
    };

    reactor.commit_materialized_batch(&batch);
    Ok(Some((batch.len(), next_frontier)))
}
