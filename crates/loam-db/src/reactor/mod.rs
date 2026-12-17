mod dag;
mod materialize;

use std::collections::BTreeSet;

use loam_core::Cid;
use rusqlite::Connection;

pub(crate) use self::dag::ReactorState;
use self::materialize::materialize_batch_in_tx;
use crate::error::LoamError;
use crate::storage::{CollectionCatalog, DocMetaStore, RollbackCache, with_immediate_tx};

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
