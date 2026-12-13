use loam_core::{Cid, EventBlock};

use crate::engine::LoamDb;
use crate::error::LoamError;

/// Summary returned by [`LoamSync::load_blocks`].
///
/// # Examples
///
/// ```
/// use loam_db::IngestReport;
///
/// let report = IngestReport {
///     applied: 2,
///     pending: 1,
///     duplicates: 0,
/// };
/// assert_eq!(report.applied, 2);
/// assert_eq!(report.pending, 1);
/// assert_eq!(report.duplicates, 0);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestReport {
    /// Number of **EventBlock**s materialized into **Present Table**s during this load call
    /// (including any previously parked blocks unblocked by this batch).
    pub applied: usize,
    /// Number of newly ingested **EventBlock**s from this batch still parked in `PendingPool`
    /// waiting on missing causal parents.
    pub pending: usize,
    /// Number of incoming **EventBlock**s already present in `_loam_history_log` (or duplicated
    /// within the same batch).
    pub duplicates: usize,
}

/// Transport-agnostic synchronization handle returned by [`LoamDb::sync`].
///
/// Exposes the replica's **Materialized Frontier**, causal-DAG delta extraction (`export_since`,
/// `export_cids`), and reactor-backed ingestion/materialization (`load_blocks`) so applications can
/// replicate across any custom transport channel.
pub struct LoamSync<'a> {
    pub(crate) db: &'a mut LoamDb,
}

impl LoamSync<'_> {
    /// Returns the sorted [`Cid`]s currently forming the replica's **Materialized Frontier**.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::LoamDb;
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// assert!(db.sync().frontier().is_empty());
    /// ```
    #[must_use]
    pub fn frontier(&self) -> Vec<Cid> {
        self.db.materialized_frontier_inner()
    }

    /// Exports all [`EventBlock`]s missing from `remote_frontier` in ascending `(hlc_ts, cid)`
    /// topological order.
    ///
    /// Walks causal `parents` backward from any CIDs in `remote_frontier` present in local history
    /// to exclude their transitive ancestors; unknown remote CIDs are ignored without error.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{FieldType, Fields, NodeId};
    /// use loam_db::{CollectionSchema, FieldDef, LoamDb};
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// db.register_collection(
    ///     &CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false)),
    /// )
    /// .unwrap();
    /// db.create_raw("notes", &Fields::new().set("body", "hello")).unwrap();
    /// let blocks = db.sync().export_since(&[]).unwrap();
    /// assert_eq!(blocks.len(), 1);
    /// let frontier = db.sync().frontier();
    /// assert!(db.sync().export_since(&frontier).unwrap().is_empty());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite or stored [`EventBlock`] verification fails.
    pub fn export_since(&self, remote_frontier: &[Cid]) -> Result<Vec<EventBlock>, LoamError> {
        self.db.export_since_inner(remote_frontier)
    }

    /// Exports the requested [`EventBlock`]s matching `cids` in ascending `(hlc_ts, cid)`
    /// topological order.
    ///
    /// Duplicate CIDs in `cids` are emitted once and unknown CIDs are omitted without error.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{FieldType, Fields, NodeId};
    /// use loam_db::{CollectionSchema, FieldDef, LoamDb};
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// db.register_collection(
    ///     &CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false)),
    /// )
    /// .unwrap();
    /// db.create_raw("notes", &Fields::new().set("body", "hello")).unwrap();
    /// let frontier = db.sync().frontier();
    /// assert_eq!(db.sync().export_cids(&frontier).unwrap().len(), 1);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError`] if SQLite or stored [`EventBlock`] verification fails.
    pub fn export_cids(&self, cids: &[Cid]) -> Result<Vec<EventBlock>, LoamError> {
        self.db.export_cids_inner(cids)
    }

    /// Verifies, deduplicates, persists, and materializes incoming remote [`EventBlock`]s through
    /// the causal materialization reactor.
    ///
    /// Blocks whose causal parents are already materialized (including ancestors supplied in the
    /// same batch) are merged deterministically into **Present Table**s and `_loam_dormant_state`,
    /// advancing the **Materialized Frontier**. Out-of-order blocks with missing parents remain
    /// durably parked in `PendingPool` until their ancestors arrive.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::{IngestReport, LoamDb};
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// let report = db.sync().load_blocks(Vec::new()).unwrap();
    /// assert_eq!(report, IngestReport::default());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::Core`] if any block fails CID or structural verification,
    /// [`LoamError::CausalViolation`] if any parent-child edge violates `parent.hlc_ts < child.hlc_ts`,
    /// or [`LoamError`] if persistence or materialization fails.
    pub fn load_blocks(
        &mut self,
        blocks: impl IntoIterator<Item = EventBlock>,
    ) -> Result<IngestReport, LoamError> {
        let (new_cids, staged) = self.db.ingest_blocks_inner(blocks, false)?;
        if new_cids.is_empty() {
            return Ok(IngestReport {
                applied: 0,
                pending: 0,
                duplicates: staged.duplicates,
            });
        }
        let applied = self.db.flush_reactor()?;
        let pending = self.db.count_pending_cids(&new_cids)?;
        Ok(IngestReport {
            applied,
            pending,
            duplicates: staged.duplicates,
        })
    }
}
