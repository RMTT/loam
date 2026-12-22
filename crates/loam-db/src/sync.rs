use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};

use loam_core::{
    Cid, DEFAULT_SYNC_CHUNK_BLOCKS, EventBlock, KeyInterval, MstKey, RBSR_TRUNCATION_THRESHOLD,
    ReconcileItem, SubtreeSummary, SyncMessage,
};

use crate::engine::LoamDb;
use crate::error::LoamError;
use crate::storage;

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

/// Default maximum number of round-trip steps permitted per [`SyncSession`].
pub const DEFAULT_SYNC_MAX_ROUNDS: usize = 64;

/// Default maximum number of consecutive peer `has_more_blocks = true` steps without progress.
pub const DEFAULT_SYNC_MAX_EMPTY_MORE_STEPS: usize = 8;

/// Default maximum number of distinct block keys a [`SyncSession`] will request from its peer.
pub const DEFAULT_SYNC_MAX_REQUESTED_KEYS: usize = 65_536;

/// Configuration for a Sans-I/O bidirectional RBSR [`SyncSession`].
///
/// # Examples
///
/// ```
/// use loam_db::{DEFAULT_SYNC_CHUNK_BLOCKS, RBSR_TRUNCATION_THRESHOLD, SyncConfig};
///
/// let cfg = SyncConfig::default()
///     .with_chunk_size(32)
///     .with_truncation_threshold(30);
/// assert_eq!(cfg.chunk_size, 32);
/// assert_eq!(cfg.truncation_threshold, RBSR_TRUNCATION_THRESHOLD);
/// assert_eq!(SyncConfig::default().chunk_size, DEFAULT_SYNC_CHUNK_BLOCKS);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncConfig {
    /// Maximum number of [`EventBlock`]s sent per Phase 3 topological infill chunk.
    pub chunk_size: usize,
    /// RBSR truncation cutoff: divergent subtrees with `< truncation_threshold` entries emit raw
    /// `(hlc_ts, cid)` keys directly rather than splitting further.
    pub truncation_threshold: u64,
    /// Maximum protocol steps processed in a single [`SyncSession`] before aborting.
    pub max_rounds: usize,
    /// Maximum consecutive `has_more_blocks = true` steps without new blocks, ranges, or wants.
    pub max_empty_more_steps: usize,
    /// Maximum total unique keys this side may request from its peer during one [`SyncSession`].
    pub max_requested_keys: usize,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_SYNC_CHUNK_BLOCKS,
            truncation_threshold: RBSR_TRUNCATION_THRESHOLD,
            max_rounds: DEFAULT_SYNC_MAX_ROUNDS,
            max_empty_more_steps: DEFAULT_SYNC_MAX_EMPTY_MORE_STEPS,
            max_requested_keys: DEFAULT_SYNC_MAX_REQUESTED_KEYS,
        }
    }
}

impl SyncConfig {
    /// Sets the maximum number of [`EventBlock`]s transmitted per Phase 3 topological chunk
    /// (clamped to at least `1`).
    #[must_use]
    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.max(1);
        self
    }

    /// Sets the RBSR subtree truncation threshold (clamped to at least `1`).
    #[must_use]
    pub fn with_truncation_threshold(mut self, threshold: u64) -> Self {
        self.truncation_threshold = threshold.max(1);
        self
    }

    /// Sets the maximum protocol rounds allowed per [`SyncSession`] (clamped to at least `1`).
    #[must_use]
    pub fn with_max_rounds(mut self, max_rounds: usize) -> Self {
        self.max_rounds = max_rounds.max(1);
        self
    }

    /// Sets the maximum consecutive empty `has_more_blocks = true` steps allowed before aborting
    /// (clamped to at least `1`).
    #[must_use]
    pub fn with_max_empty_more_steps(mut self, max_steps: usize) -> Self {
        self.max_empty_more_steps = max_steps.max(1);
        self
    }

    /// Sets the maximum number of unique keys this side may request from its peer
    /// (clamped to at least `1`).
    #[must_use]
    pub fn with_max_requested_keys(mut self, max_keys: usize) -> Self {
        self.max_requested_keys = max_keys.max(1);
        self
    }
}

/// Cumulative counters recorded by a [`SyncSession`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncStats {
    /// Number of protocol messages processed via [`LoamSync::step`] (equals RTT count at session
    /// completion for 1-RTT idle checks and multi-round RBSR).
    pub rounds: usize,
    /// Total [`SyncMessage`]s emitted by this side (including initial `Hello` for initiators).
    pub messages_sent: usize,
    /// Total [`SyncMessage`]s received by this side.
    pub messages_received: usize,
    /// Total [`EventBlock`]s transmitted to the peer.
    pub blocks_sent: usize,
    /// Total [`EventBlock`]s received from the peer.
    pub blocks_received: usize,
    /// Total [`EventBlock`]s materialized into **Present Table**s during this session.
    pub blocks_applied: usize,
    /// Number of received [`EventBlock`]s still parked in `PendingPool` after the last chunk.
    pub blocks_pending: usize,
    /// Total duplicate [`EventBlock`]s observed across incoming chunks.
    pub blocks_duplicates: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncRole {
    Initiator,
    Responder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncPhase {
    AwaitingHello,
    Active,
    Complete,
}

/// Sans-I/O state machine for bidirectional RBSR peer reconciliation and topological streaming.
///
/// Created via [`LoamSync::initiate`] or [`LoamSync::responder`] and driven purely through
/// [`LoamSync::step`] without owning sockets or async runtimes.
#[derive(Debug, Clone)]
pub struct SyncSession {
    role: SyncRole,
    phase: SyncPhase,
    config: SyncConfig,
    stats: SyncStats,
    push_keys: BTreeSet<MstKey>,
    sent_keys: HashSet<MstKey>,
    requested_keys: HashSet<MstKey>,
    empty_more_steps: usize,
}

impl SyncSession {
    fn new(role: SyncRole, config: SyncConfig) -> Self {
        let initial_phase = match role {
            SyncRole::Initiator => SyncPhase::Active,
            SyncRole::Responder => SyncPhase::AwaitingHello,
        };
        Self {
            role,
            phase: initial_phase,
            config: SyncConfig {
                chunk_size: config.chunk_size.max(1),
                truncation_threshold: config.truncation_threshold.max(1),
                max_rounds: config.max_rounds.max(1),
                max_empty_more_steps: config.max_empty_more_steps.max(1),
                max_requested_keys: config.max_requested_keys.max(1),
            },
            stats: SyncStats::default(),
            push_keys: BTreeSet::new(),
            sent_keys: HashSet::new(),
            requested_keys: HashSet::new(),
            empty_more_steps: 0,
        }
    }

    /// Returns `true` once both reconciliation and chunked payload streaming have completed.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.phase, SyncPhase::Complete)
    }

    /// Returns cumulative message, round-trip, and block counters for this session.
    #[must_use]
    pub const fn stats(&self) -> SyncStats {
        self.stats
    }

    fn queue_push(&mut self, key: MstKey) {
        if !self.sent_keys.contains(&key) {
            self.push_keys.insert(key);
        }
    }

    fn mark_received(&mut self, key: MstKey) {
        self.push_keys.remove(&key);
        self.sent_keys.insert(key);
        self.requested_keys.insert(key);
    }

    fn mark_requested(&mut self, key: MstKey) -> Result<bool, LoamError> {
        if self.requested_keys.contains(&key) {
            return Ok(false);
        }
        if self.requested_keys.len() >= self.config.max_requested_keys {
            return Err(LoamError::InvalidQuery(format!(
                "SyncSession exceeded max_requested_keys ({})",
                self.config.max_requested_keys
            )));
        }
        Ok(self.requested_keys.insert(key))
    }
}

/// Transport-agnostic synchronization handle returned by [`LoamDb::sync`].
///
/// Exposes the replica's **Materialized Frontier**, causal-DAG delta extraction (`export_since`,
/// `export_cids`), reactor-backed ingestion/materialization (`load_blocks`), and Sans-I/O
/// bidirectional RBSR [`SyncSession`] orchestration (`initiate`, `responder`, `step`).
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
        self.db.cache.frontier.iter().copied().collect()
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
        storage::load_history_blocks_since(&self.db.conn, remote_frontier)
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
        storage::load_history_blocks_by_cids(&self.db.conn, cids)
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
        self.db.load_blocks_atomic(blocks)
    }

    fn ensure_full_sync_mode(&self) -> Result<(), LoamError> {
        if self.db.config().sync_mode.is_partial() {
            return Err(LoamError::PartialSyncRequiresAuthority(
                "P2P RBSR sync requires SyncMode::Full; partial nodes sync only via an Authority"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Starts a Sans-I/O RBSR synchronization session as the initiator with default [`SyncConfig`],
    /// returning the session state and the initial [`SyncMessage::Hello`] handshake message.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{NodeId, SyncMessage};
    /// use loam_db::LoamDb;
    ///
    /// let mut a = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// let mut b = LoamDb::open_in_memory(NodeId([2u8; 32])).unwrap();
    /// let (mut sess_a, hello) = a.sync().initiate().unwrap();
    /// let mut sess_b = b.sync().responder().unwrap();
    /// let reply = b.sync().step(&mut sess_b, hello).unwrap().unwrap();
    /// assert_eq!(reply, SyncMessage::Done);
    /// assert!(a.sync().step(&mut sess_a, reply).unwrap().is_none());
    /// assert!(sess_a.is_complete() && sess_b.is_complete());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::PartialSyncRequiresAuthority`] in `SyncMode::Partial`, or [`LoamError`]
    /// if reading the cached root summary or pinned **MST** root fails.
    pub fn initiate(&mut self) -> Result<(SyncSession, SyncMessage), LoamError> {
        self.initiate_with_config(SyncConfig::default())
    }

    /// Starts a Sans-I/O RBSR synchronization session as the initiator with custom [`SyncConfig`].
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::NodeId;
    /// use loam_db::{LoamDb, SyncConfig};
    ///
    /// let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// let (sess, _hello) = db.sync().initiate_with_config(SyncConfig::default().with_chunk_size(16)).unwrap();
    /// assert!(!sess.is_complete());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::PartialSyncRequiresAuthority`] in `SyncMode::Partial`, or [`LoamError`]
    /// if reading the cached root summary or pinned **MST** root fails.
    pub fn initiate_with_config(
        &mut self,
        config: SyncConfig,
    ) -> Result<(SyncSession, SyncMessage), LoamError> {
        self.ensure_full_sync_mode()?;
        let root = self.db.mst_root_summary()?;
        let root_split = self.db.with_mst_store(|mst, store| mst.root_split(store))?;
        let mut session = SyncSession::new(SyncRole::Initiator, config);
        session.stats.messages_sent = 1;
        Ok((session, SyncMessage::Hello { root, root_split }))
    }

    /// Creates a Sans-I/O RBSR responder [`SyncSession`] with default [`SyncConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::PartialSyncRequiresAuthority`] in `SyncMode::Partial`.
    pub fn responder(&self) -> Result<SyncSession, LoamError> {
        self.responder_with_config(SyncConfig::default())
    }

    /// Creates a Sans-I/O RBSR responder [`SyncSession`] with custom [`SyncConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::PartialSyncRequiresAuthority`] in `SyncMode::Partial`.
    pub fn responder_with_config(&self, config: SyncConfig) -> Result<SyncSession, LoamError> {
        self.ensure_full_sync_mode()?;
        Ok(SyncSession::new(SyncRole::Responder, config))
    }

    /// Advances `session` by one incoming [`SyncMessage`], applying any received [`EventBlock`]
    /// chunk incrementally through the causal reactor and returning the next outbound message (or
    /// `None` once synchronization is complete).
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{NodeId, SyncMessage};
    /// use loam_db::LoamDb;
    ///
    /// let mut a = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
    /// let mut b = LoamDb::open_in_memory(NodeId([2u8; 32])).unwrap();
    /// let (mut sess_a, hello) = a.sync().initiate().unwrap();
    /// let mut sess_b = b.sync().responder().unwrap();
    /// let done = b.sync().step(&mut sess_b, hello).unwrap().unwrap();
    /// assert_eq!(done, SyncMessage::Done);
    /// assert!(a.sync().step(&mut sess_a, done).unwrap().is_none());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::PartialSyncRequiresAuthority`] in `SyncMode::Partial`, or [`LoamError`]
    /// if `incoming` is malformed, unexpected for `session`'s role, or fails **MST** / storage /
    /// reactor verification.
    pub fn step(
        &mut self,
        session: &mut SyncSession,
        incoming: SyncMessage,
    ) -> Result<Option<SyncMessage>, LoamError> {
        self.ensure_full_sync_mode()?;
        incoming.validate()?;
        if matches!(session.phase, SyncPhase::Complete) {
            return Err(LoamError::InvalidQuery(
                "SyncSession is already complete".to_string(),
            ));
        }
        if session.stats.rounds >= session.config.max_rounds {
            return Err(LoamError::InvalidQuery(format!(
                "SyncSession exceeded max_rounds ({})",
                session.config.max_rounds
            )));
        }

        match incoming {
            SyncMessage::Done => {
                if session.phase == SyncPhase::AwaitingHello {
                    return Err(LoamError::InvalidQuery(
                        "responder SyncSession expected SyncMessage::Hello before Done".to_string(),
                    ));
                }
                session.stats.messages_received += 1;
                session.stats.rounds += 1;
                session.phase = SyncPhase::Complete;
                Ok(None)
            }
            SyncMessage::Hello { root, root_split } => {
                if session.role != SyncRole::Responder || session.phase != SyncPhase::AwaitingHello
                {
                    return Err(LoamError::InvalidQuery(
                        "unexpected SyncMessage::Hello for SyncSession state".to_string(),
                    ));
                }
                session.stats.messages_received += 1;
                session.stats.rounds += 1;
                session.phase = SyncPhase::Active;
                let local_root = self.db.mst_root_summary()?;
                if root == local_root {
                    session.phase = SyncPhase::Complete;
                    session.stats.messages_sent += 1;
                    return Ok(Some(SyncMessage::Done));
                }

                let mut out_reconcile = Vec::new();
                let mut out_wants = BTreeSet::new();
                if root.count == 0 {
                    for key in self
                        .db
                        .with_mst_store(|mst, store| mst.open_range_keys(store, KeyInterval::ALL))?
                    {
                        session.queue_push(key);
                    }
                } else if local_root.count == 0 {
                    out_reconcile.push(ReconcileItem::NeedRange {
                        interval: KeyInterval::ALL,
                    });
                } else if let Some(item) = root_split {
                    self.reconcile_item(session, item, &mut out_reconcile, &mut out_wants)?;
                } else if local_root.count < session.config.truncation_threshold {
                    let keys = self.db.with_mst_store(|mst, store| {
                        mst.open_range_keys(store, KeyInterval::ALL)
                    })?;
                    out_reconcile.push(ReconcileItem::Keys {
                        interval: KeyInterval::ALL,
                        keys,
                    });
                } else if let Some(item) =
                    self.db.with_mst_store(|mst, store| mst.root_split(store))?
                {
                    out_reconcile.push(item);
                }

                self.emit_step(session, out_reconcile, out_wants, false)
            }
            SyncMessage::Step {
                reconcile,
                want_keys,
                blocks,
                has_more_blocks,
            } => {
                if session.phase != SyncPhase::Active {
                    return Err(LoamError::InvalidQuery(
                        "responder SyncSession expected SyncMessage::Hello before Step".to_string(),
                    ));
                }

                let received_keys: Vec<MstKey> = blocks
                    .iter()
                    .map(|b| MstKey::new(b.hlc_ts, b.cid))
                    .collect();
                let received_count = received_keys.len();
                let report = if blocks.is_empty() {
                    IngestReport::default()
                } else {
                    self.load_blocks(blocks)?
                };

                session.stats.messages_received += 1;
                session.stats.rounds += 1;
                if received_count > 0 {
                    for key in received_keys {
                        session.mark_received(key);
                    }
                    session.stats.blocks_received += received_count;
                    session.stats.blocks_applied += report.applied;
                    session.stats.blocks_duplicates += report.duplicates;
                }
                session.stats.blocks_pending = self.db.reactor_status().pending;

                let new_non_dup = received_count.saturating_sub(report.duplicates);
                let made_progress =
                    !reconcile.is_empty() || !want_keys.is_empty() || new_non_dup > 0;
                if has_more_blocks && !made_progress {
                    session.empty_more_steps += 1;
                    if session.empty_more_steps > session.config.max_empty_more_steps {
                        return Err(LoamError::InvalidQuery(format!(
                            "SyncSession exceeded max_empty_more_steps ({})",
                            session.config.max_empty_more_steps
                        )));
                    }
                } else {
                    session.empty_more_steps = 0;
                }

                for key in want_keys {
                    if storage::history_contains_cid(&self.db.conn, key.cid())? {
                        session.queue_push(key);
                    }
                }

                let mut out_reconcile = Vec::new();
                let mut out_wants = BTreeSet::new();
                for item in reconcile {
                    self.reconcile_item(session, item, &mut out_reconcile, &mut out_wants)?;
                }

                self.emit_step(session, out_reconcile, out_wants, has_more_blocks)
            }
        }
    }

    fn emit_step(
        &mut self,
        session: &mut SyncSession,
        out_reconcile: Vec<ReconcileItem>,
        out_wants: BTreeSet<MstKey>,
        peer_has_more_blocks: bool,
    ) -> Result<Option<SyncMessage>, LoamError> {
        // Hold Phase 3 chunk streaming until all local range splits have finished so queued keys
        // always drain in strictly ascending (hlc_ts, cid) topological order across chunks.
        let out_blocks = if out_reconcile.is_empty() {
            self.pop_next_block_chunk(session)?
        } else {
            Vec::new()
        };
        let out_has_more = !session.push_keys.is_empty();
        let we_have_work = !out_reconcile.is_empty()
            || !out_wants.is_empty()
            || !out_blocks.is_empty()
            || out_has_more;

        if !we_have_work && !peer_has_more_blocks {
            session.phase = SyncPhase::Complete;
            return Ok(None);
        }

        if out_reconcile.is_empty()
            && out_wants.is_empty()
            && !out_has_more
            && !peer_has_more_blocks
        {
            session.phase = SyncPhase::Complete;
        }

        session.stats.messages_sent += 1;
        session.stats.blocks_sent += out_blocks.len();
        Ok(Some(SyncMessage::Step {
            reconcile: out_reconcile,
            want_keys: out_wants.into_iter().collect(),
            blocks: out_blocks,
            has_more_blocks: out_has_more,
        }))
    }

    fn pop_next_block_chunk(
        &mut self,
        session: &mut SyncSession,
    ) -> Result<Vec<EventBlock>, LoamError> {
        if session.push_keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut cids = Vec::with_capacity(session.config.chunk_size.min(session.push_keys.len()));
        for _ in 0..session.config.chunk_size {
            let Some(key) = session.push_keys.pop_first() else {
                break;
            };
            session.sent_keys.insert(key);
            cids.push(key.cid());
        }
        self.export_cids(&cids)
    }

    fn reconcile_item(
        &mut self,
        session: &mut SyncSession,
        item: ReconcileItem,
        out_reconcile: &mut Vec<ReconcileItem>,
        out_wants: &mut BTreeSet<MstKey>,
    ) -> Result<(), LoamError> {
        match item {
            ReconcileItem::Split {
                interval,
                entries,
                children,
            } => {
                for &entry in &entries {
                    if !self.db.reactor.is_known_or_compacted(&entry)
                        && !storage::history_contains_cid(&self.db.conn, entry.cid())?
                        && session.mark_requested(entry)?
                    {
                        out_wants.insert(entry);
                    }
                }
                for (idx, child_opt) in children.into_iter().enumerate() {
                    let child_interval = KeyInterval {
                        lower: idx.checked_sub(1).map(|i| entries[i]).or(interval.lower),
                        upper: entries.get(idx).copied().or(interval.upper),
                    };
                    let remote_summary = child_opt.unwrap_or(SubtreeSummary::EMPTY);
                    let local_summary = self
                        .db
                        .with_mst_store(|mst, store| mst.interval_summary(store, child_interval))?;
                    if local_summary == remote_summary {
                        continue;
                    }
                    if local_summary.count == 0 {
                        out_reconcile.push(ReconcileItem::NeedRange {
                            interval: child_interval,
                        });
                    } else if remote_summary.count == 0 {
                        for key in self.db.with_mst_store(|mst, store| {
                            mst.open_range_keys(store, child_interval)
                        })? {
                            session.queue_push(key);
                        }
                    } else if local_summary.count < session.config.truncation_threshold {
                        let keys = self.db.with_mst_store(|mst, store| {
                            mst.open_range_keys(store, child_interval)
                        })?;
                        out_reconcile.push(ReconcileItem::Keys {
                            interval: child_interval,
                            keys,
                        });
                    } else if let Some(next_item) = self
                        .db
                        .with_mst_store(|mst, store| mst.interval_split(store, child_interval))?
                    {
                        out_reconcile.push(next_item);
                    }
                }
            }
            ReconcileItem::Keys {
                interval,
                keys: remote_keys,
            } => {
                let local_keys = self
                    .db
                    .with_mst_store(|mst, store| mst.open_range_keys(store, interval))?;
                let push_keys = &mut session.push_keys;
                let sent_keys = &session.sent_keys;
                let mut remote_only_keys = Vec::new();
                diff_sorted_keys(
                    &local_keys,
                    &remote_keys,
                    |local_only| {
                        if !sent_keys.contains(&local_only) {
                            push_keys.insert(local_only);
                        }
                    },
                    |remote_only| remote_only_keys.push(remote_only),
                );
                for remote_only in remote_only_keys {
                    if !self.db.reactor.is_known_or_compacted(&remote_only)
                        && session.mark_requested(remote_only)?
                    {
                        out_wants.insert(remote_only);
                    }
                }
            }
            ReconcileItem::NeedRange { interval } => {
                for key in self
                    .db
                    .with_mst_store(|mst, store| mst.open_range_keys(store, interval))?
                {
                    session.queue_push(key);
                }
            }
        }
        Ok(())
    }
}

fn diff_sorted_keys(
    local: &[MstKey],
    remote: &[MstKey],
    mut on_local_only: impl FnMut(MstKey),
    mut on_remote_only: impl FnMut(MstKey),
) {
    let mut i = 0usize;
    let mut j = 0usize;
    while i < local.len() && j < remote.len() {
        match local[i].cmp(&remote[j]) {
            Ordering::Less => {
                on_local_only(local[i]);
                i += 1;
            }
            Ordering::Greater => {
                on_remote_only(remote[j]);
                j += 1;
            }
            Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    while i < local.len() {
        on_local_only(local[i]);
        i += 1;
    }
    while j < remote.len() {
        on_remote_only(remote[j]);
        j += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use loam_core::{FieldType, Fields, NodeId, SyncMessage};
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use tempfile::tempdir;

    use crate::{CollectionSchema, FieldDef, LoamDb};

    fn install_mst_select_counter(db: &LoamDb) -> Arc<AtomicUsize> {
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        db.conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            if matches!(ctx.action, AuthAction::Select)
                && ctx
                    .accessor
                    .is_some_and(|table| table.eq_ignore_ascii_case("_mst_nodes"))
            {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            Authorization::Allow
        }));
        count
    }

    #[test]
    fn idle_one_rtt_sync_reads_zero_mst_descendant_pages() {
        let dir = tempdir().expect("tempdir");
        let path_a = dir.path().join("idle_a.db");
        let path_b = dir.path().join("idle_b.db");

        let schema =
            CollectionSchema::new("notes").field(FieldDef::new("body", FieldType::Text, false));

        {
            let mut a = LoamDb::open(&path_a, NodeId([1u8; 32])).unwrap();
            let mut b = LoamDb::open(&path_b, NodeId([2u8; 32])).unwrap();
            a.register_collection(&schema).unwrap();
            b.register_collection(&schema).unwrap();

            a.tx(|tx| {
                for i in 0..200 {
                    tx.create_raw("notes", &Fields::new().set("body", format!("note-{i}")))?;
                }
                Ok(())
            })
            .unwrap();
            let blocks = a.sync().export_since(&[]).unwrap();
            b.sync().load_blocks(blocks).unwrap();
        }

        // Reopen both replicas so LRU caches are cold; only the pinned right spine is in RAM.
        let mut a = LoamDb::open(&path_a, NodeId([1u8; 32])).unwrap();
        let mut b = LoamDb::open(&path_b, NodeId([2u8; 32])).unwrap();

        let selects_a = install_mst_select_counter(&a);
        let selects_b = install_mst_select_counter(&b);

        let (mut sess_a, hello) = a.sync().initiate().unwrap();
        let mut sess_b = b.sync().responder().unwrap();

        let reply = b.sync().step(&mut sess_b, hello).unwrap().unwrap();
        assert_eq!(reply, SyncMessage::Done);
        assert!(a.sync().step(&mut sess_a, reply).unwrap().is_none());

        assert!(sess_a.is_complete() && sess_b.is_complete());
        assert_eq!(sess_a.stats().rounds, 1);
        assert_eq!(sess_b.stats().rounds, 1);
        assert_eq!(
            selects_a.load(Ordering::SeqCst),
            0,
            "initiator idle 1-RTT sync must execute 0 _mst_nodes SELECTs"
        );
        assert_eq!(
            selects_b.load(Ordering::SeqCst),
            0,
            "responder idle 1-RTT sync must execute 0 _mst_nodes SELECTs"
        );
    }
}
