use std::collections::{BTreeMap, HashMap};

use loam_core::codec::{BinaryReader, decode_value, encode_value, put_len, put_str};
use loam_core::{CoreError, DocOp, Hlc, LoamMap, LwwStamp, MapDelta, NodeId, Value};
use serde::{Deserialize, Serialize};

use crate::bitpack::{decode_bitset, encode_bitset, put_varint, read_bool_byte, read_varint};
use crate::error::LoamError;
pub use crate::map_state::{MapEntryState, MapStampNode, MapState};
use crate::map_state::{
    decode_map_entry_state, decode_map_stamp_node, encode_map_entry_state, encode_map_stamp_node,
};
use crate::schema::CollectionSchema;

const DELTAS_FORMAT_V1: u8 = 1;
const FLAG_BASE_IS_STABLE: u8 = 1 << 0;
const FLAG_HAS_UNSTAMPED: u8 = 1 << 1;
const FLAG_HAS_TOMBSTONE: u8 = 1 << 2;
const FLAG_HAS_EXTRA_FIELDS: u8 = 1 << 3;
const FLAG_HAS_MAP_META: u8 = 1 << 4;
const FLAG_HAS_EXTRA_MAP_FIELDS: u8 = 1 << 5;
const FLAG_KNOWN_MASK: u8 = FLAG_BASE_IS_STABLE
    | FLAG_HAS_UNSTAMPED
    | FLAG_HAS_TOMBSTONE
    | FLAG_HAS_EXTRA_FIELDS
    | FLAG_HAS_MAP_META
    | FLAG_HAS_EXTRA_MAP_FIELDS;

/// Interned integer replica identifier referencing `_loam_peers.peer_id`.
///
/// # Examples
///
/// ```
/// use loam_db::PeerId;
///
/// assert_eq!(PeerId::ZERO, PeerId(0));
/// assert_ne!(PeerId(1), PeerId::ZERO);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub i64);

impl PeerId {
    /// Uninitialized SQLite column default (`_loam_peer = 0`).
    pub const ZERO: Self = Self(0);
}

pub(crate) trait PeerLookup<E> {
    fn resolve_peer(&mut self, peer_id: PeerId) -> Result<NodeId, E>;
    fn intern_peer(&mut self, node_id: NodeId) -> Result<PeerId, E>;
}

/// Winning LWW entry for a single **Document** field inside dormant CRDT state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldWinner {
    /// Winning `(hlc_ts, node_id)` Last-Write-Wins stamp.
    pub stamp: LwwStamp,
    /// Winning field value.
    pub value: Value,
    /// Whether the event that wrote this winning value is **Causally Stable**.
    pub is_stable: bool,
}

impl FieldWinner {
    /// Returns the winning `(stamp, is_stable)` metadata without the field value.
    #[must_use]
    pub const fn field_stamp(&self) -> FieldStamp {
        FieldStamp {
            stamp: self.stamp,
            is_stable: self.is_stable,
        }
    }

    /// Constructs a [`FieldWinner`] from a [`FieldStamp`] and field [`Value`].
    #[must_use]
    pub const fn from_stamp(field_stamp: FieldStamp, value: Value) -> Self {
        Self {
            stamp: field_stamp.stamp,
            value,
            is_stable: field_stamp.is_stable,
        }
    }
}

/// Value-free LWW stamp (`(hlc_ts, node_id)` + `is_stable`) for a single live **Document** field
/// whose winning value resides in its **Present Table**.
///
/// # Examples
///
/// ```
/// use loam_core::{Hlc, LwwStamp, NodeId};
/// use loam_db::FieldStamp;
///
/// let stamp = FieldStamp {
///     stamp: LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
///     is_stable: false,
/// };
/// assert!(!stamp.is_stable);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FieldStamp {
    /// Winning `(hlc_ts, node_id)` Last-Write-Wins stamp.
    pub stamp: LwwStamp,
    /// Whether the event that wrote this winning value is **Causally Stable**.
    pub is_stable: bool,
}

/// **Document**-level deletion tombstone watermark (`(stamp, is_stable)`).
pub type TombstoneWinner = FieldStamp;

/// Summary metadata projected by `<collection>_meta` views and [`crate::Reader::meta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocMetaSummary {
    /// Whether the **Document** is projected as live into its **Present Table**.
    pub is_live: bool,
    /// Maximum winning HLC across fields and tombstone.
    pub updated_hlc: Hlc,
    /// Replica identifier associated with `updated_hlc`.
    pub updated_by: NodeId,
    /// `true` iff every winning field value (and any tombstone) has `is_stable == true`.
    pub is_stable: bool,
}

/// Compact inline CRDT metadata stored in the four `_loam_*` columns of a live replicated
/// **Present Table** row (`_loam_hlc`, `_loam_peer`, `_loam_flags`, `_loam_deltas`).
///
/// # Examples
///
/// ```
/// use loam_core::Hlc;
/// use loam_db::{InlineMetaRow, PeerId};
///
/// let row = InlineMetaRow::fresh_live(Hlc::new(100, 0), PeerId(1), 3, false).unwrap();
/// assert!(row.deltas.is_none());
/// assert_eq!(InlineMetaRow::unpack_flags(row.flags).unwrap(), (3, false));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineMetaRow {
    /// Winning maximum HLC timestamp across the live **Document** (`_loam_hlc`, 10-byte BE).
    pub base_hlc: Hlc,
    /// Interned `_loam_peers.peer_id` associated with `base_hlc` (`_loam_peer`).
    pub base_peer_id: PeerId,
    /// Packed integer `((base_field_count as i64) << 1) | i64::from(doc_is_stable)` (`_loam_flags`).
    pub flags: i64,
    /// Optional versioned stamp-grouped override blob (`_loam_deltas`); `None` whenever fields
    /// `0..base_field_count` share the base stamp with no tombstone or unknown fields.
    pub deltas: Option<Vec<u8>>,
}

impl InlineMetaRow {
    /// Packs `(base_field_count, is_stable)` into the `_loam_flags` integer column.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `base_field_count` overflows `i64::MAX >> 1`.
    pub fn pack_flags(base_field_count: usize, is_stable: bool) -> Result<i64, CoreError> {
        let count_i64 = i64::try_from(base_field_count).map_err(|_| {
            CoreError::InvalidEncoding("base_field_count exceeds i64::MAX".to_string())
        })?;
        let shifted = count_i64.checked_mul(2).ok_or_else(|| {
            CoreError::InvalidEncoding("base_field_count overflows _loam_flags".to_string())
        })?;
        Ok(shifted | i64::from(is_stable))
    }

    /// Unpacks `_loam_flags` into `(base_field_count, is_stable)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `flags` is negative.
    pub fn unpack_flags(flags: i64) -> Result<(usize, bool), CoreError> {
        if flags < 0 {
            return Err(CoreError::InvalidEncoding(format!(
                "negative _loam_flags value {flags}"
            )));
        }
        let is_stable = (flags & 1) != 0;
        let field_count = usize::try_from(flags >> 1).map_err(|_| {
            CoreError::InvalidEncoding(format!("_loam_flags count out of range: {flags}"))
        })?;
        Ok((field_count, is_stable))
    }

    /// Constructs the fast-path `deltas = None` metadata row for a freshly created or whole-updated
    /// live **Document** whose `0..field_count` columns share `(base_hlc, base_peer_id, is_stable)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `field_count` overflows `_loam_flags`.
    pub fn fresh_live(
        base_hlc: Hlc,
        base_peer_id: PeerId,
        field_count: usize,
        is_stable: bool,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            base_hlc,
            base_peer_id,
            flags: Self::pack_flags(field_count, is_stable)?,
            deltas: None,
        })
    }
    /// Returns `true` iff all four inline columns still hold their SQLite `DEFAULT` placeholder
    /// values (`Hlc::ZERO`, `PeerId::ZERO`, `flags = 0`, `deltas = None`).
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.base_hlc == Hlc::ZERO
            && self.base_peer_id == PeerId::ZERO
            && self.flags == 0
            && self.deltas.is_none()
    }

    /// Decodes an existing live [`InlineMetaRow`], applies `candidate` LWW stamp to `op` directly by
    /// column index, and re-encodes the updated [`InlineMetaRow`].
    pub(crate) fn advance_live_mutations<E>(
        &self,
        schema: &CollectionSchema,
        field_indices: &HashMap<String, usize>,
        op: &DocOp,
        pre_tx_maps: &BTreeMap<String, LoamMap>,
        candidate: FieldStamp,
        peers: &mut impl PeerLookup<E>,
    ) -> Result<Self, E>
    where
        E: From<CoreError>,
    {
        let (changed_fields, map_deltas) = match op {
            DocOp::Upsert(fields) => (Some(fields), None),
            DocOp::Patch { fields, maps } => (Some(fields), Some(maps)),
            DocOp::DeleteDoc => (None, None),
        };
        let DecodedInlineMeta {
            mut slots,
            tombstone,
            mut extra_fields,
            extra_map_fields,
            mut map_slots,
        } = decode_inline_slots(
            self,
            schema.fields.len(),
            |name| field_indices.get(name).copied(),
            &mut |pid| peers.resolve_peer(pid),
        )?;
        for (name, val) in changed_fields.into_iter().flatten() {
            let idx = require_field_index(
                &schema.name,
                field_indices.get(name).copied(),
                name,
                "field",
            )?;
            match val {
                Value::Map(map) => {
                    let prev_slot = slots[idx];
                    if let Some(node) = map_slots.get_mut(&idx) {
                        node.apply_map_value(map, candidate);
                        slots[idx] = node.summary_field_stamp();
                    } else if let Some(prev) = prev_slot {
                        // Preserve prior scalar/Null stamp when transitioning from Null -> Map.
                        let mut node = MapStampNode::from_prior_scalar(prev);
                        node.apply_map_value(map, candidate);
                        slots[idx] = node.summary_field_stamp();
                        map_slots.insert(idx, node);
                    } else {
                        extra_fields.remove(name);
                        slots[idx] = Some(candidate);
                    }
                }
                _ => {
                    if let Some(node) = map_slots.get_mut(&idx) {
                        node.apply_scalar_stamp(candidate);
                        slots[idx] = node.summary_field_stamp();
                    } else if slots[idx].is_none_or(|prev| candidate.stamp > prev.stamp) {
                        slots[idx] = Some(candidate);
                    }
                }
            }
        }
        for (name, delta) in map_deltas.into_iter().flatten() {
            let idx = require_field_index(
                &schema.name,
                field_indices.get(name).copied(),
                name,
                "field",
            )?;
            let prev_slot = slots[idx];
            let node = map_slots
                .entry(idx)
                .or_insert_with(|| MapStampNode::from_base_stamp(prev_slot));
            node.apply_delta_with_old(delta, pre_tx_maps.get(name), candidate);
            slots[idx] = node.summary_field_stamp();
            extra_fields.remove(name);
        }
        let unknown_extra: Vec<(&String, &FieldWinner)> = extra_fields.iter().collect();
        let unknown_extra_maps: Vec<(&String, &MapEntryState)> = extra_map_fields.iter().collect();
        encode_inline_slots(
            &slots,
            tombstone,
            &unknown_extra,
            &unknown_extra_maps,
            &map_slots,
            &mut |nid| peers.intern_peer(nid),
        )
    }
}

/// Live **Document** CRDT stamp metadata (known-column domain values reside in the
/// **Present Table**, while unknown future-schema fields are retained in [`Self::extra_fields`]).
///
/// # Examples
///
/// ```
/// use loam_core::{Hlc, LwwStamp, NodeId};
/// use loam_db::DocStamps;
///
/// let mut stamps = DocStamps::default();
/// let s = LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32]));
/// assert!(stamps.apply_field_stamps(["title".to_owned()], s, false));
/// assert!(stamps.summary().is_live);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocStamps {
    /// Per-field winning stamps keyed by field name. Unstamped fields (e.g., columns added later
    /// via additive schema evolution or omitted in sparse remote upserts) are absent (`None`).
    pub fields: BTreeMap<String, FieldStamp>,
    /// Optional recursive per-key stamp trees for [`loam_core::FieldType::Map`] columns whose
    /// entries have divergent stamps, per-key tombstones, or scalar/Null watermarks.
    pub map_fields: BTreeMap<String, MapStampNode>,
    /// Optional revived-tombstone watermark retained until horizon compaction so `is_stable` and
    /// concurrent LWW delete/revive ordering remain exact.
    pub tombstone: Option<TombstoneWinner>,
    /// Optional unknown future-schema scalar fields whose columns do not yet exist on the local
    /// **Present Table**.
    pub extra_fields: BTreeMap<String, FieldWinner>,
    /// Optional unknown future-schema [`LoamMap`] fields whose columns do not yet exist on the
    /// local **Present Table**, preserving full per-key stamps and tombstones across upgrades.
    pub extra_map_fields: BTreeMap<String, MapEntryState>,
}

impl DocStamps {
    /// Returns `true` iff no field stamps, map stamps, tombstones, or future-schema fields remain.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.fields.is_empty()
            && self.map_fields.is_empty()
            && self.tombstone.is_none()
            && self.extra_fields.is_empty()
            && self.extra_map_fields.is_empty()
    }

    /// Returns `true` iff a non-null `_loam_deltas` blob carries `FLAG_HAS_EXTRA_FIELDS` or
    /// `FLAG_HAS_EXTRA_MAP_FIELDS`.
    #[must_use]
    pub(crate) fn deltas_has_extra_fields(deltas: &[u8]) -> bool {
        deltas.len() >= 2
            && deltas[0] == DELTAS_FORMAT_V1
            && (deltas[1] & (FLAG_HAS_EXTRA_FIELDS | FLAG_HAS_EXTRA_MAP_FIELDS)) != 0
    }

    /// Merges per-field LWW stamps for `field_names`, replacing any absent or older stamp across
    /// [`Self::fields`], [`Self::extra_fields`], and [`Self::extra_map_fields`].
    pub fn apply_field_stamps(
        &mut self,
        field_names: impl IntoIterator<Item = String>,
        incoming: LwwStamp,
        is_stable: bool,
    ) -> bool {
        let mut changed = false;
        for name in field_names {
            let existing_stamp = self
                .fields
                .get(&name)
                .map(|fs| fs.stamp)
                .into_iter()
                .chain(self.extra_fields.get(&name).map(|fw| fw.stamp))
                .chain(
                    self.extra_map_fields
                        .get(&name)
                        .and_then(MapEntryState::max_stamp),
                )
                .max();
            if existing_stamp.is_none_or(|prev| incoming > prev) {
                self.extra_fields.remove(&name);
                self.extra_map_fields.remove(&name);
                self.fields.insert(
                    name,
                    FieldStamp {
                        stamp: incoming,
                        is_stable,
                    },
                );
                changed = true;
            }
        }
        changed
    }

    /// Promotes any [`Self::extra_fields`] entries whose field names are now declared in `schema`
    /// into [`Self::fields`] (arbitrating by [`LwwStamp`]), returning the winning field [`Value`]s
    /// for each promoted column.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{FieldType, Hlc, LwwStamp, NodeId, Value};
    /// use loam_db::doc_state::FieldWinner;
    /// use loam_db::{CollectionSchema, DocStamps, FieldDef};
    ///
    /// let schema_v2 = CollectionSchema::new("items")
    ///     .field(FieldDef::new("title", FieldType::Text, false))
    ///     .field(FieldDef::new("tag", FieldType::Text, true));
    ///
    /// let stamp = LwwStamp::new(Hlc::new(200, 0), NodeId([2u8; 32]));
    /// let mut stamps = DocStamps::default();
    /// stamps.extra_fields.insert(
    ///     "tag".to_owned(),
    ///     FieldWinner {
    ///         stamp,
    ///         value: Value::Text("urgent".to_owned()),
    ///         is_stable: false,
    ///     },
    /// );
    ///
    /// let promoted = stamps.promote_known_fields(&schema_v2);
    /// assert_eq!(promoted.get("tag"), Some(&Value::Text("urgent".to_owned())));
    /// assert!(stamps.extra_fields.is_empty());
    /// assert!(stamps.fields.contains_key("tag"));
    /// ```
    pub fn promote_known_fields(&mut self, schema: &CollectionSchema) -> BTreeMap<String, Value> {
        let promoted_names: Vec<String> = self
            .extra_fields
            .keys()
            .filter(|name| schema.find_field(name).is_some())
            .cloned()
            .collect();
        let mut promoted_values = BTreeMap::new();
        for name in promoted_names {
            if let Some(winner) = self.extra_fields.remove(&name) {
                let fs = winner.field_stamp();
                if upsert_lww_map(
                    &mut self.fields,
                    name.clone(),
                    fs.stamp,
                    |existing| existing.stamp,
                    || fs,
                ) {
                    promoted_values.insert(name, winner.value);
                }
            }
        }

        let promoted_map_names: Vec<String> = self
            .extra_map_fields
            .keys()
            .filter(|name| schema.find_field(name).is_some())
            .cloned()
            .collect();
        for name in promoted_map_names {
            if let Some(entry) = self.extra_map_fields.remove(&name) {
                let node = entry.to_stamp_node();
                if let Some(summary_fs) = node.summary_field_stamp() {
                    if upsert_lww_map(
                        &mut self.fields,
                        name.clone(),
                        summary_fs.stamp,
                        |existing| existing.stamp,
                        || summary_fs,
                    ) {
                        let resolved = entry.resolve(None).unwrap_or(Value::Null);
                        promoted_values.insert(name.clone(), resolved);
                    }
                    if node.has_any() {
                        self.map_fields.insert(name, node);
                    }
                }
            }
        }
        promoted_values
    }

    /// Promotes any winning field stamps, `LoamMap` sub-keys, extra future fields, and
    /// tombstone watermarks with `hlc_ts <= horizon` to **Causally Stable** (`is_stable = true`).
    ///
    /// Returns `true` if any stamp transitioned from `false` to `true`.
    pub fn mark_stable_up_to(&mut self, horizon: Hlc) -> bool {
        let mut changed = false;
        for fs in self.fields.values_mut() {
            if !fs.is_stable && fs.stamp.hlc_ts <= horizon {
                fs.is_stable = true;
                changed = true;
            }
        }
        for node in self.map_fields.values_mut() {
            changed |= node.mark_stable_up_to(horizon);
        }
        for fw in self.extra_fields.values_mut() {
            if !fw.is_stable && fw.stamp.hlc_ts <= horizon {
                fw.is_stable = true;
                changed = true;
            }
        }
        for entry in self.extra_map_fields.values_mut() {
            changed |= entry.mark_stable_up_to(horizon);
        }
        if let Some(tomb) = &mut self.tombstone
            && !tomb.is_stable
            && tomb.stamp.hlc_ts <= horizon
        {
            tomb.is_stable = true;
            changed = true;
        }
        changed
    }

    /// Flattens stable pre-horizon tombstones (`is_stable && hlc_ts <= horizon`) on this live
    /// [`DocStamps`] (revived doc tombstone and `LoamMap` per-key tombstones) while preserving
    /// post-horizon tombstones and tentative stamps.
    pub fn flatten_pre_horizon_tombstones(&mut self, horizon: Hlc) -> bool {
        let mut changed = false;
        if let Some(tomb) = self.tombstone
            && tomb.is_stable
            && tomb.stamp.hlc_ts <= horizon
        {
            self.tombstone = None;
            changed = true;
        }
        let mut drop_maps = Vec::new();
        for (name, node) in &mut self.map_fields {
            let node_changed = node.flatten_pre_horizon_tombstones(horizon);
            changed |= node_changed;
            let drop_node =
                node.scalar_stamp.is_none() && node.tombstone.is_none() && node.entries.is_empty();
            if node_changed || drop_node {
                if let Some(summary) = node.summary_field_stamp() {
                    self.fields.insert(name.clone(), summary);
                } else {
                    self.fields.remove(name);
                }
            }
            if drop_node {
                drop_maps.push(name.clone());
            }
        }
        for name in drop_maps {
            self.map_fields.remove(&name);
            changed = true;
        }
        for entry in self.extra_map_fields.values_mut() {
            changed |= entry.flatten_pre_horizon_tombstones(horizon, None);
        }
        let before_extra_maps = self.extra_map_fields.len();
        self.extra_map_fields.retain(|_, entry| !entry.is_empty());
        if self.extra_map_fields.len() != before_extra_maps {
            changed = true;
        }
        changed
    }

    /// Computes live [`DocMetaSummary`] (`updated_hlc`, `updated_by`, `is_stable`).
    #[must_use]
    pub fn summary(&self) -> DocMetaSummary {
        let mut effective_fields: BTreeMap<&str, FieldStamp> = BTreeMap::new();
        for (name, &fs) in &self.fields {
            effective_fields.insert(name.as_str(), fs);
        }
        for (name, fw) in &self.extra_fields {
            let fs = fw.field_stamp();
            effective_fields
                .entry(name.as_str())
                .and_modify(|existing| {
                    if fs.stamp > existing.stamp {
                        *existing = fs;
                    }
                })
                .or_insert(fs);
        }
        let max_map = self
            .map_fields
            .values()
            .filter_map(MapStampNode::max_stamp)
            .chain(
                self.extra_map_fields
                    .values()
                    .filter_map(MapEntryState::max_stamp),
            )
            .max();
        let max_field = max_opt(effective_fields.values().map(|w| w.stamp).max(), max_map);
        let all_fields_stable = effective_fields.values().all(|w| w.is_stable)
            && self.map_fields.values().all(MapStampNode::all_stable)
            && self
                .extra_map_fields
                .values()
                .all(MapEntryState::all_stable);
        let has_any = !effective_fields.is_empty()
            || !self.map_fields.is_empty()
            || !self.extra_map_fields.is_empty()
            || self.tombstone.is_some();
        summarize_stamps(max_field, self.tombstone, all_fields_stable, has_any, true)
    }

    /// Encodes live stamps into compact [`InlineMetaRow`] columns for `schema`.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{CoreError, FieldType, Hlc, LwwStamp, NodeId};
    /// use loam_db::{CollectionSchema, DocStamps, FieldDef, PeerId};
    ///
    /// let schema = CollectionSchema::new("items")
    ///     .field(FieldDef::new("title", FieldType::Text, false));
    /// let mut stamps = DocStamps::default();
    /// stamps.apply_field_stamps(
    ///     ["title".to_owned()],
    ///     LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
    ///     false,
    /// );
    /// let row = stamps
    ///     .to_inline_meta(&schema, &mut |_| Ok::<_, CoreError>(PeerId(1)))
    ///     .unwrap();
    /// assert!(row.deltas.is_none());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `E` (converting [`CoreError::InvalidEncoding`] via [`From`]) if the document has no
    /// winning field stamps, peer interning fails, or any timestamp invariant is violated.
    pub fn to_inline_meta<E>(
        &self,
        schema: &CollectionSchema,
        intern_peer: &mut impl FnMut(NodeId) -> Result<PeerId, E>,
    ) -> Result<InlineMetaRow, E>
    where
        E: From<CoreError>,
    {
        // Map schema field names -> append-only column indices.
        let mut index_by_name: HashMap<&str, usize> = HashMap::with_capacity(schema.fields.len());
        for (idx, field_def) in schema.fields.iter().enumerate() {
            index_by_name.insert(field_def.name.as_str(), idx);
        }

        // Resolve effective per-schema-field stamps (folding any promoted `extra_fields` entries
        // whose column is now in `schema`) and partition remaining unknown fields.
        let mut schema_stamps: Vec<Option<FieldStamp>> = vec![None; schema.fields.len()];
        for (name, &fs) in &self.fields {
            let idx = require_field_index(
                &schema.name,
                index_by_name.get(name.as_str()).copied(),
                name,
                "DocStamps field",
            )?;
            merge_stamp_slot(&mut schema_stamps[idx], fs);
        }
        let mut unknown_extra: Vec<(&String, &FieldWinner)> = Vec::new();
        for (name, fw) in &self.extra_fields {
            if let Some(&idx) = index_by_name.get(name.as_str()) {
                merge_stamp_slot(&mut schema_stamps[idx], fw.field_stamp());
            } else {
                unknown_extra.push((name, fw));
            }
        }

        let mut map_slots: BTreeMap<usize, MapStampNode> = BTreeMap::new();
        for (name, node) in &self.map_fields {
            let idx = require_field_index(
                &schema.name,
                index_by_name.get(name.as_str()).copied(),
                name,
                "DocStamps map field",
            )?;
            if let Some(summary_fs) = node.summary_field_stamp() {
                merge_stamp_slot(&mut schema_stamps[idx], summary_fs);
            }
            map_slots.insert(idx, node.clone());
        }
        let mut unknown_extra_maps: Vec<(&String, &MapEntryState)> = Vec::new();
        for (name, entry) in &self.extra_map_fields {
            if let Some(&idx) = index_by_name.get(name.as_str()) {
                let node = entry.to_stamp_node();
                if let Some(summary_fs) = node.summary_field_stamp() {
                    merge_stamp_slot(&mut schema_stamps[idx], summary_fs);
                }
                if node.has_any() {
                    map_slots.insert(idx, node);
                }
            } else {
                unknown_extra_maps.push((name, entry));
            }
        }

        encode_inline_slots(
            &schema_stamps,
            self.tombstone,
            &unknown_extra,
            &unknown_extra_maps,
            &map_slots,
            intern_peer,
        )
    }

    /// Decodes an [`InlineMetaRow`] back into [`DocStamps`] under `schema`.
    ///
    /// Columns in `schema` with index `>= base_field_count` (added later via additive schema
    /// evolution) remain unstamped (`None`), while any `_loam_deltas` `extra_fields` entries whose
    /// field names are now declared in `schema` are automatically promoted into [`Self::fields`].
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{CoreError, FieldType, Hlc, NodeId};
    /// use loam_db::{CollectionSchema, DocStamps, FieldDef, InlineMetaRow, PeerId};
    ///
    /// let schema = CollectionSchema::new("items")
    ///     .field(FieldDef::new("title", FieldType::Text, false));
    /// let row = InlineMetaRow::fresh_live(Hlc::new(100, 0), PeerId(1), 1, false).unwrap();
    /// let stamps = DocStamps::from_inline_meta(&row, &schema, &mut |_| {
    ///     Ok::<_, CoreError>(NodeId([1u8; 32]))
    /// })
    /// .unwrap();
    /// assert_eq!(stamps.summary().updated_hlc, Hlc::new(100, 0));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `E` (converting [`CoreError::InvalidEncoding`] via [`From`]) if `_loam_flags`,
    /// `_loam_deltas`, or any interned peer ID is malformed.
    pub fn from_inline_meta<E>(
        row: &InlineMetaRow,
        schema: &CollectionSchema,
        resolve_peer: &mut impl FnMut(PeerId) -> Result<NodeId, E>,
    ) -> Result<Self, E>
    where
        E: From<CoreError>,
    {
        let decoded = decode_inline_slots(
            row,
            schema.fields.len(),
            |name| schema.fields.iter().position(|f| f.name == name),
            resolve_peer,
        )?;
        let mut fields = BTreeMap::new();
        for (idx, maybe_stamp) in decoded.slots.into_iter().enumerate() {
            if let Some(fs) = maybe_stamp {
                fields.insert(schema.fields[idx].name.clone(), fs);
            }
        }
        let mut map_fields = BTreeMap::new();
        for (idx, node) in decoded.map_slots {
            map_fields.insert(schema.fields[idx].name.clone(), node);
        }
        Ok(Self {
            fields,
            map_fields,
            tombstone: decoded.tombstone,
            extra_fields: decoded.extra_fields,
            extra_map_fields: decoded.extra_map_fields,
        })
    }
}

/// Full per-**Document** Last-Write-Wins CRDT state (retaining field values alongside stamps),
/// persisted in `_loam_dormant_state` for tombstoned and incomplete `NOT NULL` **Document**s.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocState {
    /// Per-field winning scalar values and LWW stamps.
    pub fields: BTreeMap<String, FieldWinner>,
    /// Per-field recursive [`LoamMap`] CRDT state (retaining per-key stamps, values, and tombstones).
    pub map_fields: BTreeMap<String, MapEntryState>,
    /// Optional **Document** deletion watermark.
    pub tombstone: Option<TombstoneWinner>,
    /// Immutable plaintext routing **Scope** retained in `_loam_dormant_state` for revival guards.
    #[serde(default)]
    pub scope: Option<String>,
}

impl DocState {
    /// Constructs a full [`DocState`] from a live **Document**'s inline [`DocStamps`] and
    /// **Present Table** field values (e.g., when moving a deleted **Document** into
    /// `_loam_dormant_state`).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use loam_core::{Hlc, LwwStamp, NodeId, Value};
    /// use loam_db::doc_state::DocState;
    /// use loam_db::DocStamps;
    ///
    /// let mut stamps = DocStamps::default();
    /// stamps.apply_field_stamps(
    ///     ["title".to_owned()],
    ///     LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
    ///     false,
    /// );
    /// let values = BTreeMap::from([("title".to_owned(), Value::Text("hello".to_owned()))]);
    /// let state = DocState::from_live_stamps_and_values(&stamps, &values);
    /// assert_eq!(state.fields["title"].value, Value::Text("hello".to_owned()));
    /// ```
    #[must_use]
    pub fn from_live_stamps_and_values(
        stamps: &DocStamps,
        values: &BTreeMap<String, Value>,
    ) -> Self {
        let mut fields = BTreeMap::new();
        let mut map_fields = BTreeMap::new();

        for (name, node) in &stamps.map_fields {
            let entry = MapEntryState::from_stamp_and_value(
                node,
                values.get(name),
                stamps.fields.get(name).copied(),
            );
            map_fields.insert(name.clone(), entry);
        }

        for (name, fs) in &stamps.fields {
            if map_fields.contains_key(name) {
                continue;
            }
            match values.get(name) {
                Some(Value::Map(live_map)) => {
                    let mut entry = MapEntryState::default();
                    entry.apply_map_value(live_map, *fs);
                    map_fields.insert(name.clone(), entry);
                }
                Some(val) => {
                    fields.insert(name.clone(), FieldWinner::from_stamp(*fs, val.clone()));
                }
                None => {}
            }
        }
        for (name, fw) in &stamps.extra_fields {
            if let Value::Map(extra_map) = &fw.value {
                let entry = map_fields.entry(name.clone()).or_default();
                entry.apply_map_value(extra_map, fw.field_stamp());
            } else {
                upsert_lww_map(
                    &mut fields,
                    name.clone(),
                    fw.stamp,
                    |existing| existing.stamp,
                    || fw.clone(),
                );
            }
        }
        for (name, entry) in &stamps.extra_map_fields {
            map_fields.insert(name.clone(), entry.clone());
        }
        Self {
            fields,
            map_fields,
            tombstone: stamps.tombstone,
            scope: None,
        }
    }

    /// Extracts live [`DocStamps`] for projecting a [`DocState`] into a **Present Table**,
    /// placing fields unknown to `schema` into [`DocStamps::extra_fields`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use loam_core::{FieldType, Hlc, LwwStamp, NodeId, Value};
    /// use loam_db::doc_state::DocState;
    /// use loam_db::{CollectionSchema, FieldDef};
    ///
    /// let schema = CollectionSchema::new("items")
    ///     .field(FieldDef::new("title", FieldType::Text, false));
    /// let mut state = DocState::default();
    /// state.apply_upsert(
    ///     &BTreeMap::from([
    ///         ("title".to_owned(), Value::Text("hi".to_owned())),
    ///         ("future_col".to_owned(), Value::Integer(7)),
    ///     ]),
    ///     LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
    ///     false,
    /// );
    /// let live = state.to_live_stamps(&schema);
    /// assert!(live.fields.contains_key("title"));
    /// assert!(live.extra_fields.contains_key("future_col"));
    /// ```
    #[must_use]
    pub fn to_live_stamps(&self, schema: &CollectionSchema) -> DocStamps {
        let mut fields = BTreeMap::new();
        let mut map_fields = BTreeMap::new();
        let mut extra_fields = BTreeMap::new();
        let mut extra_map_fields = BTreeMap::new();
        for (name, winner) in &self.fields {
            if schema.find_field(name).is_some() {
                fields.insert(name.clone(), winner.field_stamp());
            } else {
                extra_fields.insert(name.clone(), winner.clone());
            }
        }
        for (name, entry) in &self.map_fields {
            if schema.find_field(name).is_some() {
                let node = entry.to_stamp_node();
                if let Some(summary_fs) = node.summary_field_stamp() {
                    fields.insert(name.clone(), summary_fs);
                }
                if node.has_any() {
                    map_fields.insert(name.clone(), node);
                }
            } else if !entry.is_empty() {
                extra_map_fields.insert(name.clone(), entry.clone());
            }
        }
        DocStamps {
            fields,
            map_fields,
            tombstone: self.tombstone,
            extra_fields,
            extra_map_fields,
        }
    }

    /// Resolves the current winning [`Value`] for `field` across both scalar and recursive
    /// [`LoamMap`] fields.
    #[must_use]
    pub fn resolved_field(&self, field: &str) -> Option<Value> {
        if let Some(map_entry) = self.map_fields.get(field) {
            return map_entry.resolve(None);
        }
        self.fields.get(field).map(|w| w.value.clone())
    }

    /// Merges a map of field updates using per-field (and recursive per-key for [`Value::Map`])
    /// [`LwwStamp`] arbitration.
    pub fn apply_upsert(
        &mut self,
        incoming_fields: &BTreeMap<String, Value>,
        incoming: LwwStamp,
        is_stable: bool,
    ) -> bool {
        let fs = FieldStamp {
            stamp: incoming,
            is_stable,
        };
        let mut changed = false;
        for (field_name, val) in incoming_fields {
            match val {
                Value::Map(map) => {
                    let entry = self.ensure_map_entry(field_name);
                    changed |= entry.apply_map_value(map, fs);
                }
                scalar => {
                    if let Some(entry) = self.map_fields.get_mut(field_name) {
                        changed |= entry.apply_scalar(scalar.clone(), fs);
                    } else if upsert_lww_map(
                        &mut self.fields,
                        field_name.clone(),
                        incoming,
                        |existing| existing.stamp,
                        || FieldWinner::from_stamp(fs, scalar.clone()),
                    ) {
                        changed = true;
                    }
                }
            }
        }
        changed
    }

    /// Merges a recursive [`MapDelta`] into `field` using per-key [`LwwStamp`] arbitration with
    /// per-key tombstones.
    pub fn apply_map_delta(
        &mut self,
        field: &str,
        delta: &MapDelta,
        incoming: LwwStamp,
        is_stable: bool,
    ) -> bool {
        let entry = self.ensure_map_entry(field);
        entry.apply_delta(
            delta,
            FieldStamp {
                stamp: incoming,
                is_stable,
            },
        )
    }

    /// Applies any canonical [`DocOp`] (`Upsert`, `Patch`, or `DeleteDoc`) to this [`DocState`].
    pub fn apply_doc_op(&mut self, op: &DocOp, incoming: LwwStamp, is_stable: bool) -> bool {
        match op {
            DocOp::Upsert(fields) => self.apply_upsert(fields, incoming, is_stable),
            DocOp::Patch { fields, maps } => {
                let mut changed = self.apply_upsert(fields, incoming, is_stable);
                for (field, delta) in maps {
                    changed |= self.apply_map_delta(field, delta, incoming, is_stable);
                }
                changed
            }
            DocOp::DeleteDoc => self.apply_delete(incoming, is_stable),
        }
    }

    fn ensure_map_entry(&mut self, field: &str) -> &mut MapEntryState {
        let prior_scalar = self.fields.remove(field);
        let entry = self.map_fields.entry(field.to_owned()).or_default();
        if let Some(fw) = prior_scalar {
            let fs = fw.field_stamp();
            entry.apply_scalar(fw.value, fs);
        }
        entry
    }

    /// Merges a **Document** deletion tombstone using [`LwwStamp`] arbitration.
    pub fn apply_delete(&mut self, incoming: LwwStamp, is_stable: bool) -> bool {
        merge_stamp_slot(
            &mut self.tombstone,
            FieldStamp {
                stamp: incoming,
                is_stable,
            },
        )
    }

    /// Promotes any field stamps, `LoamMap` sub-keys, and deletion tombstone watermarks with
    /// `hlc_ts <= horizon` to **Causally Stable** (`is_stable = true`).
    ///
    /// Returns `true` if any stamp transitioned from `false` to `true`.
    pub fn mark_stable_up_to(&mut self, horizon: Hlc) -> bool {
        let mut changed = false;
        for fw in self.fields.values_mut() {
            if !fw.is_stable && fw.stamp.hlc_ts <= horizon {
                fw.is_stable = true;
                changed = true;
            }
        }
        for entry in self.map_fields.values_mut() {
            changed |= entry.mark_stable_up_to(horizon);
        }
        if let Some(tomb) = &mut self.tombstone
            && !tomb.is_stable
            && tomb.stamp.hlc_ts <= horizon
        {
            tomb.is_stable = true;
            changed = true;
        }
        changed
    }

    /// Returns `true` iff this [`DocState`] has at least one stamp and every winning field,
    /// `LoamMap` sub-key, and tombstone watermark is **Causally Stable**.
    #[must_use]
    pub fn is_all_stable(&self) -> bool {
        let has_any =
            !self.fields.is_empty() || !self.map_fields.is_empty() || self.tombstone.is_some();
        let all_fields_stable = self.fields.values().all(|w| w.is_stable)
            && self.map_fields.values().all(MapEntryState::all_stable);
        let tomb_stable = self.tombstone.is_none_or(|t| t.is_stable);
        has_any && all_fields_stable && tomb_stable
    }

    /// Returns `true` if this [`DocState`] has no remaining fields, maps, or tombstone.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.map_fields.is_empty() && self.tombstone.is_none()
    }

    /// Flattens stable pre-horizon tombstones (`is_stable && hlc_ts <= horizon`) and prunes any
    /// shadowed fields/maps, preserving post-horizon tombstones and post-horizon/tentative stamps.
    pub fn flatten_pre_horizon_tombstones(&mut self, horizon: Hlc) -> bool {
        let mut changed = false;
        let max_scalar = self.fields.values().map(|w| w.stamp).max();
        let max_map_write = self
            .map_fields
            .values()
            .filter_map(MapEntryState::max_write_stamp)
            .max();
        let max_write = max_opt(max_scalar, max_map_write);

        let mut dead_doc_cutoff: Option<LwwStamp> = None;
        if let Some(tomb) = self.tombstone
            && tomb.is_stable
            && tomb.stamp.hlc_ts <= horizon
        {
            if max_write.is_none_or(|m| m <= tomb.stamp) {
                self.fields.clear();
                dead_doc_cutoff = Some(tomb.stamp);
            }
            self.tombstone = None;
            changed = true;
        }
        for entry in self.map_fields.values_mut() {
            changed |= entry.flatten_pre_horizon_tombstones(horizon, dead_doc_cutoff);
        }
        let before_maps = self.map_fields.len();
        self.map_fields.retain(|_, entry| !entry.is_empty());
        if self.map_fields.len() != before_maps {
            changed = true;
        }
        changed
    }

    /// Evaluates liveness, max stamp, and all-field stability for `schema`.
    #[must_use]
    pub fn evaluate(&self, schema: &CollectionSchema) -> DocMetaSummary {
        let max_scalar = self.fields.values().map(|w| w.stamp).max();
        let max_map = self
            .map_fields
            .values()
            .filter_map(MapEntryState::max_stamp)
            .max();
        let max_map_write = self
            .map_fields
            .values()
            .filter_map(MapEntryState::max_write_stamp)
            .max();
        let max_field = max_opt(max_scalar, max_map);
        let max_live_write = max_opt(max_scalar, max_map_write);
        let has_required_not_null = schema.fields.iter().all(|field_def| {
            field_def.nullable
                || self
                    .resolved_field(&field_def.name)
                    .is_some_and(|val| !val.is_null())
        });
        let all_fields_stable = self.fields.values().all(|w| w.is_stable)
            && self.map_fields.values().all(MapEntryState::all_stable);
        let has_any =
            !self.fields.is_empty() || !self.map_fields.is_empty() || self.tombstone.is_some();
        summarize_stamps_with_live(
            max_field,
            max_live_write,
            self.tombstone,
            all_fields_stable,
            has_any,
            has_required_not_null,
        )
    }

    /// Validates that reviving this dormant **Document** does not alter its immutable **Scope**.
    ///
    /// # Errors
    ///
    /// Returns [`LoamError::ImmutableScope`] if `schema` declares a `scope_field` and this dormant
    /// state records a prior scope that differs from `incoming_scope`.
    pub fn check_revival_scope(
        &self,
        schema: &CollectionSchema,
        incoming_scope: Option<&str>,
    ) -> Result<(), LoamError> {
        let Some(scope_col) = schema.scope_field.as_deref() else {
            return Ok(());
        };
        let prior = self.scope.as_deref().or_else(|| {
            self.fields.get(scope_col).and_then(|fw| match &fw.value {
                Value::Text(s) => Some(s.as_str()),
                _ => None,
            })
        });
        if let Some(prev) = prior
            && incoming_scope != Some(prev)
        {
            return Err(LoamError::ImmutableScope(format!(
                "cannot revive dormant document in Collection '{}' with scope {incoming_scope:?}; prior immutable scope is '{prev}'",
                schema.name
            )));
        }
        Ok(())
    }

    /// Encodes `DocState` into compact binary bytes for `_loam_dormant_state.state_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any field count, nesting depth, or value exceeds
    /// binary limits, or if `scope` is `Some("")`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut buf = Vec::new();
        put_len(&mut buf, self.fields.len())?;
        for (name, winner) in &self.fields {
            put_str(&mut buf, name)?;
            encode_stamp_and_stability(&mut buf, winner.stamp, winner.is_stable);
            encode_value(&mut buf, &winner.value)?;
        }
        match self.tombstone {
            None => buf.push(0),
            Some(t) => {
                buf.push(1);
                encode_stamp_and_stability(&mut buf, t.stamp, t.is_stable);
            }
        }
        if !self.map_fields.is_empty() || self.scope.is_some() {
            put_len(&mut buf, self.map_fields.len())?;
            for (name, entry) in &self.map_fields {
                put_str(&mut buf, name)?;
                encode_map_entry_state(&mut buf, entry, 0)?;
            }
            match &self.scope {
                None => buf.push(0),
                Some(scope) => {
                    if scope.is_empty() {
                        return Err(CoreError::InvalidEncoding(
                            "DocState scope cannot be empty".to_string(),
                        ));
                    }
                    buf.push(1);
                    put_str(&mut buf, scope)?;
                }
            }
        }
        Ok(buf)
    }

    /// Rewrites a revival [`DocOp::Upsert`] against this dormant [`DocState`] into a
    /// [`DocOp::Patch`] with per-key [`loam_core::MapOp::Remove`] tombstones whenever any
    /// pre-delete [`LoamMap`] keys were dropped on re-insert.
    pub(crate) fn rewrite_revival_op(&self, op: &mut DocOp) {
        let DocOp::Upsert(fields) = op else {
            return;
        };
        let mut map_deltas = BTreeMap::new();
        for (field_name, val) in fields.iter() {
            if let Value::Map(new_map) = val
                && let Some(Value::Map(old_map)) = self.resolved_field(field_name)
            {
                let delta = LoamMap::revival_delta(&old_map, new_map);
                if delta.contains_remove() {
                    map_deltas.insert(field_name.clone(), delta);
                }
            }
        }
        if map_deltas.is_empty() {
            return;
        }
        let mut remaining_fields = std::mem::take(fields);
        for field_name in map_deltas.keys() {
            remaining_fields.remove(field_name);
        }
        *op = DocOp::Patch {
            fields: remaining_fields,
            maps: map_deltas,
        };
    }

    /// Decodes `DocState` from `_loam_dormant_state.state_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the blob is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut reader = BinaryReader::new(bytes);
        let field_count = reader.read_u32()? as usize;
        let mut fields = BTreeMap::new();
        for _ in 0..field_count {
            let name = reader.read_str()?;
            let (stamp, is_stable) = decode_stamp_and_stability(&mut reader)?;
            let value = decode_value(&mut reader)?;
            fields.insert(
                name,
                FieldWinner {
                    stamp,
                    value,
                    is_stable,
                },
            );
        }
        let tombstone = match reader.read_u8()? {
            0 => None,
            1 => {
                let (stamp, is_stable) = decode_stamp_and_stability(&mut reader)?;
                Some(TombstoneWinner { stamp, is_stable })
            }
            other => {
                return Err(CoreError::InvalidEncoding(format!(
                    "invalid tombstone flag {other}"
                )));
            }
        };
        let mut map_fields = BTreeMap::new();
        if !reader.is_empty() {
            let map_count = reader.read_u32()? as usize;
            for _ in 0..map_count {
                let name = reader.read_str()?;
                let entry = decode_map_entry_state(&mut reader, 0)?;
                map_fields.insert(name, entry);
            }
        }
        let scope = if !reader.is_empty() {
            match reader.read_u8()? {
                0 => None,
                1 => {
                    let s = reader.read_str()?;
                    if s.is_empty() {
                        return Err(CoreError::InvalidEncoding(
                            "DocState scope cannot be empty".to_string(),
                        ));
                    }
                    Some(s)
                }
                other => {
                    return Err(CoreError::InvalidEncoding(format!(
                        "invalid DocState scope flag {other}"
                    )));
                }
            }
        } else {
            None
        };
        if !reader.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "trailing bytes in state_blob".to_string(),
            ));
        }
        Ok(Self {
            fields,
            map_fields,
            tombstone,
            scope,
        })
    }
}

struct DecodedInlineMeta {
    slots: Vec<Option<FieldStamp>>,
    tombstone: Option<TombstoneWinner>,
    extra_fields: BTreeMap<String, FieldWinner>,
    extra_map_fields: BTreeMap<String, MapEntryState>,
    map_slots: BTreeMap<usize, MapStampNode>,
}

fn require_field_index<E: From<CoreError>>(
    collection: &str,
    idx: Option<usize>,
    field_name: &str,
    label: &str,
) -> Result<usize, E> {
    idx.ok_or_else(|| {
        CoreError::InvalidEncoding(format!(
            "{label} '{field_name}' is not in Collection '{collection}' schema"
        ))
        .into()
    })
}

fn decode_inline_slots<E>(
    row: &InlineMetaRow,
    schema_len: usize,
    find_schema_idx: impl Fn(&str) -> Option<usize>,
    resolve_peer: &mut impl FnMut(PeerId) -> Result<NodeId, E>,
) -> Result<DecodedInlineMeta, E>
where
    E: From<CoreError>,
{
    let (base_field_count, doc_is_stable) = InlineMetaRow::unpack_flags(row.flags)?;
    if base_field_count > schema_len {
        return Err(CoreError::InvalidEncoding(format!(
            "base_field_count ({base_field_count}) exceeds schema field count ({schema_len})"
        ))
        .into());
    }
    let base_node = resolve_peer(row.base_peer_id)?;
    let base_stamp = LwwStamp::new(row.base_hlc, base_node);

    let mut slots: Vec<Option<FieldStamp>> = vec![None; schema_len];

    let Some(delta_bytes) = row.deltas.as_deref() else {
        let fs = FieldStamp {
            stamp: base_stamp,
            is_stable: doc_is_stable,
        };
        for slot in slots.iter_mut().take(base_field_count) {
            *slot = Some(fs);
        }
        return Ok(DecodedInlineMeta {
            slots,
            tombstone: None,
            extra_fields: BTreeMap::new(),
            extra_map_fields: BTreeMap::new(),
            map_slots: BTreeMap::new(),
        });
    };

    let mut reader = BinaryReader::new(delta_bytes);
    let version = reader.read_u8()?;
    if version != DELTAS_FORMAT_V1 {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported _loam_deltas version {version}"
        ))
        .into());
    }
    let header_flags = reader.read_u8()?;
    if (header_flags & !FLAG_KNOWN_MASK) != 0 {
        return Err(CoreError::InvalidEncoding(format!(
            "unknown _loam_deltas flags 0x{header_flags:02x}"
        ))
        .into());
    }
    let base_is_stable = (header_flags & FLAG_BASE_IS_STABLE) != 0;
    let base_fs = FieldStamp {
        stamp: base_stamp,
        is_stable: base_is_stable,
    };
    for slot in slots.iter_mut().take(base_field_count) {
        *slot = Some(base_fs);
    }

    let group_count = usize::try_from(read_varint(&mut reader)?).map_err(|_| {
        CoreError::InvalidEncoding("delta group_count exceeds usize::MAX".to_string())
    })?;
    for _ in 0..group_count {
        let group_stamp = decode_delta_stamp(&mut reader, row.base_hlc, "field", resolve_peer)?;
        let indices = decode_bitset(&mut reader, base_field_count)?;
        for idx in indices {
            slots[idx] = Some(group_stamp);
        }
    }

    if (header_flags & FLAG_HAS_UNSTAMPED) != 0 {
        let unstamped = decode_bitset(&mut reader, base_field_count)?;
        for idx in unstamped {
            slots[idx] = None;
        }
    }

    let tombstone = if (header_flags & FLAG_HAS_TOMBSTONE) != 0 {
        Some(decode_delta_stamp(
            &mut reader,
            row.base_hlc,
            "tombstone",
            resolve_peer,
        )?)
    } else {
        None
    };

    let mut extra_fields = BTreeMap::new();
    if (header_flags & FLAG_HAS_EXTRA_FIELDS) != 0 {
        let extra_count = usize::try_from(read_varint(&mut reader)?).map_err(|_| {
            CoreError::InvalidEncoding("extra_fields count exceeds usize::MAX".to_string())
        })?;
        for _ in 0..extra_count {
            let name = reader.read_str()?;
            let fs = decode_delta_stamp(&mut reader, row.base_hlc, "extra field", resolve_peer)?;
            let value = decode_value(&mut reader)?;
            if let Some(idx) = find_schema_idx(&name) {
                merge_stamp_slot(&mut slots[idx], fs);
            } else {
                extra_fields.insert(name, FieldWinner::from_stamp(fs, value));
            }
        }
    }

    let mut map_slots = BTreeMap::new();
    if (header_flags & FLAG_HAS_MAP_META) != 0 {
        let map_count = usize::try_from(read_varint(&mut reader)?).map_err(|_| {
            CoreError::InvalidEncoding("map_meta count exceeds usize::MAX".to_string())
        })?;
        for _ in 0..map_count {
            let col_idx = usize::try_from(read_varint(&mut reader)?).map_err(|_| {
                CoreError::InvalidEncoding("map_meta column index exceeds usize::MAX".to_string())
            })?;
            if col_idx >= schema_len {
                return Err(CoreError::InvalidEncoding(format!(
                    "map_meta column index {col_idx} out of bounds for schema_len {schema_len}"
                ))
                .into());
            }
            let node = decode_map_stamp_node(&mut reader, row.base_hlc, resolve_peer, 0)?;
            map_slots.insert(col_idx, node);
        }
    }

    let mut extra_map_fields = BTreeMap::new();
    if (header_flags & FLAG_HAS_EXTRA_MAP_FIELDS) != 0 {
        let extra_map_count = usize::try_from(read_varint(&mut reader)?).map_err(|_| {
            CoreError::InvalidEncoding("extra_map_fields count exceeds usize::MAX".to_string())
        })?;
        for _ in 0..extra_map_count {
            let name = reader.read_str()?;
            let entry = decode_map_entry_state(&mut reader, 0)?;
            if let Some(idx) = find_schema_idx(&name) {
                let node = entry.to_stamp_node();
                if let Some(summary_fs) = node.summary_field_stamp() {
                    merge_stamp_slot(&mut slots[idx], summary_fs);
                }
                if node.has_any() {
                    map_slots.insert(idx, node);
                }
            } else {
                extra_map_fields.insert(name, entry);
            }
        }
    }

    if !reader.is_empty() {
        return Err(
            CoreError::InvalidEncoding("trailing bytes in _loam_deltas".to_string()).into(),
        );
    }

    Ok(DecodedInlineMeta {
        slots,
        tombstone,
        extra_fields,
        extra_map_fields,
        map_slots,
    })
}

fn encode_inline_slots<E>(
    schema_stamps: &[Option<FieldStamp>],
    tombstone: Option<TombstoneWinner>,
    unknown_extra: &[(&String, &FieldWinner)],
    unknown_extra_maps: &[(&String, &MapEntryState)],
    map_slots: &BTreeMap<usize, MapStampNode>,
    intern_peer: &mut impl FnMut(NodeId) -> Result<PeerId, E>,
) -> Result<InlineMetaRow, E>
where
    E: From<CoreError>,
{
    let max_field = schema_stamps
        .iter()
        .flatten()
        .map(|fs| fs.stamp)
        .chain(unknown_extra.iter().map(|(_, fw)| fw.stamp))
        .chain(
            unknown_extra_maps
                .iter()
                .filter_map(|(_, entry)| entry.max_stamp()),
        )
        .chain(map_slots.values().filter_map(MapStampNode::max_stamp))
        .max();
    if max_field.is_none() {
        return Err(CoreError::InvalidEncoding(
            "cannot encode empty DocStamps without winning field stamps".to_string(),
        )
        .into());
    }
    let all_fields_stable = schema_stamps.iter().flatten().all(|fs| fs.is_stable)
        && unknown_extra.iter().all(|(_, fw)| fw.is_stable)
        && unknown_extra_maps
            .iter()
            .all(|(_, entry)| entry.all_stable())
        && map_slots.values().all(MapStampNode::all_stable);
    let summary = summarize_stamps(max_field, tombstone, all_fields_stable, true, true);
    let base_stamp = LwwStamp::new(summary.updated_hlc, summary.updated_by);
    let base_peer_id = intern_peer(base_stamp.node_id)?;

    let mut base_field_count = 0usize;
    let mut base_is_stable_opt: Option<bool> = None;
    for (idx, maybe_fs) in schema_stamps.iter().enumerate() {
        if let Some(fs) = maybe_fs {
            base_field_count = idx + 1;
            if fs.stamp == base_stamp {
                base_is_stable_opt = Some(fs.is_stable);
            }
        }
    }
    if base_is_stable_opt.is_none() {
        for (_, fw) in unknown_extra {
            if fw.stamp == base_stamp {
                base_is_stable_opt = Some(fw.is_stable);
                break;
            }
        }
    }
    let base_is_stable = base_is_stable_opt.unwrap_or(summary.is_stable);

    let base_fs = FieldStamp {
        stamp: base_stamp,
        is_stable: base_is_stable,
    };
    let mut groups: BTreeMap<FieldStamp, Vec<usize>> = BTreeMap::new();
    let mut unstamped_indices: Vec<usize> = Vec::new();
    for (idx, maybe_fs) in schema_stamps.iter().take(base_field_count).enumerate() {
        match maybe_fs {
            None => unstamped_indices.push(idx),
            Some(fs) => {
                if *fs != base_fs {
                    groups.entry(*fs).or_default().push(idx);
                }
            }
        }
    }

    let flags = InlineMetaRow::pack_flags(base_field_count, summary.is_stable)?;

    if groups.is_empty()
        && unstamped_indices.is_empty()
        && tombstone.is_none()
        && unknown_extra.is_empty()
        && unknown_extra_maps.is_empty()
        && map_slots.is_empty()
        && base_is_stable == summary.is_stable
    {
        return Ok(InlineMetaRow {
            base_hlc: base_stamp.hlc_ts,
            base_peer_id,
            flags,
            deltas: None,
        });
    }

    let mut buf = Vec::new();
    buf.push(DELTAS_FORMAT_V1);

    let mut header_flags = 0u8;
    if base_is_stable {
        header_flags |= FLAG_BASE_IS_STABLE;
    }
    if !unstamped_indices.is_empty() {
        header_flags |= FLAG_HAS_UNSTAMPED;
    }
    if tombstone.is_some() {
        header_flags |= FLAG_HAS_TOMBSTONE;
    }
    if !unknown_extra.is_empty() {
        header_flags |= FLAG_HAS_EXTRA_FIELDS;
    }
    if !map_slots.is_empty() {
        header_flags |= FLAG_HAS_MAP_META;
    }
    if !unknown_extra_maps.is_empty() {
        header_flags |= FLAG_HAS_EXTRA_MAP_FIELDS;
    }
    buf.push(header_flags);

    put_varint(&mut buf, groups.len() as u64);
    for (group_stamp, indices) in groups {
        encode_delta_stamp(
            &mut buf,
            base_stamp.hlc_ts,
            group_stamp,
            "field",
            intern_peer,
        )?;
        encode_bitset(&mut buf, &indices);
    }

    if !unstamped_indices.is_empty() {
        encode_bitset(&mut buf, &unstamped_indices);
    }

    if let Some(tomb) = tombstone {
        encode_delta_stamp(&mut buf, base_stamp.hlc_ts, tomb, "tombstone", intern_peer)?;
    }

    if !unknown_extra.is_empty() {
        put_varint(&mut buf, unknown_extra.len() as u64);
        for (name, winner) in unknown_extra {
            put_str(&mut buf, name)?;
            encode_delta_stamp(
                &mut buf,
                base_stamp.hlc_ts,
                winner.field_stamp(),
                "extra field",
                intern_peer,
            )?;
            encode_value(&mut buf, &winner.value)?;
        }
    }

    if !map_slots.is_empty() {
        put_varint(&mut buf, map_slots.len() as u64);
        for (&col_idx, node) in map_slots {
            put_varint(&mut buf, col_idx as u64);
            encode_map_stamp_node(&mut buf, base_stamp.hlc_ts, node, intern_peer, 0)?;
        }
    }

    if !unknown_extra_maps.is_empty() {
        put_varint(&mut buf, unknown_extra_maps.len() as u64);
        for (name, entry) in unknown_extra_maps {
            put_str(&mut buf, name)?;
            encode_map_entry_state(&mut buf, entry, 0)?;
        }
    }

    Ok(InlineMetaRow {
        base_hlc: base_stamp.hlc_ts,
        base_peer_id,
        flags,
        deltas: Some(buf),
    })
}

pub(crate) fn max_opt<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

pub(crate) fn merge_stamp_slot(slot: &mut Option<FieldStamp>, candidate: FieldStamp) -> bool {
    if slot.is_none_or(|existing| candidate.stamp > existing.stamp) {
        *slot = Some(candidate);
        true
    } else {
        false
    }
}

fn upsert_lww_map<V>(
    map: &mut BTreeMap<String, V>,
    key: String,
    incoming: LwwStamp,
    stamp_of: impl FnOnce(&V) -> LwwStamp,
    make_val: impl FnOnce() -> V,
) -> bool {
    if map
        .get(&key)
        .map(stamp_of)
        .is_none_or(|prev| incoming > prev)
    {
        map.insert(key, make_val());
        true
    } else {
        false
    }
}

fn summarize_stamps(
    max_field: Option<LwwStamp>,
    tombstone: Option<TombstoneWinner>,
    all_fields_stable: bool,
    has_any: bool,
    has_required_not_null: bool,
) -> DocMetaSummary {
    summarize_stamps_with_live(
        max_field,
        max_field,
        tombstone,
        all_fields_stable,
        has_any,
        has_required_not_null,
    )
}

fn summarize_stamps_with_live(
    max_field: Option<LwwStamp>,
    max_live_write: Option<LwwStamp>,
    tombstone: Option<TombstoneWinner>,
    all_fields_stable: bool,
    has_any: bool,
    has_required_not_null: bool,
) -> DocMetaSummary {
    let tomb = tombstone.map(|t| t.stamp);
    let max_overall = match (max_field, tomb) {
        (Some(c), Some(t)) => c.max(t),
        (Some(c), None) => c,
        (None, Some(t)) => t,
        (None, None) => LwwStamp::new(Hlc::ZERO, NodeId([0u8; 32])),
    };
    let beats_tombstone = max_live_write.is_some_and(|c| tomb.is_none_or(|t| c > t));
    let tomb_stable = tombstone.is_none_or(|t| t.is_stable);

    DocMetaSummary {
        is_live: beats_tombstone && has_required_not_null,
        updated_hlc: max_overall.hlc_ts,
        updated_by: max_overall.node_id,
        is_stable: has_any && all_fields_stable && tomb_stable,
    }
}

pub(crate) fn encode_delta_stamp<E>(
    buf: &mut Vec<u8>,
    base_hlc: Hlc,
    fs: FieldStamp,
    label: &str,
    intern_peer: &mut impl FnMut(NodeId) -> Result<PeerId, E>,
) -> Result<(), E>
where
    E: From<CoreError>,
{
    let delta_ms = base_hlc
        .physical_ms()
        .checked_sub(fs.stamp.hlc_ts.physical_ms())
        .ok_or_else(|| {
            CoreError::InvalidEncoding(format!("{label} HLC physical_ms exceeds base_hlc"))
        })?;
    let peer_id = intern_peer(fs.stamp.node_id)?;
    let peer_u64 = u64::try_from(peer_id.0).map_err(|_| {
        CoreError::InvalidEncoding(format!("negative {label} peer_id {}", peer_id.0))
    })?;
    put_varint(buf, delta_ms);
    put_varint(buf, u64::from(fs.stamp.hlc_ts.counter()));
    put_varint(buf, peer_u64);
    buf.push(u8::from(fs.is_stable));
    Ok(())
}

pub(crate) fn decode_delta_stamp<E>(
    reader: &mut BinaryReader<'_>,
    base_hlc: Hlc,
    label: &str,
    resolve_peer: &mut impl FnMut(PeerId) -> Result<NodeId, E>,
) -> Result<FieldStamp, E>
where
    E: From<CoreError>,
{
    let delta_ms = read_varint(reader)?;
    let counter_u64 = read_varint(reader)?;
    let counter = u16::try_from(counter_u64).map_err(|_| {
        CoreError::InvalidEncoding(format!("{label} HLC counter out of range: {counter_u64}"))
    })?;
    let peer_id =
        PeerId(i64::try_from(read_varint(reader)?).map_err(|_| {
            CoreError::InvalidEncoding(format!("{label} peer_id exceeds i64::MAX"))
        })?);
    let is_stable = read_bool_byte(reader)?;
    let phys_ms = base_hlc
        .physical_ms()
        .checked_sub(delta_ms)
        .ok_or_else(|| {
            CoreError::InvalidEncoding(format!("{label} delta_ms underflows base_hlc"))
        })?;
    let node_id = resolve_peer(peer_id)?;
    Ok(FieldStamp {
        stamp: LwwStamp::new(Hlc::new(phys_ms, counter), node_id),
        is_stable,
    })
}

pub(crate) fn encode_stamp_and_stability(buf: &mut Vec<u8>, stamp: LwwStamp, is_stable: bool) {
    buf.extend_from_slice(&stamp.hlc_ts.to_bytes());
    buf.extend_from_slice(&stamp.node_id.0);
    buf.push(u8::from(is_stable));
}

pub(crate) fn decode_stamp_and_stability(
    reader: &mut BinaryReader<'_>,
) -> Result<(LwwStamp, bool), CoreError> {
    let hlc_ts = Hlc::from_bytes(reader.read_array::<10>()?);
    let node_id = NodeId(reader.read_array::<32>()?);
    let is_stable = read_bool_byte(reader)?;
    Ok((LwwStamp::new(hlc_ts, node_id), is_stable))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use loam_core::{
        CoreError, FieldType, Hlc, LoamMap, LwwStamp, MapDelta, MapKey, NodeId, Value,
    };

    use super::{
        DocStamps, DocState, FieldStamp, FieldWinner, InlineMetaRow, MapStampNode, PeerId,
    };
    use crate::{CollectionSchema, FieldDef};

    #[derive(Default)]
    struct TestPeers(Vec<NodeId>);

    impl TestPeers {
        fn intern(&mut self, node: NodeId) -> Result<PeerId, CoreError> {
            if let Some(pos) = self.0.iter().position(|n| *n == node) {
                return Ok(PeerId((pos + 1) as i64));
            }
            self.0.push(node);
            Ok(PeerId(self.0.len() as i64))
        }

        fn resolve(&self, id: PeerId) -> Result<NodeId, CoreError> {
            let idx = usize::try_from(id.0 - 1)
                .map_err(|_| CoreError::InvalidEncoding(format!("invalid peer_id {}", id.0)))?;
            self.0
                .get(idx)
                .copied()
                .ok_or_else(|| CoreError::InvalidEncoding(format!("unknown peer_id {}", id.0)))
        }
    }

    #[test]
    fn inline_meta_bitpacking_handles_additive_sparse_wide_and_tombstone_stability() {
        let schema_v1 = CollectionSchema::new("items")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false));
        let schema_v2 = schema_v1
            .clone()
            .field(FieldDef::new("tag", FieldType::Text, true));

        let peer_a = NodeId([0xAA; 32]);
        let peer_b = NodeId([0xBB; 32]);
        let stamp_100 = LwwStamp::new(Hlc::new(100, 0), peer_a);
        let stamp_90 = LwwStamp::new(Hlc::new(90, 0), peer_b);
        let mut peers = TestPeers::default();

        // 1. Fresh live doc emits NULL deltas and leaves an additive v2 column unstamped so older remote writes win.
        let mut stamps = DocStamps::default();
        stamps.apply_field_stamps(["title".to_owned(), "score".to_owned()], stamp_100, false);
        let row = stamps
            .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
            .expect("encode v1");
        assert!(row.deltas.is_none());

        let mut decoded =
            DocStamps::from_inline_meta(&row, &schema_v2, &mut |id| peers.resolve(id))
                .expect("decode under v2");
        assert_eq!(decoded.fields.get("tag"), None);
        assert!(decoded.apply_field_stamps(["tag".to_owned()], stamp_90, false));
        assert_eq!(decoded.fields["tag"].stamp, stamp_90);

        // 2. Empty and unknown field stamps fail validation cleanly.
        assert!(
            DocStamps::default()
                .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
                .is_err()
        );
        let mut unknown = DocStamps::default();
        unknown.apply_field_stamps(["ghost".to_owned()], stamp_100, false);
        assert!(
            unknown
                .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
                .is_err()
        );

        // 3. Sparse middle-column omission round-trips losslessly.
        let sparse_schema = CollectionSchema::new("sparse")
            .field(FieldDef::new("f0", FieldType::Text, false))
            .field(FieldDef::new("f1", FieldType::Text, true))
            .field(FieldDef::new("f2", FieldType::Integer, false))
            .field(FieldDef::new("f3", FieldType::Text, true));
        let mut sparse = DocStamps::default();
        sparse.apply_field_stamps(
            ["f0".to_owned(), "f2".to_owned(), "f3".to_owned()],
            stamp_100,
            false,
        );
        let sparse_row = sparse
            .to_inline_meta(&sparse_schema, &mut |n| peers.intern(n))
            .expect("encode sparse");
        assert!(sparse_row.deltas.is_some());
        let sparse_decoded =
            DocStamps::from_inline_meta(&sparse_row, &sparse_schema, &mut |id| peers.resolve(id))
                .expect("decode sparse");
        assert_eq!(sparse_decoded, sparse);
        assert_eq!(sparse_decoded.fields.get("f1"), None);

        // 4. Wide 20-column single-column patch collapses 19 untouched columns into one delta group (<= 20 B).
        let mut wide_schema = CollectionSchema::new("wide");
        let all_names: Vec<String> = (0..20).map(|i| format!("c{i:02}")).collect();
        for name in &all_names {
            wide_schema = wide_schema.field(FieldDef::new(name.clone(), FieldType::Integer, false));
        }
        let stamp_patch = LwwStamp::new(Hlc::new(2_500, 3), peer_a);
        let mut wide = DocStamps::default();
        wide.apply_field_stamps(all_names, stamp_100, false);
        wide.apply_field_stamps(["c07".to_owned()], stamp_patch, false);
        let wide_row = wide
            .to_inline_meta(&wide_schema, &mut |n| peers.intern(n))
            .expect("encode wide");
        assert!(wide_row.deltas.as_ref().unwrap().len() <= 20);
        assert_eq!(
            DocStamps::from_inline_meta(&wide_row, &wide_schema, &mut |id| peers.resolve(id))
                .expect("decode wide"),
            wide
        );

        // 5. Revived tentative tombstone keeps is_stable == 0 until tombstone is ratified too.
        let mut dormant = DocState::default();
        dormant.apply_upsert(
            &BTreeMap::from([
                ("title".to_owned(), Value::Text("hello".to_owned())),
                ("score".to_owned(), Value::Integer(1)),
            ]),
            stamp_100,
            true,
        );
        dormant.apply_delete(LwwStamp::new(Hlc::new(150, 0), peer_b), false);
        dormant.apply_upsert(
            &BTreeMap::from([("score".to_owned(), Value::Integer(2))]),
            LwwStamp::new(Hlc::new(200, 0), peer_a),
            true,
        );
        let eval = dormant.evaluate(&schema_v1);
        assert!(eval.is_live && !eval.is_stable);
        let mut live_stamps = dormant.to_live_stamps(&schema_v1);
        let revived_row = live_stamps
            .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
            .expect("encode revived");
        assert_eq!(revived_row.flags & 1, 0);
        assert_eq!(
            DocStamps::from_inline_meta(&revived_row, &schema_v1, &mut |id| peers.resolve(id))
                .expect("decode revived"),
            live_stamps
        );
        live_stamps.tombstone.as_mut().unwrap().is_stable = true;
        let stable_row = live_stamps
            .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
            .expect("encode stable");
        assert_eq!(stable_row.flags & 1, 1);
    }

    #[test]
    fn scalar_only_bytes_remain_v1_compatible_and_extra_fields_arbitrate_and_promote() {
        let schema_v1 = CollectionSchema::new("items")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false));
        let schema_v2 = schema_v1
            .clone()
            .field(FieldDef::new("tag", FieldType::Text, true));
        let peer_a = NodeId([0x91; 32]);
        let peer_b = NodeId([0x92; 32]);
        let mut peers = TestPeers::default();

        // Scalar-only DocState bytes omit trailing map_count (last byte == tombstone flag 0).
        let mut scalar = DocState::default();
        scalar.apply_upsert(
            &BTreeMap::from([("title".to_owned(), Value::Text("Ada".to_owned()))]),
            LwwStamp::new(Hlc::new(100, 0), peer_a),
            false,
        );
        let bytes = scalar.to_bytes().expect("encode scalar");
        assert_eq!(bytes.last(), Some(&0));
        assert_eq!(DocState::from_bytes(&bytes).expect("decode"), scalar);

        // Incomplete NOT NULL DocState evaluates dormant (not live, no tombstone).
        let eval = scalar.evaluate(&schema_v1);
        assert!(!eval.is_live);
        assert!(scalar.tombstone.is_none());

        // `extra_fields` LWW arbitration resists older stamps, evicts on newer ratified stamp,
        // and promotes directly into `fields` when decoded under schema_v2.
        let stamp_100 = LwwStamp::new(Hlc::new(100, 0), peer_a);
        let stamp_150 = LwwStamp::new(Hlc::new(150, 0), peer_a);
        let stamp_200 = LwwStamp::new(Hlc::new(200, 0), peer_b);
        let stamp_300 = LwwStamp::new(Hlc::new(300, 0), peer_a);

        let mut in_mem = DocStamps::default();
        in_mem.apply_field_stamps(["title".to_owned(), "score".to_owned()], stamp_100, true);
        in_mem.extra_fields.insert(
            "tag".to_owned(),
            FieldWinner {
                stamp: stamp_200,
                value: Value::Text("remote-v2".to_owned()),
                is_stable: false,
            },
        );
        assert!(!in_mem.apply_field_stamps(["tag".to_owned()], stamp_150, true));
        assert!(!in_mem.fields.contains_key("tag"));

        let row_v1: InlineMetaRow = in_mem
            .to_inline_meta(&schema_v1, &mut |n| peers.intern(n))
            .expect("encode v1");
        let promoted = DocStamps::from_inline_meta(&row_v1, &schema_v2, &mut |p| peers.resolve(p))
            .expect("decode v2");
        assert!(promoted.extra_fields.is_empty());
        assert_eq!(
            promoted.fields.get("tag"),
            Some(&FieldStamp {
                stamp: stamp_200,
                is_stable: false,
            })
        );

        let mut ratified = in_mem;
        assert!(ratified.apply_field_stamps(
            ["title".to_owned(), "score".to_owned(), "tag".to_owned()],
            stamp_300,
            true,
        ));
        assert!(ratified.extra_fields.is_empty());
        assert_eq!(
            ratified
                .to_inline_meta(&schema_v2, &mut |n| peers.intern(n))
                .expect("encode collapsed")
                .deltas,
            None
        );
    }

    #[test]
    fn shadowed_scalar_patch_created_submap_rehydrates_without_inventing_map_stamp() {
        let schema = CollectionSchema::new("profiles")
            .field(FieldDef::new("name", FieldType::Text, false))
            .field(FieldDef::new("prefs", FieldType::Map, true));
        let node_a = NodeId([1u8; 32]);
        let node_b = NodeId([2u8; 32]);
        let mut peers = TestPeers::default();

        let mut state = DocState::default();
        state.apply_upsert(
            &BTreeMap::from([("name".to_owned(), Value::Text("Ada".to_owned()))]),
            LwwStamp::new(Hlc::new(50, 0), node_a),
            false,
        );
        state.apply_map_delta(
            "prefs",
            &MapDelta::new().set("k", "simple"),
            LwwStamp::new(Hlc::new(100, 0), node_a),
            false,
        );
        state.apply_map_delta(
            "prefs",
            &MapDelta::new().patch("k", MapDelta::new().set("a", true)),
            LwwStamp::new(Hlc::new(200, 0), node_b),
            false,
        );

        let inline = state
            .to_live_stamps(&schema)
            .to_inline_meta(&schema, &mut |n| peers.intern(n))
            .expect("encode inline");
        let decoded = DocStamps::from_inline_meta(&inline, &schema, &mut |p| peers.resolve(p))
            .expect("decode inline");
        let live_values = BTreeMap::from([
            ("name".to_owned(), Value::Text("Ada".to_owned())),
            ("prefs".to_owned(), state.resolved_field("prefs").unwrap()),
        ]);
        let mut rehydrated = DocState::from_live_stamps_and_values(&decoded, &live_values);
        assert_eq!(
            rehydrated.map_fields["prefs"]
                .nested
                .as_ref()
                .unwrap()
                .entries[&MapKey::from("k")]
                .nested
                .as_ref()
                .unwrap()
                .stamp,
            None
        );

        let remove_delta = MapDelta::new().patch("k", MapDelta::new().remove("a"));
        let remove_stamp = LwwStamp::new(Hlc::new(300, 0), node_b);
        state.apply_map_delta("prefs", &remove_delta, remove_stamp, false);
        rehydrated.apply_map_delta("prefs", &remove_delta, remove_stamp, false);

        let mut expected = LoamMap::new();
        expected.insert(MapKey::from("k"), Value::Map(LoamMap::new()));
        assert_eq!(
            rehydrated.resolved_field("prefs"),
            Some(Value::Map(expected))
        );
        assert_eq!(
            rehydrated.resolved_field("prefs"),
            state.resolved_field("prefs")
        );
    }

    #[test]
    fn doc_stamps_and_doc_state_stability_invariant_across_columns_maps_and_tombstones() {
        let schema = CollectionSchema::new("docs")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("score", FieldType::Integer, false))
            .field(FieldDef::new("prefs", FieldType::Map, true));
        let peer_a = NodeId([1u8; 32]);
        let peer_b = NodeId([2u8; 32]);

        let t100 = LwwStamp::new(Hlc::new(100, 0), peer_a);
        let t150 = LwwStamp::new(Hlc::new(150, 0), peer_b);
        let t200 = LwwStamp::new(Hlc::new(200, 0), peer_a);
        let t250 = LwwStamp::new(Hlc::new(250, 0), peer_b);

        // Mixed stable/tentative columns + map sub-keys + non-zero tombstone watermark.
        let mut state = DocState::default();
        state.apply_upsert(
            &BTreeMap::from([
                ("title".to_owned(), Value::Text("v1".into())),
                ("score".to_owned(), Value::Integer(1)),
            ]),
            t100,
            true,
        );
        state.apply_map_delta("prefs", &MapDelta::new().set("theme", "light"), t100, true);
        // Tentative tombstone at 150, then tentative column + map sub-key patch at 200 & 250.
        state.apply_delete(t150, false);
        state.apply_upsert(
            &BTreeMap::from([("score".to_owned(), Value::Integer(2))]),
            t200,
            false,
        );
        state.apply_map_delta("prefs", &MapDelta::new().remove("theme"), t250, false);

        assert!(!state.evaluate(&schema).is_stable);
        assert!(!state.is_all_stable());

        // Horizon 150 promotes the tombstone, leaving score(200) and map remove(250) tentative.
        assert!(state.mark_stable_up_to(Hlc::new(150, 0)));
        assert!(state.tombstone.unwrap().is_stable);
        assert!(!state.evaluate(&schema).is_stable);
        assert!(!state.is_all_stable());

        // Horizon 200 promotes score(200), still blocked by map sub-key tombstone at 250.
        assert!(state.mark_stable_up_to(Hlc::new(200, 0)));
        assert!(!state.evaluate(&schema).is_stable);

        // Horizon 250 promotes map sub-key tombstone -> whole document becomes stable.
        assert!(state.mark_stable_up_to(Hlc::new(250, 0)));
        assert!(state.evaluate(&schema).is_stable);
        assert!(state.is_all_stable());

        // Same invariant holds on inline DocStamps directly.
        let mut stamps = state.to_live_stamps(&schema);
        stamps.apply_field_stamps(
            ["title".to_owned()],
            LwwStamp::new(Hlc::new(300, 0), peer_a),
            false,
        );
        assert!(!stamps.summary().is_stable);
        assert!(stamps.mark_stable_up_to(Hlc::new(300, 0)));
        assert!(stamps.summary().is_stable);
    }

    #[test]
    fn pre_horizon_tombstone_flattening_preserves_post_horizon_tombstones_and_tentative_stamps() {
        let schema = CollectionSchema::new("docs")
            .field(FieldDef::new("title", FieldType::Text, false))
            .field(FieldDef::new("prefs", FieldType::Map, true));
        let peer_a = NodeId([1u8; 32]);
        let peer_b = NodeId([2u8; 32]);
        let horizon = Hlc::new(200, 0);

        let s100 = LwwStamp::new(Hlc::new(100, 0), peer_a);
        let s150 = LwwStamp::new(Hlc::new(150, 0), peer_b);
        let s250 = LwwStamp::new(Hlc::new(250, 0), peer_a);

        // 1. Dead dormant doc deleted stably at 150 <= horizon(200) flattens to completely empty.
        let mut dead_dormant = DocState::default();
        dead_dormant.apply_upsert(
            &BTreeMap::from([("title".to_owned(), Value::Text("dead".into()))]),
            s100,
            true,
        );
        dead_dormant.apply_delete(s150, true);
        assert!(dead_dormant.flatten_pre_horizon_tombstones(horizon));
        assert!(dead_dormant.is_empty());

        // 2. Dormant doc with stable pre-horizon map tombstone (150) AND post-horizon doc tombstone (250)
        //    plus a tentative post-horizon field write preserves the post-horizon tombstone and tentative field.
        let mut mixed_dormant = DocState::default();
        mixed_dormant.apply_upsert(
            &BTreeMap::from([("title".to_owned(), Value::Text("revive?".into()))]),
            s250,
            false,
        );
        mixed_dormant.apply_map_delta("prefs", &MapDelta::new().set("k1", "v1"), s100, true);
        mixed_dormant.apply_map_delta("prefs", &MapDelta::new().remove("k1"), s150, true);
        mixed_dormant.apply_map_delta("prefs", &MapDelta::new().remove("k2"), s250, false);
        mixed_dormant.apply_delete(s250, false);

        assert!(mixed_dormant.flatten_pre_horizon_tombstones(horizon));
        assert!(
            mixed_dormant.tombstone.is_some(),
            "post-horizon tombstone must be preserved"
        );
        assert!(
            mixed_dormant.fields.contains_key("title"),
            "post-horizon tentative write must be preserved"
        );
        let prefs_nested = mixed_dormant.map_fields["prefs"].nested.as_ref().unwrap();
        assert!(
            !prefs_nested.entries.contains_key(&MapKey::from("k1")),
            "pre-horizon tombstoned map key k1 must be pruned"
        );
        assert!(
            prefs_nested.entries.contains_key(&MapKey::from("k2")),
            "post-horizon map tombstone k2 must be preserved"
        );

        // 3. Live DocStamps flattens pre-horizon revived doc tombstone and pre-horizon map tombstone
        //    while preserving post-horizon map tombstones and tentative column stamps.
        let mut stamps = DocStamps::default();
        stamps.apply_field_stamps(["title".to_owned()], s100, true);
        stamps.apply_field_stamps(["prefs".to_owned()], s250, false);
        stamps.tombstone = Some(FieldStamp {
            stamp: s150,
            is_stable: true,
        });
        let mut map_node = MapStampNode::from_base_stamp(Some(FieldStamp {
            stamp: s100,
            is_stable: true,
        }));
        map_node.apply_delta(
            &MapDelta::new().remove("old_k"),
            FieldStamp {
                stamp: s150,
                is_stable: true,
            },
        );
        map_node.apply_delta(
            &MapDelta::new().remove("new_k"),
            FieldStamp {
                stamp: s250,
                is_stable: false,
            },
        );
        stamps.map_fields.insert("prefs".to_owned(), map_node);

        assert!(stamps.flatten_pre_horizon_tombstones(horizon));
        assert!(stamps.tombstone.is_none());
        let node = &stamps.map_fields["prefs"];
        assert!(!node.entries.contains_key(&MapKey::from("old_k")));
        assert!(node.entries.contains_key(&MapKey::from("new_k")));
        assert!(!stamps.summary().is_stable);

        // When only pre-horizon tombstones exist in `map_fields`, flattening drops the map node
        // and resets `fields["prefs"]` back from the stale tombstone summary stamp to `map_stamp`.
        let mut uniform_after_flatten = DocStamps::default();
        uniform_after_flatten.apply_field_stamps(["title".to_owned()], s100, true);
        uniform_after_flatten.apply_field_stamps(["prefs".to_owned()], s150, true);
        let mut drop_only_node = MapStampNode::from_base_stamp(Some(FieldStamp {
            stamp: s100,
            is_stable: true,
        }));
        drop_only_node.apply_delta(
            &MapDelta::new().remove("old_k"),
            FieldStamp {
                stamp: s150,
                is_stable: true,
            },
        );
        uniform_after_flatten
            .map_fields
            .insert("prefs".to_owned(), drop_only_node);
        assert!(uniform_after_flatten.flatten_pre_horizon_tombstones(horizon));
        assert!(!uniform_after_flatten.map_fields.contains_key("prefs"));
        assert_eq!(uniform_after_flatten.fields["prefs"].stamp, s100);
        let _ = schema;
    }

    #[test]
    fn doc_state_dormant_scope_round_trip_and_revival_mismatch_rejection() {
        let scoped_schema = CollectionSchema::new("tasks")
            .field(FieldDef::new("project_id", FieldType::Text, false))
            .field(FieldDef::new("title", FieldType::Text, false))
            .scope_field("project_id");
        let peer = NodeId([0x71; 32]);
        let stamp = LwwStamp::new(Hlc::new(100, 0), peer);

        // Round-trip scalar-only with scope: Some("proj:A").
        let mut with_scope = DocState::default();
        with_scope.apply_upsert(
            &BTreeMap::from([("title".to_owned(), Value::Text("t".to_owned()))]),
            stamp,
            false,
        );
        with_scope.scope = Some("proj:A".to_owned());
        let encoded = with_scope.to_bytes().expect("encode with scope");
        assert_eq!(DocState::from_bytes(&encoded).expect("decode"), with_scope);

        // Round-trip with map_fields AND scope: None.
        let mut with_map_no_scope = DocState::default();
        with_map_no_scope.apply_map_delta("meta", &MapDelta::new().set("k", "v"), stamp, false);
        let encoded_map = with_map_no_scope.to_bytes().expect("encode map");
        assert_eq!(
            DocState::from_bytes(&encoded_map).expect("decode map"),
            with_map_no_scope
        );

        // Empty scope rejected on encode.
        let mut empty_scope = with_scope.clone();
        empty_scope.scope = Some(String::new());
        assert!(matches!(
            empty_scope.to_bytes(),
            Err(CoreError::InvalidEncoding(_))
        ));

        // Invalid scope tag byte rejected on decode.
        let mut bad_tag = with_scope.to_bytes().expect("encode");
        let scope_tag_idx = bad_tag.len() - (1 + 4 + "proj:A".len());
        bad_tag[scope_tag_idx] = 2;
        assert!(matches!(
            DocState::from_bytes(&bad_tag),
            Err(CoreError::InvalidEncoding(_))
        ));

        // Revival scope checks: matching passes, mismatched or missing fails with ImmutableScope.
        assert!(
            with_scope
                .check_revival_scope(&scoped_schema, Some("proj:A"))
                .is_ok()
        );
        assert!(matches!(
            with_scope.check_revival_scope(&scoped_schema, Some("proj:B")),
            Err(crate::LoamError::ImmutableScope(_))
        ));
        assert!(matches!(
            with_scope.check_revival_scope(&scoped_schema, None),
            Err(crate::LoamError::ImmutableScope(_))
        ));

        // Fallback to `fields[scope_col]` when `scope` is None.
        let mut field_only = DocState::default();
        field_only.apply_upsert(
            &BTreeMap::from([("project_id".to_owned(), Value::Text("proj:X".to_owned()))]),
            stamp,
            false,
        );
        assert!(
            field_only
                .check_revival_scope(&scoped_schema, Some("proj:X"))
                .is_ok()
        );
        assert!(matches!(
            field_only.check_revival_scope(&scoped_schema, Some("proj:Y")),
            Err(crate::LoamError::ImmutableScope(_))
        ));
    }
}
