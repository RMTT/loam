use std::collections::{BTreeMap, HashMap};

use loam_core::codec::{BinaryReader, decode_value, encode_value, put_len, put_str};
use loam_core::{CoreError, Hlc, LwwStamp, NodeId, Value};
use serde::{Deserialize, Serialize};

use crate::schema::CollectionSchema;

const DELTAS_FORMAT_V1: u8 = 1;
const FLAG_BASE_IS_STABLE: u8 = 1 << 0;
const FLAG_HAS_UNSTAMPED: u8 = 1 << 1;
const FLAG_HAS_TOMBSTONE: u8 = 1 << 2;
const FLAG_HAS_EXTRA_FIELDS: u8 = 1 << 3;
const FLAG_KNOWN_MASK: u8 =
    FLAG_BASE_IS_STABLE | FLAG_HAS_UNSTAMPED | FLAG_HAS_TOMBSTONE | FLAG_HAS_EXTRA_FIELDS;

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

/// HLC-only LWW stamp for a single live **Document** field (whose winning value resides in its
/// **Present Table**).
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldStamp {
    /// Winning `(hlc_ts, node_id)` Last-Write-Wins stamp.
    pub stamp: LwwStamp,
    /// Whether the event that wrote this winning value is **Causally Stable**.
    pub is_stable: bool,
}

/// **Document**-level deletion tombstone watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneWinner {
    /// Winning `(hlc_ts, node_id)` deletion stamp.
    pub stamp: LwwStamp,
    /// Whether the deletion event is **Causally Stable**.
    pub is_stable: bool,
}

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
/// use loam_db::InlineMetaRow;
///
/// let row = InlineMetaRow::fresh_live(Hlc::new(100, 0), 1, 3, false).unwrap();
/// assert!(row.deltas.is_none());
/// assert_eq!(InlineMetaRow::unpack_flags(row.flags).unwrap(), (3, false));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineMetaRow {
    /// Winning maximum HLC timestamp across the live **Document** (`_loam_hlc`, 10-byte BE).
    pub base_hlc: Hlc,
    /// Interned `_loam_peers.peer_id` associated with `base_hlc` (`_loam_peer`).
    pub base_peer_id: i64,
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
        let shifted = count_i64.checked_shl(1).ok_or_else(|| {
            CoreError::InvalidEncoding("base_field_count overflows _loam_flags".to_string())
        })?;
        if shifted < 0 {
            return Err(CoreError::InvalidEncoding(
                "base_field_count overflows signed _loam_flags".to_string(),
            ));
        }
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
        base_peer_id: i64,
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
    /// values (`Hlc::ZERO`, `peer_id = 0`, `flags = 0`, `deltas = None`).
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.base_hlc == Hlc::ZERO
            && self.base_peer_id == 0
            && self.flags == 0
            && self.deltas.is_none()
    }
}

/// HLC-only CRDT stamp state for a live **Document** (domain values reside in the **Present Table**).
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
    /// Optional revived-tombstone watermark retained until horizon compaction so `is_stable` and
    /// concurrent LWW delete/revive ordering remain exact.
    pub tombstone: Option<TombstoneWinner>,
    /// Optional unknown future-schema fields whose columns do not yet exist on the local
    /// **Present Table**.
    pub extra_fields: BTreeMap<String, FieldWinner>,
}

impl DocStamps {
    /// Merges per-field LWW stamps for `field_names`, replacing any absent or older stamp.
    pub fn apply_field_stamps(
        &mut self,
        field_names: impl IntoIterator<Item = String>,
        incoming: LwwStamp,
        is_stable: bool,
    ) -> bool {
        let mut changed = false;
        for name in field_names {
            let replace = match self.fields.get(&name) {
                None => true,
                Some(existing) => incoming > existing.stamp,
            };
            if replace {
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

    /// Computes live [`DocMetaSummary`] (`updated_hlc`, `updated_by`, `is_stable`).
    #[must_use]
    pub fn summary(&self) -> DocMetaSummary {
        let max_field = self
            .fields
            .values()
            .map(|w| w.stamp)
            .chain(self.extra_fields.values().map(|w| w.stamp))
            .max();
        let tomb = self.tombstone.map(|t| t.stamp);
        let max_overall = match (max_field, tomb) {
            (Some(c), Some(t)) => c.max(t),
            (Some(c), None) => c,
            (None, Some(t)) => t,
            (None, None) => LwwStamp::new(Hlc::ZERO, NodeId([0u8; 32])),
        };
        let all_fields_stable = self.fields.values().all(|w| w.is_stable);
        let all_extra_stable = self.extra_fields.values().all(|w| w.is_stable);
        let tomb_stable = self.tombstone.is_none_or(|t| t.is_stable);
        let has_any =
            !self.fields.is_empty() || !self.extra_fields.is_empty() || self.tombstone.is_some();

        DocMetaSummary {
            is_live: max_field.is_some_and(|c| tomb.is_none_or(|t| c > t)),
            updated_hlc: max_overall.hlc_ts,
            updated_by: max_overall.node_id,
            is_stable: has_any && all_fields_stable && all_extra_stable && tomb_stable,
        }
    }

    /// Encodes live stamps into compact [`InlineMetaRow`] columns for `schema`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the document has no winning field stamps, peer
    /// interning fails, or any timestamp invariant is violated.
    pub fn to_inline_meta(
        &self,
        schema: &CollectionSchema,
        intern_peer: &mut impl FnMut(NodeId) -> Result<i64, CoreError>,
    ) -> Result<InlineMetaRow, CoreError> {
        if self.fields.is_empty() && self.extra_fields.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "cannot encode empty DocStamps without winning field stamps".to_string(),
            ));
        }
        let summary = self.summary();
        let base_stamp = LwwStamp::new(summary.updated_hlc, summary.updated_by);
        let base_peer_id = intern_peer(base_stamp.node_id)?;

        // Map schema field names -> append-only column indices.
        let mut index_by_name: HashMap<&str, usize> = HashMap::with_capacity(schema.fields.len());
        for (idx, field_def) in schema.fields.iter().enumerate() {
            index_by_name.insert(field_def.name.as_str(), idx);
        }

        // Validate schema membership, determine `base_field_count`, and identify `base_is_stable`.
        let mut base_field_count = 0usize;
        let mut base_is_stable_opt: Option<bool> = None;
        for (name, fs) in &self.fields {
            let Some(&idx) = index_by_name.get(name.as_str()) else {
                return Err(CoreError::InvalidEncoding(format!(
                    "DocStamps field '{name}' is not in Collection '{}' schema (store unknown fields in extra_fields)",
                    schema.name
                )));
            };
            base_field_count = base_field_count.max(idx + 1);
            if fs.stamp == base_stamp {
                base_is_stable_opt = Some(fs.is_stable);
            }
        }
        if base_is_stable_opt.is_none() {
            for fw in self.extra_fields.values() {
                if fw.stamp == base_stamp {
                    base_is_stable_opt = Some(fw.is_stable);
                    break;
                }
            }
        }
        let base_is_stable = base_is_stable_opt.unwrap_or(summary.is_stable);

        // Collect stamp-grouped overrides and unstamped holes within `0..base_field_count`.
        let mut groups: BTreeMap<(Hlc, NodeId, bool), Vec<usize>> = BTreeMap::new();
        let mut unstamped_indices: Vec<usize> = Vec::new();
        for (idx, field_def) in schema.fields.iter().take(base_field_count).enumerate() {
            match self.fields.get(&field_def.name) {
                None => unstamped_indices.push(idx),
                Some(fs) => {
                    if fs.stamp != base_stamp || fs.is_stable != base_is_stable {
                        groups
                            .entry((fs.stamp.hlc_ts, fs.stamp.node_id, fs.is_stable))
                            .or_default()
                            .push(idx);
                    }
                }
            }
        }

        let flags = InlineMetaRow::pack_flags(base_field_count, summary.is_stable)?;

        // Fast path: 0 bytes in `_loam_deltas` whenever `0..base_field_count` share the base stamp.
        if groups.is_empty()
            && unstamped_indices.is_empty()
            && self.tombstone.is_none()
            && self.extra_fields.is_empty()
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
        if self.tombstone.is_some() {
            header_flags |= FLAG_HAS_TOMBSTONE;
        }
        if !self.extra_fields.is_empty() {
            header_flags |= FLAG_HAS_EXTRA_FIELDS;
        }
        buf.push(header_flags);

        put_varint(&mut buf, groups.len() as u64);
        for ((hlc, node_id, is_stable), indices) in groups {
            encode_delta_stamp(
                &mut buf,
                base_stamp.hlc_ts,
                LwwStamp::new(hlc, node_id),
                is_stable,
                "field",
                intern_peer,
            )?;
            encode_bitset(&mut buf, &indices);
        }

        if !unstamped_indices.is_empty() {
            encode_bitset(&mut buf, &unstamped_indices);
        }

        if let Some(tomb) = self.tombstone {
            encode_delta_stamp(
                &mut buf,
                base_stamp.hlc_ts,
                tomb.stamp,
                tomb.is_stable,
                "tombstone",
                intern_peer,
            )?;
        }

        if !self.extra_fields.is_empty() {
            put_varint(&mut buf, self.extra_fields.len() as u64);
            for (name, winner) in &self.extra_fields {
                put_str(&mut buf, name)?;
                encode_delta_stamp(
                    &mut buf,
                    base_stamp.hlc_ts,
                    winner.stamp,
                    winner.is_stable,
                    "extra field",
                    intern_peer,
                )?;
                encode_value(&mut buf, &winner.value)?;
            }
        }

        Ok(InlineMetaRow {
            base_hlc: base_stamp.hlc_ts,
            base_peer_id,
            flags,
            deltas: Some(buf),
        })
    }

    /// Decodes an [`InlineMetaRow`] back into [`DocStamps`] under `schema`.
    ///
    /// Columns in `schema` with index `>= base_field_count` (added later via additive schema
    /// evolution) remain unstamped (`None`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `_loam_flags`, `_loam_deltas`, or any interned
    /// peer ID is malformed.
    pub fn from_inline_meta(
        row: &InlineMetaRow,
        schema: &CollectionSchema,
        resolve_peer: &mut impl FnMut(i64) -> Result<NodeId, CoreError>,
    ) -> Result<Self, CoreError> {
        let (base_field_count, doc_is_stable) = InlineMetaRow::unpack_flags(row.flags)?;
        if base_field_count > schema.fields.len() {
            return Err(CoreError::InvalidEncoding(format!(
                "base_field_count ({base_field_count}) exceeds schema field count ({})",
                schema.fields.len()
            )));
        }
        let base_node = resolve_peer(row.base_peer_id)?;
        let base_stamp = LwwStamp::new(row.base_hlc, base_node);

        let Some(delta_bytes) = row.deltas.as_deref() else {
            let mut fields = BTreeMap::new();
            for field_def in schema.fields.iter().take(base_field_count) {
                fields.insert(
                    field_def.name.clone(),
                    FieldStamp {
                        stamp: base_stamp,
                        is_stable: doc_is_stable,
                    },
                );
            }
            return Ok(Self {
                fields,
                tombstone: None,
                extra_fields: BTreeMap::new(),
            });
        };

        let mut reader = BinaryReader::new(delta_bytes);
        let version = reader.read_u8()?;
        if version != DELTAS_FORMAT_V1 {
            return Err(CoreError::InvalidEncoding(format!(
                "unsupported _loam_deltas version {version}"
            )));
        }
        let header_flags = reader.read_u8()?;
        if (header_flags & !FLAG_KNOWN_MASK) != 0 {
            return Err(CoreError::InvalidEncoding(format!(
                "unknown _loam_deltas flags 0x{header_flags:02x}"
            )));
        }
        let base_is_stable = (header_flags & FLAG_BASE_IS_STABLE) != 0;

        let mut per_idx: Vec<Option<FieldStamp>> = vec![
            Some(FieldStamp {
                stamp: base_stamp,
                is_stable: base_is_stable,
            });
            base_field_count
        ];

        let group_count = usize::try_from(read_varint(&mut reader)?).map_err(|_| {
            CoreError::InvalidEncoding("delta group_count exceeds usize::MAX".to_string())
        })?;
        for _ in 0..group_count {
            let (stamp, is_stable) =
                decode_delta_stamp(&mut reader, row.base_hlc, "field", resolve_peer)?;
            let group_stamp = FieldStamp { stamp, is_stable };
            let indices = decode_bitset(&mut reader, base_field_count)?;
            for idx in indices {
                per_idx[idx] = Some(group_stamp);
            }
        }

        if (header_flags & FLAG_HAS_UNSTAMPED) != 0 {
            let unstamped = decode_bitset(&mut reader, base_field_count)?;
            for idx in unstamped {
                per_idx[idx] = None;
            }
        }

        let tombstone = if (header_flags & FLAG_HAS_TOMBSTONE) != 0 {
            let (stamp, is_stable) =
                decode_delta_stamp(&mut reader, row.base_hlc, "tombstone", resolve_peer)?;
            Some(TombstoneWinner { stamp, is_stable })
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
                let (stamp, is_stable) =
                    decode_delta_stamp(&mut reader, row.base_hlc, "extra field", resolve_peer)?;
                let value = decode_value(&mut reader)?;
                extra_fields.insert(
                    name,
                    FieldWinner {
                        stamp,
                        value,
                        is_stable,
                    },
                );
            }
        }

        if !reader.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "trailing bytes in _loam_deltas".to_string(),
            ));
        }

        let mut fields = BTreeMap::new();
        for (idx, maybe_stamp) in per_idx.into_iter().enumerate() {
            if let Some(fs) = maybe_stamp {
                fields.insert(schema.fields[idx].name.clone(), fs);
            }
        }

        Ok(Self {
            fields,
            tombstone,
            extra_fields,
        })
    }
}

/// Full per-**Document** Last-Write-Wins CRDT state (retaining field values alongside stamps),
/// persisted in `_loam_dormant_state` for tombstoned and incomplete `NOT NULL` **Document**s.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocState {
    /// Per-field winning values and LWW stamps.
    pub fields: BTreeMap<String, FieldWinner>,
    /// Optional **Document** deletion watermark.
    pub tombstone: Option<TombstoneWinner>,
}

impl DocState {
    /// Constructs a full [`DocState`] from a live **Document**'s inline [`DocStamps`] and
    /// **Present Table** field values (e.g., when moving a deleted **Document** into
    /// `_loam_dormant_state`).
    #[must_use]
    pub fn from_live_stamps_and_values(
        stamps: &DocStamps,
        values: &BTreeMap<String, Value>,
    ) -> Self {
        let mut fields = BTreeMap::new();
        for (name, fs) in &stamps.fields {
            if let Some(val) = values.get(name) {
                fields.insert(
                    name.clone(),
                    FieldWinner {
                        stamp: fs.stamp,
                        value: val.clone(),
                        is_stable: fs.is_stable,
                    },
                );
            }
        }
        for (name, fw) in &stamps.extra_fields {
            fields.entry(name.clone()).or_insert_with(|| fw.clone());
        }
        Self {
            fields,
            tombstone: stamps.tombstone,
        }
    }

    /// Extracts HLC-only [`DocStamps`] for projecting a live [`DocState`] into a **Present Table**,
    /// placing fields unknown to `schema` into [`DocStamps::extra_fields`].
    #[must_use]
    pub fn into_live_stamps(&self, schema: &CollectionSchema) -> DocStamps {
        let mut fields = BTreeMap::new();
        let mut extra_fields = BTreeMap::new();
        for (name, winner) in &self.fields {
            if schema.find_field(name).is_some() {
                fields.insert(
                    name.clone(),
                    FieldStamp {
                        stamp: winner.stamp,
                        is_stable: winner.is_stable,
                    },
                );
            } else {
                extra_fields.insert(name.clone(), winner.clone());
            }
        }
        DocStamps {
            fields,
            tombstone: self.tombstone,
            extra_fields,
        }
    }

    /// Merges a map of field updates using per-field [`LwwStamp`] arbitration.
    pub fn apply_upsert(
        &mut self,
        incoming_fields: &BTreeMap<String, Value>,
        incoming: LwwStamp,
        is_stable: bool,
    ) -> bool {
        let mut changed = false;
        for (field_name, val) in incoming_fields {
            let replace = match self.fields.get(field_name) {
                None => true,
                Some(existing) => incoming > existing.stamp,
            };
            if replace {
                self.fields.insert(
                    field_name.clone(),
                    FieldWinner {
                        stamp: incoming,
                        value: val.clone(),
                        is_stable,
                    },
                );
                changed = true;
            }
        }
        changed
    }

    /// Merges a **Document** deletion tombstone using [`LwwStamp`] arbitration.
    pub fn apply_delete(&mut self, incoming: LwwStamp, is_stable: bool) -> bool {
        match &mut self.tombstone {
            None => {
                self.tombstone = Some(TombstoneWinner {
                    stamp: incoming,
                    is_stable,
                });
                true
            }
            Some(existing) => {
                if incoming > existing.stamp {
                    *existing = TombstoneWinner {
                        stamp: incoming,
                        is_stable,
                    };
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Evaluates liveness, max stamp, and all-field stability for `schema`.
    #[must_use]
    pub fn evaluate(&self, schema: &CollectionSchema) -> DocMetaSummary {
        let max_field = self.fields.values().map(|w| w.stamp).max();
        let tomb = self.tombstone.map(|t| t.stamp);

        let max_overall = match (max_field, tomb) {
            (Some(c), Some(t)) => c.max(t),
            (Some(c), None) => c,
            (None, Some(t)) => t,
            (None, None) => LwwStamp::new(Hlc::ZERO, NodeId([0u8; 32])),
        };

        let beats_tombstone = match (max_field, tomb) {
            (Some(c), Some(t)) => c > t,
            (Some(_), None) => true,
            (None, _) => false,
        };

        let has_required_not_null = beats_tombstone
            && schema.fields.iter().all(|field_def| {
                if field_def.nullable {
                    true
                } else {
                    self.fields
                        .get(&field_def.name)
                        .is_some_and(|winner| !winner.value.is_null())
                }
            });

        let all_fields_stable = self.fields.values().all(|w| w.is_stable);
        let tomb_stable = self.tombstone.is_none_or(|t| t.is_stable);

        DocMetaSummary {
            is_live: has_required_not_null,
            updated_hlc: max_overall.hlc_ts,
            updated_by: max_overall.node_id,
            is_stable: all_fields_stable
                && tomb_stable
                && (!self.fields.is_empty() || self.tombstone.is_some()),
        }
    }

    /// Encodes `DocState` into compact binary bytes for `_loam_dormant_state.state_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any field count or value exceeds `u32::MAX`.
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
        Ok(buf)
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
        if !reader.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "trailing bytes in state_blob".to_string(),
            ));
        }
        Ok(Self { fields, tombstone })
    }
}

fn encode_delta_stamp(
    buf: &mut Vec<u8>,
    base_hlc: Hlc,
    stamp: LwwStamp,
    is_stable: bool,
    label: &str,
    intern_peer: &mut impl FnMut(NodeId) -> Result<i64, CoreError>,
) -> Result<(), CoreError> {
    let delta_ms = base_hlc
        .physical_ms()
        .checked_sub(stamp.hlc_ts.physical_ms())
        .ok_or_else(|| {
            CoreError::InvalidEncoding(format!("{label} HLC physical_ms exceeds base_hlc"))
        })?;
    let peer_id = intern_peer(stamp.node_id)?;
    let peer_u64 = u64::try_from(peer_id)
        .map_err(|_| CoreError::InvalidEncoding(format!("negative {label} peer_id {peer_id}")))?;
    put_varint(buf, delta_ms);
    put_varint(buf, u64::from(stamp.hlc_ts.counter()));
    put_varint(buf, peer_u64);
    buf.push(u8::from(is_stable));
    Ok(())
}

fn decode_delta_stamp(
    reader: &mut BinaryReader<'_>,
    base_hlc: Hlc,
    label: &str,
    resolve_peer: &mut impl FnMut(i64) -> Result<NodeId, CoreError>,
) -> Result<(LwwStamp, bool), CoreError> {
    let delta_ms = read_varint(reader)?;
    let counter_u64 = read_varint(reader)?;
    let counter = u16::try_from(counter_u64).map_err(|_| {
        CoreError::InvalidEncoding(format!("{label} HLC counter out of range: {counter_u64}"))
    })?;
    let peer_id = i64::try_from(read_varint(reader)?)
        .map_err(|_| CoreError::InvalidEncoding(format!("{label} peer_id exceeds i64::MAX")))?;
    let is_stable = read_bool_byte(reader)?;
    let phys_ms = base_hlc
        .physical_ms()
        .checked_sub(delta_ms)
        .ok_or_else(|| {
            CoreError::InvalidEncoding(format!("{label} delta_ms underflows base_hlc"))
        })?;
    let node_id = resolve_peer(peer_id)?;
    Ok((
        LwwStamp::new(Hlc::new(phys_ms, counter), node_id),
        is_stable,
    ))
}

fn encode_stamp_and_stability(buf: &mut Vec<u8>, stamp: LwwStamp, is_stable: bool) {
    buf.extend_from_slice(&stamp.hlc_ts.to_bytes());
    buf.extend_from_slice(&stamp.node_id.0);
    buf.push(u8::from(is_stable));
}

fn decode_stamp_and_stability(
    reader: &mut BinaryReader<'_>,
) -> Result<(LwwStamp, bool), CoreError> {
    let hlc_ts = Hlc::from_bytes(reader.read_array::<10>()?);
    let node_id = NodeId(reader.read_array::<32>()?);
    let is_stable = reader.read_u8()? != 0;
    Ok((LwwStamp::new(hlc_ts, node_id), is_stable))
}

fn put_varint(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn read_varint(reader: &mut BinaryReader<'_>) -> Result<u64, CoreError> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = reader.read_u8()?;
        let low = u64::from(byte & 0x7f);
        if shift == 63 && low > 1 {
            return Err(CoreError::InvalidEncoding(
                "varint overflows u64".to_string(),
            ));
        }
        out |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
    Err(CoreError::InvalidEncoding(
        "varint exceeds 10 bytes".to_string(),
    ))
}

fn read_bool_byte(reader: &mut BinaryReader<'_>) -> Result<bool, CoreError> {
    match reader.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(CoreError::InvalidEncoding(format!(
            "invalid boolean byte {other}"
        ))),
    }
}

fn encode_bitset(buf: &mut Vec<u8>, indices: &[usize]) {
    let Some(&max_idx) = indices.iter().max() else {
        put_varint(buf, 0);
        return;
    };
    let byte_len = (max_idx / 8) + 1;
    let mut mask = vec![0u8; byte_len];
    for &idx in indices {
        mask[idx / 8] |= 1u8 << (idx % 8);
    }
    put_varint(buf, byte_len as u64);
    buf.extend_from_slice(&mask);
}

fn decode_bitset(
    reader: &mut BinaryReader<'_>,
    base_field_count: usize,
) -> Result<Vec<usize>, CoreError> {
    let byte_len = usize::try_from(read_varint(reader)?)
        .map_err(|_| CoreError::InvalidEncoding("bitset length exceeds usize::MAX".to_string()))?;
    let max_bytes = base_field_count.div_ceil(8);
    if byte_len > max_bytes {
        return Err(CoreError::InvalidEncoding(format!(
            "bitset byte length {byte_len} exceeds max {max_bytes} for {base_field_count} fields"
        )));
    }
    let bytes = reader.read_exact(byte_len)?;
    let mut out = Vec::new();
    for (byte_idx, &b) in bytes.iter().enumerate() {
        for bit in 0..8 {
            if (b & (1u8 << bit)) != 0 {
                let idx = byte_idx * 8 + bit;
                if idx >= base_field_count {
                    return Err(CoreError::InvalidEncoding(format!(
                        "bitset index {idx} out of bounds for base_field_count {base_field_count}"
                    )));
                }
                out.push(idx);
            }
        }
    }
    Ok(out)
}
