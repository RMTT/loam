use std::collections::BTreeMap;

use loam_core::codec::{
    BinaryReader, decode_map_key, decode_value, encode_map_key, encode_value, put_len,
};
use loam_core::{
    CoreError, Hlc, LoamMap, LwwStamp, MAX_MAP_DEPTH, MapDelta, MapKey, MapOp, NodeId, Value,
};
use serde::{Deserialize, Serialize};

use crate::bitpack::{put_varint, read_varint};
use crate::doc_state::{
    FieldStamp, FieldWinner, PeerId, TombstoneWinner, decode_delta_stamp,
    decode_stamp_and_stability, encode_delta_stamp, encode_stamp_and_stability, max_opt,
    merge_stamp_slot,
};

const MAP_NODE_HAS_SCALAR: u8 = 1 << 0;
const MAP_NODE_HAS_TOMBSTONE: u8 = 1 << 1;
const MAP_NODE_HAS_MAP_STAMP: u8 = 1 << 2;
const MAP_NODE_HAS_ENTRIES: u8 = 1 << 3;
const MAP_NODE_KNOWN_MASK: u8 =
    MAP_NODE_HAS_SCALAR | MAP_NODE_HAS_TOMBSTONE | MAP_NODE_HAS_MAP_STAMP | MAP_NODE_HAS_ENTRIES;

/// Value-free recursive LWW stamp tree for a live [`LoamMap`] field (or nested key), encoded into
/// `_loam_deltas` (`FLAG_HAS_MAP_META`) when per-key stamps diverge or per-key tombstones exist.
///
/// # Examples
///
/// ```
/// use loam_core::{Hlc, LwwStamp, MapDelta, NodeId};
/// use loam_db::doc_state::{FieldStamp, MapStampNode};
///
/// let base = FieldStamp {
///     stamp: LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
///     is_stable: true,
/// };
/// let mut node = MapStampNode {
///     map_stamp: Some(base),
///     ..MapStampNode::default()
/// };
/// let edit = FieldStamp {
///     stamp: LwwStamp::new(Hlc::new(200, 0), NodeId([2u8; 32])),
///     is_stable: false,
/// };
/// node.apply_delta(&MapDelta::new().set("theme", "dark"), edit);
/// assert_eq!(node.map_stamp, Some(base));
/// assert_eq!(node.max_stamp(), Some(edit.stamp));
/// assert!(!node.all_stable());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapStampNode {
    /// Highest scalar (or `Value::Null`) overwrite stamp at this key.
    pub scalar_stamp: Option<FieldStamp>,
    /// Highest per-key deletion tombstone watermark.
    pub tombstone: Option<TombstoneWinner>,
    /// Existence stamp of this map itself (inherited by untouched uniform child keys).
    pub map_stamp: Option<FieldStamp>,
    /// Recursive child key stamp nodes.
    pub entries: BTreeMap<MapKey, Self>,
}

impl MapStampNode {
    /// Constructs a [`MapStampNode`] seeded with a prior scalar (or `Null`) stamp, e.g. when a
    /// column transitions from `Null` to a live [`LoamMap`].
    pub(crate) fn from_prior_scalar(prev: FieldStamp) -> Self {
        Self {
            scalar_stamp: Some(prev),
            ..Self::default()
        }
    }

    /// Constructs a [`MapStampNode`] seeded with a uniform inherited `map_stamp`, e.g. when a
    /// previously uniform (`_loam_deltas = NULL`) map receives its first partial [`MapDelta`].
    pub(crate) fn from_base_stamp(base: Option<FieldStamp>) -> Self {
        Self {
            map_stamp: base,
            ..Self::default()
        }
    }

    /// Applies a scalar (or `Null`) overwrite stamp at this node via LWW.
    pub fn apply_scalar_stamp(&mut self, incoming: FieldStamp) -> bool {
        merge_stamp_slot(&mut self.scalar_stamp, incoming)
    }

    /// Applies a deletion tombstone stamp at this node via LWW.
    pub fn apply_tombstone(&mut self, incoming: FieldStamp) -> bool {
        merge_stamp_slot(&mut self.tombstone, incoming)
    }

    /// Recursively applies a full [`LoamMap`] value's stamps at `incoming`.
    pub fn apply_map_value(&mut self, map: &LoamMap, incoming: FieldStamp) -> bool {
        let mut changed = merge_stamp_slot(&mut self.map_stamp, incoming);
        for (key, val) in map.iter() {
            let child = self.entries.entry(key.clone()).or_default();
            let c = match val {
                Value::Map(nested) => child.apply_map_value(nested, incoming),
                _ => child.apply_scalar_stamp(incoming),
            };
            changed |= c;
        }
        changed
    }

    /// Recursively applies a [`MapDelta`] to this stamp node at `incoming` without advancing
    /// `self.map_stamp` for untouched sibling keys.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{Hlc, LwwStamp, MapDelta, MapKey, NodeId};
    /// use loam_db::doc_state::{FieldStamp, MapStampNode};
    ///
    /// let mut node = MapStampNode::default();
    /// let fs = FieldStamp {
    ///     stamp: LwwStamp::new(Hlc::new(150, 0), NodeId([1u8; 32])),
    ///     is_stable: false,
    /// };
    /// assert!(node.apply_delta(&MapDelta::new().remove("old_key"), fs));
    /// assert_eq!(node.entries[&MapKey::from("old_key")].tombstone, Some(fs));
    /// ```
    pub fn apply_delta(&mut self, delta: &MapDelta, incoming: FieldStamp) -> bool {
        self.apply_delta_with_old(delta, None, incoming)
    }

    /// Recursively applies a [`MapDelta`] to this stamp node at `incoming`, using optional pre-tx
    /// `old_map` values to preserve inherited `scalar_stamp` cutoffs on nested `scalar -> Map`
    /// transitions when the row started uniform (`_loam_deltas = NULL`).
    pub(crate) fn apply_delta_with_old(
        &mut self,
        delta: &MapDelta,
        old_map: Option<&LoamMap>,
        incoming: FieldStamp,
    ) -> bool {
        let inherited_base = self.map_stamp;
        let mut changed = false;
        if delta.ensure_map || delta.ops.is_empty() {
            changed |= merge_stamp_slot(&mut self.map_stamp, incoming);
        }
        for (key, op) in &delta.ops {
            let c = match op {
                MapOp::Remove => self
                    .entries
                    .entry(key.clone())
                    .or_default()
                    .apply_tombstone(incoming),
                MapOp::Set(Value::Map(nested)) => {
                    let was_uniform_scalar = inherited_base.is_some()
                        && !self.entries.contains_key(key)
                        && old_map
                            .and_then(|m| m.get(key))
                            .is_some_and(|v| !matches!(v, Value::Map(_)));
                    let child = self.entries.entry(key.clone()).or_insert_with(|| {
                        if was_uniform_scalar {
                            Self::from_prior_scalar(inherited_base.expect("checked is_some"))
                        } else {
                            Self::default()
                        }
                    });
                    child.apply_map_value(nested, incoming)
                }
                MapOp::Set(_) => self
                    .entries
                    .entry(key.clone())
                    .or_default()
                    .apply_scalar_stamp(incoming),
                MapOp::Patch(nested_delta) => {
                    let old_child = old_map.and_then(|m| match m.get(key) {
                        Some(Value::Map(child_map)) => Some(child_map),
                        _ => None,
                    });
                    let child = self
                        .entries
                        .entry(key.clone())
                        .or_insert_with(|| Self::from_base_stamp(inherited_base));
                    child.apply_delta_with_old(nested_delta, old_child, incoming)
                }
            };
            changed |= c;
        }
        changed
    }

    /// Returns the maximum [`LwwStamp`] present anywhere in this subtree.
    #[must_use]
    pub fn max_stamp(&self) -> Option<LwwStamp> {
        let own = [self.scalar_stamp, self.tombstone, self.map_stamp]
            .into_iter()
            .flatten()
            .map(|fs| fs.stamp)
            .max();
        let child = self.entries.values().filter_map(Self::max_stamp).max();
        max_opt(own, child)
    }

    /// Returns `true` iff every stamp in this subtree is **Causally Stable**.
    #[must_use]
    pub fn all_stable(&self) -> bool {
        self.scalar_stamp.is_none_or(|fs| fs.is_stable)
            && self.tombstone.is_none_or(|fs| fs.is_stable)
            && self.map_stamp.is_none_or(|fs| fs.is_stable)
            && self.entries.values().all(Self::all_stable)
    }

    /// Returns `true` if this node carries any stamp or child entry.
    #[must_use]
    pub fn has_any(&self) -> bool {
        self.scalar_stamp.is_some()
            || self.tombstone.is_some()
            || self.map_stamp.is_some()
            || !self.entries.is_empty()
    }

    /// Computes a summary [`FieldStamp`] (`(max_stamp, all_stable)`) for this map field.
    #[must_use]
    pub fn summary_field_stamp(&self) -> Option<FieldStamp> {
        self.max_stamp().map(|stamp| FieldStamp {
            stamp,
            is_stable: self.all_stable(),
        })
    }

    /// Marks every stamp in this subtree with `hlc_ts <= horizon` as **Causally Stable**,
    /// returning `true` if any stamp transitioned from `false` to `true`.
    pub fn mark_stable_up_to(&mut self, horizon: Hlc) -> bool {
        let mut changed = false;
        for slot in [
            &mut self.scalar_stamp,
            &mut self.tombstone,
            &mut self.map_stamp,
        ] {
            if let Some(fs) = slot
                && !fs.is_stable
                && fs.stamp.hlc_ts <= horizon
            {
                fs.is_stable = true;
                changed = true;
            }
        }
        for child in self.entries.values_mut() {
            changed |= child.mark_stable_up_to(horizon);
        }
        changed
    }

    /// Returns the highest non-tombstone write stamp (map creation or descendant write) in this
    /// map node's nested subtree (`map_stamp` or `entries`), excluding `self.scalar_stamp`.
    fn max_nested_write_field_stamp(&self) -> Option<FieldStamp> {
        let child_max = self
            .entries
            .values()
            .filter_map(Self::max_any_write_field_stamp)
            .max_by_key(|fs| fs.stamp);
        max_field_stamp_opt(self.map_stamp, child_max)
    }

    fn max_any_write_field_stamp(&self) -> Option<FieldStamp> {
        max_field_stamp_opt(self.scalar_stamp, self.max_nested_write_field_stamp())
    }

    /// Flattens stable pre-horizon tombstones (`is_stable && hlc_ts <= horizon`) and prunes
    /// any shadowed stamps or empty child nodes, returning `true` if modified.
    pub fn flatten_pre_horizon_tombstones(&mut self, horizon: Hlc) -> bool {
        self.flatten_with_cutoff(horizon, None)
    }

    fn flatten_with_cutoff(&mut self, horizon: Hlc, ancestor_cutoff: Option<LwwStamp>) -> bool {
        let mut changed = false;
        let effective_tomb = max_opt(ancestor_cutoff, self.tombstone.map(|t| t.stamp));
        if let Some(tomb) = effective_tomb
            && self.scalar_stamp.is_some_and(|s| s.stamp <= tomb)
        {
            self.scalar_stamp = None;
            changed = true;
        }
        let child_cutoff = max_opt(effective_tomb, self.scalar_stamp.map(|s| s.stamp));
        let pre_nested_write = self.max_nested_write_field_stamp();

        if let Some(cut) = child_cutoff
            && self.map_stamp.is_some_and(|m| m.stamp <= cut)
        {
            self.map_stamp = None;
            changed = true;
        }
        for child in self.entries.values_mut() {
            changed |= child.flatten_with_cutoff(horizon, child_cutoff);
        }
        let before = self.entries.len();
        self.entries.retain(|_, child| child.has_any());
        if self.entries.len() != before {
            changed = true;
        }

        // Preserve empty `{}` submaps created via `MapDelta::patch` (`map_stamp == None`): if a
        // descendant write previously beat `child_cutoff` and pruning tombstoned children cleared
        // all descendant writes, promote that winning write witness onto `self.map_stamp`.
        if let Some(pw) = pre_nested_write
            && child_cutoff.is_none_or(|c| pw.stamp > c)
            && self
                .max_nested_write_field_stamp()
                .is_none_or(|nw| child_cutoff.is_some_and(|c| nw.stamp <= c))
            && merge_stamp_slot(&mut self.map_stamp, pw)
        {
            changed = true;
        }

        if let Some(ms) = self.map_stamp
            && ms.is_stable
            && ms.stamp.hlc_ts <= horizon
            && self.scalar_stamp.is_some_and(|s| s.stamp < ms.stamp)
        {
            self.scalar_stamp = None;
            changed = true;
        }

        if let Some(tomb) = self.tombstone
            && tomb.is_stable
            && tomb.stamp.hlc_ts <= horizon
        {
            self.tombstone = None;
            changed = true;
        }
        changed
    }
}

fn max_field_stamp_opt(a: Option<FieldStamp>, b: Option<FieldStamp>) -> Option<FieldStamp> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if x.stamp >= y.stamp {
                Some(x)
            } else {
                Some(y)
            }
        }
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Recursive per-key LWW CRDT state for a [`LoamMap`] field or nested child map.
///
/// # Examples
///
/// ```
/// use loam_core::{Hlc, LwwStamp, MapDelta, MapKey, NodeId, Value};
/// use loam_db::doc_state::{FieldStamp, MapEntryState, MapState};
///
/// let mut entry = MapEntryState::default();
/// let fs = FieldStamp {
///     stamp: LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
///     is_stable: false,
/// };
/// entry.apply_delta(&MapDelta::new().set("theme", "dark"), fs);
/// let nested: &MapState = entry.nested.as_ref().unwrap();
/// assert_eq!(
///     nested.entries[&MapKey::from("theme")].resolve(None),
///     Some(Value::Text("dark".to_string()))
/// );
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapState {
    /// Existence stamp of this map itself (lets an empty `{}` map outrank older scalars or
    /// tombstones and remain live).
    pub stamp: Option<FieldStamp>,
    /// Per-key recursive CRDT entry states.
    pub entries: BTreeMap<MapKey, MapEntryState>,
}

impl MapState {
    /// Returns the highest non-tombstone write stamp (map creation or descendant scalar/map write)
    /// anywhere in this subtree.
    #[must_use]
    fn max_write_stamp(&self) -> Option<LwwStamp> {
        self.max_write_field_stamp().map(|fs| fs.stamp)
    }

    #[must_use]
    fn max_write_field_stamp(&self) -> Option<FieldStamp> {
        let child_max = self
            .entries
            .values()
            .filter_map(MapEntryState::max_write_field_stamp)
            .max_by_key(|fs| fs.stamp);
        max_field_stamp_opt(self.stamp, child_max)
    }
}

/// Per-key (or root map-field) LWW arbitration state supporting scalar values, nested
/// [`MapState`]s, and per-key tombstones across arbitrary arrival permutations.
///
/// # Examples
///
/// ```
/// use loam_core::{Hlc, LoamMap, LwwStamp, MapDelta, MapKey, NodeId, Value};
/// use loam_db::doc_state::{FieldStamp, MapEntryState};
///
/// let mut entry = MapEntryState::default();
/// let s1 = FieldStamp {
///     stamp: LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
///     is_stable: false,
/// };
/// let s2 = FieldStamp {
///     stamp: LwwStamp::new(Hlc::new(200, 0), NodeId([2u8; 32])),
///     is_stable: false,
/// };
/// entry.apply_delta(&MapDelta::new().set("a", 1_i64), s1);
/// entry.apply_delta(&MapDelta::new().set("b", 2_i64), s2);
/// assert_eq!(
///     entry.resolve(None),
///     Some(Value::Map(LoamMap::from([
///         (MapKey::from("a"), Value::from(1_i64)),
///         (MapKey::from("b"), Value::from(2_i64)),
///     ])))
/// );
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapEntryState {
    /// Highest scalar (or `Value::Null`) write at this key.
    pub scalar: Option<FieldWinner>,
    /// Highest per-key deletion tombstone watermark.
    pub tombstone: Option<TombstoneWinner>,
    /// Recursive child map state when this key has received a nested map or map delta.
    pub nested: Option<MapState>,
}

impl MapEntryState {
    /// Applies a scalar (or `Value::Null`) write to this entry using [`LwwStamp`] arbitration.
    pub fn apply_scalar(&mut self, value: Value, incoming: FieldStamp) -> bool {
        if self
            .scalar
            .as_ref()
            .is_none_or(|prev| incoming.stamp > prev.stamp)
        {
            self.scalar = Some(FieldWinner::from_stamp(incoming, value));
            true
        } else {
            false
        }
    }

    /// Applies a per-key deletion tombstone to this entry using [`LwwStamp`] arbitration.
    pub fn apply_tombstone(&mut self, incoming: FieldStamp) -> bool {
        merge_stamp_slot(&mut self.tombstone, incoming)
    }

    /// Recursively merges a [`LoamMap`] value into this entry at `incoming`.
    pub fn apply_map_value(&mut self, map: &LoamMap, incoming: FieldStamp) -> bool {
        let nested = self.nested.get_or_insert_with(MapState::default);
        let mut changed = merge_stamp_slot(&mut nested.stamp, incoming);
        for (key, val) in map.iter() {
            let child = nested.entries.entry(key.clone()).or_default();
            let c = match val {
                Value::Map(child_map) => child.apply_map_value(child_map, incoming),
                scalar => child.apply_scalar(scalar.clone(), incoming),
            };
            changed |= c;
        }
        changed
    }

    /// Recursively merges a [`MapDelta`] into this entry at `incoming`.
    pub fn apply_delta(&mut self, delta: &MapDelta, incoming: FieldStamp) -> bool {
        let nested = self.nested.get_or_insert_with(MapState::default);
        let mut changed = false;
        if delta.ensure_map || delta.ops.is_empty() {
            changed |= merge_stamp_slot(&mut nested.stamp, incoming);
        }
        for (key, op) in &delta.ops {
            let child = nested.entries.entry(key.clone()).or_default();
            let c = match op {
                MapOp::Remove => child.apply_tombstone(incoming),
                MapOp::Set(Value::Map(child_map)) => child.apply_map_value(child_map, incoming),
                MapOp::Set(scalar) => child.apply_scalar(scalar.clone(), incoming),
                MapOp::Patch(nested_delta) => child.apply_delta(nested_delta, incoming),
            };
            changed |= c;
        }
        changed
    }

    /// Resolves this entry's winning [`Value`] under an optional `ancestor_cutoff` (inherited from
    /// an ancestor key removal or scalar overwrite), returning `None` when tombstoned or empty.
    ///
    /// A nested [`MapState`] wins over `child_cutoff = max(ancestor_cutoff, tombstone, scalar)`
    /// whenever it carries any non-tombstone write stamp (map creation or descendant write)
    /// strictly newer than `child_cutoff`, so deleting the last child of a live nested map
    /// resolves to an empty `LoamMap` (`{}`) rather than resurrecting an older shadowed scalar.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{Hlc, LoamMap, LwwStamp, MapDelta, NodeId, Value};
    /// use loam_db::doc_state::{FieldStamp, MapEntryState};
    ///
    /// let mut entry = MapEntryState::default();
    /// let t1 = FieldStamp {
    ///     stamp: LwwStamp::new(Hlc::new(100, 0), NodeId([1u8; 32])),
    ///     is_stable: false,
    /// };
    /// let t2 = FieldStamp {
    ///     stamp: LwwStamp::new(Hlc::new(200, 0), NodeId([2u8; 32])),
    ///     is_stable: false,
    /// };
    /// let t3 = FieldStamp {
    ///     stamp: LwwStamp::new(Hlc::new(300, 0), NodeId([2u8; 32])),
    ///     is_stable: false,
    /// };
    /// entry.apply_scalar(Value::Text("old".into()), t1);
    /// entry.apply_delta(&MapDelta::new().set("a", true), t2);
    /// entry.apply_delta(&MapDelta::new().remove("a"), t3);
    /// assert_eq!(entry.resolve(None), Some(Value::Map(LoamMap::new())));
    /// ```
    #[must_use]
    pub fn resolve(&self, ancestor_cutoff: Option<LwwStamp>) -> Option<Value> {
        let effective_tomb = max_opt(ancestor_cutoff, self.tombstone.map(|t| t.stamp));
        let live_scalar = self
            .scalar
            .as_ref()
            .filter(|s| effective_tomb.is_none_or(|t| s.stamp > t));
        let child_cutoff = max_opt(effective_tomb, live_scalar.map(|s| s.stamp));

        if let Some(nested) = &self.nested {
            let mut live_entries = BTreeMap::new();
            for (k, child) in &nested.entries {
                if let Some(val) = child.resolve(child_cutoff) {
                    live_entries.insert(k.clone(), val);
                }
            }
            let map_write_beats = nested
                .max_write_stamp()
                .is_some_and(|w| child_cutoff.is_none_or(|c| w > c));
            if !live_entries.is_empty() || map_write_beats {
                return Some(Value::Map(LoamMap::from(live_entries)));
            }
        }

        live_scalar.map(|s| s.value.clone())
    }

    #[must_use]
    pub(crate) fn max_write_stamp(&self) -> Option<LwwStamp> {
        self.max_write_field_stamp().map(|fs| fs.stamp)
    }

    #[must_use]
    fn max_write_field_stamp(&self) -> Option<FieldStamp> {
        let scalar = self.scalar.as_ref().map(FieldWinner::field_stamp);
        let nested = self
            .nested
            .as_ref()
            .and_then(MapState::max_write_field_stamp);
        max_field_stamp_opt(scalar, nested)
    }

    /// Returns the maximum [`LwwStamp`] present anywhere in this entry or its nested children.
    #[must_use]
    pub fn max_stamp(&self) -> Option<LwwStamp> {
        let own = max_opt(
            self.scalar.as_ref().map(|s| s.stamp),
            self.tombstone.map(|t| t.stamp),
        );
        let nested = self.nested.as_ref().and_then(|n| {
            let child_max = n.entries.values().filter_map(Self::max_stamp).max();
            max_opt(n.stamp.map(|s| s.stamp), child_max)
        });
        max_opt(own, nested)
    }

    /// Returns `true` iff every winning stamp and tombstone in this subtree is **Causally Stable**.
    #[must_use]
    pub fn all_stable(&self) -> bool {
        let own_ok = self.scalar.as_ref().is_none_or(|s| s.is_stable)
            && self.tombstone.is_none_or(|t| t.is_stable);
        let nested_ok = self.nested.as_ref().is_none_or(|n| {
            n.stamp.is_none_or(|s| s.is_stable) && n.entries.values().all(Self::all_stable)
        });
        own_ok && nested_ok
    }

    /// Marks every winning stamp and tombstone in this subtree with `hlc_ts <= horizon` as
    /// **Causally Stable**, returning `true` if any stamp transitioned from `false` to `true`.
    pub fn mark_stable_up_to(&mut self, horizon: Hlc) -> bool {
        let mut changed = false;
        if let Some(scalar) = &mut self.scalar
            && !scalar.is_stable
            && scalar.stamp.hlc_ts <= horizon
        {
            scalar.is_stable = true;
            changed = true;
        }
        if let Some(tomb) = &mut self.tombstone
            && !tomb.is_stable
            && tomb.stamp.hlc_ts <= horizon
        {
            tomb.is_stable = true;
            changed = true;
        }
        if let Some(nested) = &mut self.nested {
            if let Some(ms) = &mut nested.stamp
                && !ms.is_stable
                && ms.stamp.hlc_ts <= horizon
            {
                ms.is_stable = true;
                changed = true;
            }
            for child in nested.entries.values_mut() {
                changed |= child.mark_stable_up_to(horizon);
            }
        }
        changed
    }

    /// Returns `true` if this entry holds no scalar, tombstone, or nested map state.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scalar.is_none()
            && self.tombstone.is_none()
            && self
                .nested
                .as_ref()
                .is_none_or(|n| n.stamp.is_none() && n.entries.is_empty())
    }

    /// Flattens stable pre-horizon tombstones (`is_stable && hlc_ts <= horizon`) and prunes
    /// shadowed scalars/nested maps, preserving post-horizon tombstones and newer writes.
    pub fn flatten_pre_horizon_tombstones(
        &mut self,
        horizon: Hlc,
        ancestor_cutoff: Option<LwwStamp>,
    ) -> bool {
        let mut changed = false;
        let effective_tomb = max_opt(ancestor_cutoff, self.tombstone.map(|t| t.stamp));
        if let Some(tomb) = effective_tomb
            && self.scalar.as_ref().is_some_and(|s| s.stamp <= tomb)
        {
            self.scalar = None;
            changed = true;
        }
        let child_cutoff = max_opt(effective_tomb, self.scalar.as_ref().map(|s| s.stamp));
        if let Some(nested) = &mut self.nested {
            let pre_write = nested.max_write_field_stamp();
            if let Some(cut) = child_cutoff
                && nested.stamp.is_some_and(|ms| ms.stamp <= cut)
            {
                nested.stamp = None;
                changed = true;
            }
            for child in nested.entries.values_mut() {
                changed |= child.flatten_pre_horizon_tombstones(horizon, child_cutoff);
            }
            let before = nested.entries.len();
            nested.entries.retain(|_, c| !c.is_empty());
            if nested.entries.len() != before {
                changed = true;
            }
            // Promote winning descendant write witness onto `nested.stamp` if pruning tombstoned
            // children removed the last witness that kept a patch-created empty `{}` map live.
            if let Some(pw) = pre_write
                && child_cutoff.is_none_or(|c| pw.stamp > c)
                && nested
                    .max_write_field_stamp()
                    .is_none_or(|nw| child_cutoff.is_some_and(|c| nw.stamp <= c))
                && merge_stamp_slot(&mut nested.stamp, pw)
            {
                changed = true;
            }
            if let Some(ms) = nested.stamp
                && ms.is_stable
                && ms.stamp.hlc_ts <= horizon
                && self.scalar.as_ref().is_some_and(|s| s.stamp < ms.stamp)
            {
                self.scalar = None;
                changed = true;
            }
            if nested.stamp.is_none() && nested.entries.is_empty() {
                self.nested = None;
                changed = true;
            }
        }
        if let Some(tomb) = self.tombstone
            && tomb.is_stable
            && tomb.stamp.hlc_ts <= horizon
        {
            self.tombstone = None;
            changed = true;
        }
        changed
    }

    /// Extracts the value-free [`MapStampNode`] mirror of this entry for live `_loam_deltas`.
    #[must_use]
    pub fn to_stamp_node(&self) -> MapStampNode {
        let (map_stamp, entries) = match &self.nested {
            Some(n) => (
                n.stamp,
                n.entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_stamp_node()))
                    .collect(),
            ),
            None => (None, BTreeMap::new()),
        };
        MapStampNode {
            scalar_stamp: self.scalar.as_ref().map(FieldWinner::field_stamp),
            tombstone: self.tombstone,
            map_stamp,
            entries,
        }
    }

    /// Reconstructs a [`MapEntryState`] by zipping an explicit [`MapStampNode`] with its live
    /// **Present Table** [`Value`].
    ///
    /// Explicit nodes preserve `node.map_stamp` verbatim (never inventing a `map_stamp` from a
    /// parent), whereas untouched sibling keys absent from `node.entries` inherit `node.map_stamp`
    /// recursively.
    #[must_use]
    pub(crate) fn from_stamp_and_value(
        node: &MapStampNode,
        val: Option<&Value>,
        inherited_stamp: Option<FieldStamp>,
    ) -> Self {
        let tombstone = node.tombstone;
        let scalar = match val {
            Some(v) if !matches!(v, Value::Map(_)) => {
                let scalar_stamp = if node.has_any() {
                    node.scalar_stamp
                } else {
                    inherited_stamp
                };
                scalar_stamp.map(|fs| FieldWinner::from_stamp(fs, v.clone()))
            }
            _ => node
                .scalar_stamp
                .map(|fs| FieldWinner::from_stamp(fs, Value::Null)),
        };
        let nested = match val {
            Some(Value::Map(live_map)) => {
                let map_stamp = if node.has_any() {
                    node.map_stamp
                } else {
                    inherited_stamp
                };
                let mut entries = BTreeMap::new();
                for (k, child_node) in &node.entries {
                    entries.insert(
                        k.clone(),
                        Self::from_stamp_and_value(child_node, live_map.get(k), None),
                    );
                }
                for (k, child_val) in live_map.iter() {
                    if !entries.contains_key(k) {
                        entries.insert(k.clone(), Self::from_uniform_value(child_val, map_stamp));
                    }
                }
                Some(MapState {
                    stamp: map_stamp,
                    entries,
                })
            }
            _ if node.map_stamp.is_some() || !node.entries.is_empty() => {
                let entries = node
                    .entries
                    .iter()
                    .map(|(k, child_node)| {
                        (
                            k.clone(),
                            Self::from_stamp_and_value(child_node, None, None),
                        )
                    })
                    .collect();
                Some(MapState {
                    stamp: node.map_stamp,
                    entries,
                })
            }
            _ => None,
        };
        Self {
            scalar,
            tombstone,
            nested,
        }
    }

    #[must_use]
    fn from_uniform_value(val: &Value, stamp: Option<FieldStamp>) -> Self {
        let mut entry = Self::default();
        if let Some(fs) = stamp {
            match val {
                Value::Map(child_map) => {
                    entry.apply_map_value(child_map, fs);
                }
                scalar => {
                    entry.apply_scalar(scalar.clone(), fs);
                }
            }
        }
        entry
    }
}

fn check_map_depth(depth: usize, label: &str) -> Result<(), CoreError> {
    if depth >= MAX_MAP_DEPTH {
        return Err(CoreError::InvalidEncoding(format!(
            "{label} nesting depth exceeds maximum {MAX_MAP_DEPTH}"
        )));
    }
    Ok(())
}

const fn pack_map_node_mask(
    has_scalar: bool,
    has_tombstone: bool,
    has_map_stamp: bool,
    has_entries: bool,
) -> u8 {
    let mut mask = 0u8;
    if has_scalar {
        mask |= MAP_NODE_HAS_SCALAR;
    }
    if has_tombstone {
        mask |= MAP_NODE_HAS_TOMBSTONE;
    }
    if has_map_stamp {
        mask |= MAP_NODE_HAS_MAP_STAMP;
    }
    if has_entries {
        mask |= MAP_NODE_HAS_ENTRIES;
    }
    mask
}

fn read_map_node_mask(reader: &mut BinaryReader<'_>, label: &str) -> Result<u8, CoreError> {
    let mask = reader.read_u8()?;
    if (mask & !MAP_NODE_KNOWN_MASK) != 0 {
        return Err(CoreError::InvalidEncoding(format!(
            "unknown {label} flags 0x{mask:02x}"
        )));
    }
    Ok(mask)
}

pub(crate) fn encode_map_stamp_node<E>(
    buf: &mut Vec<u8>,
    base_hlc: Hlc,
    node: &MapStampNode,
    intern_peer: &mut impl FnMut(NodeId) -> Result<PeerId, E>,
    depth: usize,
) -> Result<(), E>
where
    E: From<CoreError>,
{
    check_map_depth(depth, "MapStampNode")?;
    buf.push(pack_map_node_mask(
        node.scalar_stamp.is_some(),
        node.tombstone.is_some(),
        node.map_stamp.is_some(),
        !node.entries.is_empty(),
    ));
    if let Some(fs) = node.scalar_stamp {
        encode_delta_stamp(buf, base_hlc, fs, "map scalar", intern_peer)?;
    }
    if let Some(tomb) = node.tombstone {
        encode_delta_stamp(buf, base_hlc, tomb, "map tombstone", intern_peer)?;
    }
    if let Some(ms) = node.map_stamp {
        encode_delta_stamp(buf, base_hlc, ms, "map stamp", intern_peer)?;
    }
    if !node.entries.is_empty() {
        put_varint(buf, node.entries.len() as u64);
        for (key, child) in &node.entries {
            encode_map_key(buf, key)?;
            encode_map_stamp_node(buf, base_hlc, child, intern_peer, depth + 1)?;
        }
    }
    Ok(())
}

pub(crate) fn decode_map_stamp_node<E>(
    reader: &mut BinaryReader<'_>,
    base_hlc: Hlc,
    resolve_peer: &mut impl FnMut(PeerId) -> Result<NodeId, E>,
    depth: usize,
) -> Result<MapStampNode, E>
where
    E: From<CoreError>,
{
    check_map_depth(depth, "MapStampNode")?;
    let mask = read_map_node_mask(reader, "MapStampNode")?;
    let scalar_stamp = if (mask & MAP_NODE_HAS_SCALAR) != 0 {
        Some(decode_delta_stamp(
            reader,
            base_hlc,
            "map scalar",
            resolve_peer,
        )?)
    } else {
        None
    };
    let tombstone = if (mask & MAP_NODE_HAS_TOMBSTONE) != 0 {
        Some(decode_delta_stamp(
            reader,
            base_hlc,
            "map tombstone",
            resolve_peer,
        )?)
    } else {
        None
    };
    let map_stamp = if (mask & MAP_NODE_HAS_MAP_STAMP) != 0 {
        Some(decode_delta_stamp(
            reader,
            base_hlc,
            "map stamp",
            resolve_peer,
        )?)
    } else {
        None
    };
    let mut entries = BTreeMap::new();
    if (mask & MAP_NODE_HAS_ENTRIES) != 0 {
        let count = usize::try_from(read_varint(reader)?).map_err(|_| {
            CoreError::InvalidEncoding("MapStampNode entry count exceeds usize::MAX".to_string())
        })?;
        for _ in 0..count {
            let key = decode_map_key(reader)?;
            let child = decode_map_stamp_node(reader, base_hlc, resolve_peer, depth + 1)?;
            entries.insert(key, child);
        }
    }
    Ok(MapStampNode {
        scalar_stamp,
        tombstone,
        map_stamp,
        entries,
    })
}

pub(crate) fn encode_map_entry_state(
    buf: &mut Vec<u8>,
    entry: &MapEntryState,
    depth: usize,
) -> Result<(), CoreError> {
    check_map_depth(depth, "MapEntryState")?;
    let has_map_stamp = entry.nested.as_ref().is_some_and(|n| n.stamp.is_some());
    let has_entries = entry.nested.as_ref().is_some_and(|n| !n.entries.is_empty());
    buf.push(pack_map_node_mask(
        entry.scalar.is_some(),
        entry.tombstone.is_some(),
        has_map_stamp,
        has_entries,
    ));
    if let Some(scalar) = &entry.scalar {
        encode_stamp_and_stability(buf, scalar.stamp, scalar.is_stable);
        encode_value(buf, &scalar.value)?;
    }
    if let Some(tomb) = entry.tombstone {
        encode_stamp_and_stability(buf, tomb.stamp, tomb.is_stable);
    }
    if let Some(nested) = &entry.nested {
        if let Some(ms) = nested.stamp {
            encode_stamp_and_stability(buf, ms.stamp, ms.is_stable);
        }
        if !nested.entries.is_empty() {
            put_len(buf, nested.entries.len())?;
            for (k, child) in &nested.entries {
                encode_map_key(buf, k)?;
                encode_map_entry_state(buf, child, depth + 1)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn decode_map_entry_state(
    reader: &mut BinaryReader<'_>,
    depth: usize,
) -> Result<MapEntryState, CoreError> {
    check_map_depth(depth, "MapEntryState")?;
    let mask = read_map_node_mask(reader, "MapEntryState")?;
    let scalar = if (mask & MAP_NODE_HAS_SCALAR) != 0 {
        let (stamp, is_stable) = decode_stamp_and_stability(reader)?;
        let value = decode_value(reader)?;
        Some(FieldWinner {
            stamp,
            value,
            is_stable,
        })
    } else {
        None
    };
    let tombstone = if (mask & MAP_NODE_HAS_TOMBSTONE) != 0 {
        let (stamp, is_stable) = decode_stamp_and_stability(reader)?;
        Some(TombstoneWinner { stamp, is_stable })
    } else {
        None
    };
    let map_stamp = if (mask & MAP_NODE_HAS_MAP_STAMP) != 0 {
        let (stamp, is_stable) = decode_stamp_and_stability(reader)?;
        Some(FieldStamp { stamp, is_stable })
    } else {
        None
    };
    let mut entries = BTreeMap::new();
    if (mask & MAP_NODE_HAS_ENTRIES) != 0 {
        let count = reader.read_u32()? as usize;
        for _ in 0..count {
            let key = decode_map_key(reader)?;
            let child = decode_map_entry_state(reader, depth + 1)?;
            entries.insert(key, child);
        }
    }
    let nested = if map_stamp.is_some() || !entries.is_empty() {
        Some(MapState {
            stamp: map_stamp,
            entries,
        })
    } else {
        None
    };
    Ok(MapEntryState {
        scalar,
        tombstone,
        nested,
    })
}
