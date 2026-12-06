use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::map_json::{parse_map_json, serialize_map_json};
use crate::model::Value;

/// Maximum recursion depth accepted for nested [`LoamMap`] / [`MapDelta`] values and codecs.
pub const MAX_MAP_DEPTH: usize = 64;

pub(crate) fn check_map_depth(depth: usize, label: &str) -> Result<(), CoreError> {
    if depth >= MAX_MAP_DEPTH {
        return Err(CoreError::InvalidEncoding(format!(
            "{label} nesting depth exceeds maximum {MAX_MAP_DEPTH}"
        )));
    }
    Ok(())
}

/// Recursive key-value CRDT map field type whose entries hold scalar [`Value`]s or nested
/// [`LoamMap`]s, projected to SQLite **Present Table**s as canonical JSON `TEXT`.
///
/// # Examples
///
/// ```
/// use loam_core::{LoamMap, Value};
///
/// let mut prefs = LoamMap::new().set("theme", "dark");
/// prefs.set_path(&["ui", "font_size"], 14_i64).unwrap();
/// assert_eq!(prefs.get_path(&["ui", "font_size"]), Some(&Value::Integer(14)));
///
/// let json = prefs.to_json().unwrap();
/// assert_eq!(LoamMap::from_json(&json).unwrap(), prefs);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoamMap(BTreeMap<String, Value>);

impl LoamMap {
    /// Creates an empty [`LoamMap`].
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Inserts `(key, value)` and returns `self` for fluent chaining.
    #[must_use]
    pub fn set(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.0.insert(key.into(), value.into());
        self
    }

    /// Inserts `(key, value)` in place and returns `&mut self`.
    pub fn insert_value(&mut self, key: impl Into<String>, value: impl Into<Value>) -> &mut Self {
        self.0.insert(key.into(), value.into());
        self
    }

    /// Borrows the underlying canonical `BTreeMap<String, Value>`.
    #[must_use]
    pub const fn as_map(&self) -> &BTreeMap<String, Value> {
        &self.0
    }

    /// Unwraps the underlying `BTreeMap<String, Value>`.
    #[must_use]
    pub fn into_map(self) -> BTreeMap<String, Value> {
        self.0
    }

    /// Reads a value at a nested key `path`, returning `None` if `path` is empty or any segment
    /// is missing or non-map.
    #[must_use]
    pub fn get_path(&self, path: &[&str]) -> Option<&Value> {
        let (first, rest) = path.split_first()?;
        let val = self.0.get(*first)?;
        if rest.is_empty() {
            return Some(val);
        }
        match val {
            Value::Map(child) => child.get_path(rest),
            _ => None,
        }
    }

    /// Sets `value` at a nested key `path`, creating intermediate [`LoamMap`]s (and replacing any
    /// intermediate scalar at a parent segment with a nested map).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `path` is empty or exceeds nesting depth limits.
    pub fn set_path(&mut self, path: &[&str], value: impl Into<Value>) -> Result<(), CoreError> {
        if path.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "LoamMap::set_path requires a non-empty path".to_string(),
            ));
        }
        if path.len() > MAX_MAP_DEPTH {
            return Err(CoreError::InvalidEncoding(format!(
                "LoamMap path depth {} exceeds maximum {MAX_MAP_DEPTH}",
                path.len()
            )));
        }
        self.set_path_inner(path, value.into());
        Ok(())
    }

    fn set_path_inner(&mut self, path: &[&str], value: Value) {
        let (first, rest) = path.split_first().expect("non-empty path");
        if rest.is_empty() {
            self.0.insert((*first).to_owned(), value);
            return;
        }
        let entry = self
            .0
            .entry((*first).to_owned())
            .or_insert_with(|| Value::Map(Self::new()));
        if !matches!(entry, Value::Map(_)) {
            *entry = Value::Map(Self::new());
        }
        if let Value::Map(child) = entry {
            child.set_path_inner(rest, value);
        }
    }

    /// Removes the value at a nested key `path`, returning the removed [`Value`] if present.
    pub fn remove_path(&mut self, path: &[&str]) -> Option<Value> {
        let (first, rest) = path.split_first()?;
        if rest.is_empty() {
            return self.0.remove(*first);
        }
        match self.0.get_mut(*first) {
            Some(Value::Map(child)) => child.remove_path(rest),
            _ => None,
        }
    }

    /// Computes the minimal recursive [`MapDelta`] transforming `old` into `new`, or `None` when
    /// both maps are identical.
    #[must_use]
    pub fn diff(old: &Self, new: &Self) -> Option<MapDelta> {
        let mut ops = BTreeMap::new();
        for key in old.0.keys() {
            if !new.0.contains_key(key) {
                ops.insert(key.clone(), MapOp::Remove);
            }
        }
        for (key, new_val) in &new.0 {
            match old.0.get(key) {
                None => {
                    ops.insert(key.clone(), MapOp::Set(new_val.clone()));
                }
                Some(old_val) if old_val == new_val => {}
                Some(Value::Map(old_child)) => {
                    if let Value::Map(new_child) = new_val {
                        if let Some(child_delta) = Self::diff(old_child, new_child) {
                            ops.insert(key.clone(), MapOp::Patch(child_delta));
                        }
                    } else {
                        ops.insert(key.clone(), MapOp::Set(new_val.clone()));
                    }
                }
                Some(_) => {
                    ops.insert(key.clone(), MapOp::Set(new_val.clone()));
                }
            }
        }
        if ops.is_empty() {
            None
        } else {
            Some(MapDelta {
                ops,
                ensure_map: false,
            })
        }
    }

    /// Computes a revival [`MapDelta`] from a dormant pre-delete map `old` to a newly inserted
    /// map `new`, tombstoning dropped keys, stamping every live key, and setting
    /// [`MapDelta::ensure_map`] so reviving to an empty `{}` map still advances the map's write
    /// stamp.
    #[must_use]
    pub fn revival_delta(old: &Self, new: &Self) -> MapDelta {
        let mut ops = BTreeMap::new();
        for key in old.0.keys() {
            if !new.0.contains_key(key) {
                ops.insert(key.clone(), MapOp::Remove);
            }
        }
        for (key, new_val) in &new.0 {
            match (old.0.get(key), new_val) {
                (Some(Value::Map(old_child)), Value::Map(new_child)) => {
                    ops.insert(
                        key.clone(),
                        MapOp::Patch(Self::revival_delta(old_child, new_child)),
                    );
                }
                _ => {
                    ops.insert(key.clone(), MapOp::Set(new_val.clone()));
                }
            }
        }
        MapDelta {
            ops,
            ensure_map: true,
        }
    }

    /// Serializes this [`LoamMap`] to canonical RFC 8259 JSON text (sorted keys, lossless
    /// integer vs. float distinction) suitable for SQLite `TEXT` **Present Table** columns and
    /// `json_extract()`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the map contains [`Value::Bytes`], a non-finite
    /// floating-point number (`NaN` or `±Infinity`), or exceeds the maximum nesting depth.
    pub fn to_json(&self) -> Result<String, CoreError> {
        serialize_map_json(self)
    }

    /// Parses a canonical JSON object string into a [`LoamMap`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `input` is not a valid JSON object, contains
    /// unsupported JSON arrays, exceeds maximum nesting depth, or has trailing characters.
    pub fn from_json(input: &str) -> Result<Self, CoreError> {
        parse_map_json(input)
    }
}

impl Deref for LoamMap {
    type Target = BTreeMap<String, Value>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for LoamMap {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl From<BTreeMap<String, Value>> for LoamMap {
    fn from(map: BTreeMap<String, Value>) -> Self {
        Self(map)
    }
}

impl From<LoamMap> for BTreeMap<String, Value> {
    fn from(map: LoamMap) -> Self {
        map.0
    }
}

impl<K: Into<String>, V: Into<Value>> FromIterator<(K, V)> for LoamMap {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self(
            iter.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

/// Minimal recursive delta applied to a [`LoamMap`] field inside an [`crate::EventBlock`].
///
/// # Examples
///
/// ```
/// use loam_core::{MapDelta, MapOp, Value};
///
/// let delta = MapDelta::new()
///     .set("theme", "dark")
///     .remove("legacy_flag")
///     .patch("ui", MapDelta::new().set("zoom", 125_i64));
/// assert_eq!(delta.ops.get("theme"), Some(&MapOp::Set(Value::Text("dark".into()))));
/// assert!(delta.contains_remove());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapDelta {
    /// Ordered per-key map operations.
    pub ops: BTreeMap<String, MapOp>,
    /// When `true`, explicitly asserts this map exists at the event's stamp (used when reviving a
    /// dormant map to `{}` while tombstoning dropped keys so the empty map still outranks older
    /// concurrent `Null`/scalar overwrites).
    pub ensure_map: bool,
}

impl MapDelta {
    /// Creates an empty [`MapDelta`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ops: BTreeMap::new(),
            ensure_map: false,
        }
    }

    /// Sets [`Self::ensure_map`] and returns `self` for fluent chaining.
    #[must_use]
    pub const fn with_ensure_map(mut self, ensure_map: bool) -> Self {
        self.ensure_map = ensure_map;
        self
    }

    /// Records a [`MapOp::Set`] for `key` and returns `self` for fluent chaining.
    #[must_use]
    pub fn set(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.ops.insert(key.into(), MapOp::Set(value.into()));
        self
    }

    /// Records a nested [`MapOp::Patch`] for `key` and returns `self` for fluent chaining.
    #[must_use]
    pub fn patch(mut self, key: impl Into<String>, delta: Self) -> Self {
        self.ops.insert(key.into(), MapOp::Patch(delta));
        self
    }

    /// Records a [`MapOp::Remove`] tombstone for `key` and returns `self` for fluent chaining.
    #[must_use]
    pub fn remove(mut self, key: impl Into<String>) -> Self {
        self.ops.insert(key.into(), MapOp::Remove);
        self
    }

    /// Returns `true` if this delta contains no key operations and does not assert map existence.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty() && !self.ensure_map
    }

    /// Returns `true` if this delta (or any nested [`MapOp::Patch`]) contains a [`MapOp::Remove`].
    #[must_use]
    pub fn contains_remove(&self) -> bool {
        self.ops.values().any(|op| match op {
            MapOp::Remove => true,
            MapOp::Patch(child) => child.contains_remove(),
            MapOp::Set(_) => false,
        })
    }
}

/// Single key-level CRDT mutation inside a [`MapDelta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MapOp {
    /// Sets the key to a scalar [`Value`] or a full nested [`LoamMap`].
    Set(Value),
    /// Recursively applies nested key operations without clobbering untouched sibling keys.
    Patch(MapDelta),
    /// Removes the key via a per-key LWW tombstone.
    Remove,
}
