use std::collections::BTreeMap;
use std::collections::btree_map;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Serialize};

use crate::codec::{decode_map, encode_map};
use crate::error::CoreError;
use crate::model::{CollectionName, Id, Value};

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

/// Canonical untyped key for [`LoamMap`] entries and [`MapDelta`] operations.
///
/// Supports multiple primitive key types without lossy stringification. Ordering is total and
/// deterministic across variants (`Bool < Integer < Text < Bytes`).
///
/// # Examples
///
/// ```
/// use loam_core::MapKey;
///
/// assert_eq!(MapKey::from("theme"), MapKey::Text("theme".to_string()));
/// assert_eq!(MapKey::from(42_i64), MapKey::Integer(42));
/// assert_eq!(MapKey::from(true), MapKey::Bool(true));
/// assert_eq!(MapKey::from(&[1_u8, 2][..]), MapKey::Bytes(vec![1, 2]));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MapKey {
    /// Boolean key.
    Bool(bool),
    /// Signed 64-bit integer key.
    Integer(i64),
    /// UTF-8 text key.
    Text(String),
    /// Arbitrary raw binary key.
    Bytes(Vec<u8>),
}

impl From<bool> for MapKey {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i64> for MapKey {
    fn from(v: i64) -> Self {
        Self::Integer(v)
    }
}

impl From<i32> for MapKey {
    fn from(v: i32) -> Self {
        Self::Integer(i64::from(v))
    }
}

impl From<u32> for MapKey {
    fn from(v: u32) -> Self {
        Self::Integer(i64::from(v))
    }
}

impl From<String> for MapKey {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<&str> for MapKey {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}

impl From<Vec<u8>> for MapKey {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8]> for MapKey {
    fn from(v: &[u8]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl<T: CollectionName> From<Id<T>> for MapKey {
    fn from(v: Id<T>) -> Self {
        Self::Text(v.as_str().to_owned())
    }
}

impl<T: CollectionName> From<&Id<T>> for MapKey {
    fn from(v: &Id<T>) -> Self {
        Self::Text(v.as_str().to_owned())
    }
}

/// Trait for key types supported inside a typed [`LoamMap<K, V>`].
pub trait LoamMapKey: Ord + Clone {
    /// Converts this typed key into a canonical [`MapKey`].
    fn to_map_key(&self) -> MapKey;

    /// Converts a canonical [`MapKey`] into this typed key.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the stored key variant or integer range does not
    /// match `Self`.
    fn from_map_key(key: MapKey) -> Result<Self, CoreError>;
}

macro_rules! impl_direct_loam_map_key {
    ($($ty:ty => $variant:ident),+ $(,)?) => {
        $(
            impl LoamMapKey for $ty {
                fn to_map_key(&self) -> MapKey {
                    MapKey::from(self.clone())
                }

                fn from_map_key(key: MapKey) -> Result<Self, CoreError> {
                    match key {
                        MapKey::$variant(v) => Ok(v),
                        other => Err(CoreError::InvalidEncoding(format!(
                            "expected {} MapKey, got {other:?}",
                            stringify!($ty)
                        ))),
                    }
                }
            }
        )+
    };
}

macro_rules! impl_narrow_int_loam_map_key {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl LoamMapKey for $ty {
                fn to_map_key(&self) -> MapKey {
                    MapKey::from(*self)
                }

                fn from_map_key(key: MapKey) -> Result<Self, CoreError> {
                    match key {
                        MapKey::Integer(v) => Self::try_from(v).map_err(|_| {
                            CoreError::InvalidEncoding(format!(
                                "MapKey integer {v} out of {} range",
                                stringify!($ty)
                            ))
                        }),
                        other => Err(CoreError::InvalidEncoding(format!(
                            "expected {} MapKey, got {other:?}",
                            stringify!($ty)
                        ))),
                    }
                }
            }
        )+
    };
}

impl LoamMapKey for MapKey {
    fn to_map_key(&self) -> MapKey {
        self.clone()
    }

    fn from_map_key(key: MapKey) -> Result<Self, CoreError> {
        Ok(key)
    }
}

impl_direct_loam_map_key!(
    bool => Bool,
    i64 => Integer,
    String => Text,
    Vec<u8> => Bytes,
);
impl_narrow_int_loam_map_key!(i32, u32);

impl<T: CollectionName> LoamMapKey for Id<T> {
    fn to_map_key(&self) -> MapKey {
        MapKey::from(self)
    }

    fn from_map_key(key: MapKey) -> Result<Self, CoreError> {
        match key {
            MapKey::Text(s) => Ok(Self::from_parts(T::collection_name(), s)),
            other => Err(CoreError::InvalidEncoding(format!(
                "expected Id MapKey::Text, got {other:?}"
            ))),
        }
    }
}

/// Trait for value types supported inside a typed [`LoamMap<K, V>`].
pub trait LoamValue: Clone {
    /// Converts this typed value into a canonical [`Value`].
    fn into_loam_value(self) -> Value;

    /// Converts a canonical [`Value`] into this typed value.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the stored value variant, integer range, or
    /// nested map schema does not match `Self`.
    fn from_loam_value(value: Value) -> Result<Self, CoreError>;
}

macro_rules! impl_direct_loam_value {
    ($($ty:ty => $variant:ident),+ $(,)?) => {
        $(
            impl LoamValue for $ty {
                fn into_loam_value(self) -> Value {
                    Value::from(self)
                }

                fn from_loam_value(value: Value) -> Result<Self, CoreError> {
                    match value {
                        Value::$variant(v) => Ok(v),
                        other => Err(CoreError::InvalidEncoding(format!(
                            "expected {} Value, got {other:?}",
                            stringify!($ty)
                        ))),
                    }
                }
            }
        )+
    };
}

macro_rules! impl_narrow_int_loam_value {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl LoamValue for $ty {
                fn into_loam_value(self) -> Value {
                    Value::from(self)
                }

                fn from_loam_value(value: Value) -> Result<Self, CoreError> {
                    match value {
                        Value::Integer(v) => Self::try_from(v).map_err(|_| {
                            CoreError::InvalidEncoding(format!(
                                "Value integer {v} out of {} range",
                                stringify!($ty)
                            ))
                        }),
                        other => Err(CoreError::InvalidEncoding(format!(
                            "expected {} Value, got {other:?}",
                            stringify!($ty)
                        ))),
                    }
                }
            }
        )+
    };
}

fn opt_into_loam_value<V: LoamValue>(opt: Option<V>) -> Value {
    match opt {
        Some(v) => v.into_loam_value(),
        None => Value::Null,
    }
}

fn opt_from_loam_value<V: LoamValue>(value: Value) -> Result<Option<V>, CoreError> {
    match value {
        Value::Null => Ok(None),
        other => Ok(Some(V::from_loam_value(other)?)),
    }
}

macro_rules! impl_opt_loam_value {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl LoamValue for Option<$ty> {
                fn into_loam_value(self) -> Value {
                    opt_into_loam_value(self)
                }

                fn from_loam_value(value: Value) -> Result<Self, CoreError> {
                    opt_from_loam_value(value)
                }
            }
        )+
    };
}

impl LoamValue for Value {
    fn into_loam_value(self) -> Value {
        self
    }

    fn from_loam_value(value: Value) -> Result<Self, CoreError> {
        Ok(value)
    }
}

impl_direct_loam_value!(
    bool => Bool,
    i64 => Integer,
    f64 => Real,
    String => Text,
    Vec<u8> => Bytes,
);
impl_narrow_int_loam_value!(i32, u32);
impl_opt_loam_value!(bool, i64, i32, u32, f64, String, Vec<u8>);

impl<T: CollectionName> LoamValue for Id<T> {
    fn into_loam_value(self) -> Value {
        Value::from(self)
    }

    fn from_loam_value(value: Value) -> Result<Self, CoreError> {
        match value {
            Value::Text(s) => Ok(Self::from_parts(T::collection_name(), s)),
            other => Err(CoreError::InvalidEncoding(format!(
                "expected Id Value::Text, got {other:?}"
            ))),
        }
    }
}

impl<T: CollectionName> LoamValue for Option<Id<T>> {
    fn into_loam_value(self) -> Value {
        opt_into_loam_value(self)
    }

    fn from_loam_value(value: Value) -> Result<Self, CoreError> {
        opt_from_loam_value(value)
    }
}

impl<K: LoamMapKey, V: LoamValue> LoamValue for LoamMap<K, V> {
    fn into_loam_value(self) -> Value {
        Value::from(self)
    }

    fn from_loam_value(value: Value) -> Result<Self, CoreError> {
        match value {
            Value::Map(m) => Self::from_untyped(m),
            other => Err(CoreError::InvalidEncoding(format!(
                "expected LoamMap Value, got {other:?}"
            ))),
        }
    }
}

impl<K: LoamMapKey, V: LoamValue> LoamValue for Option<LoamMap<K, V>> {
    fn into_loam_value(self) -> Value {
        opt_into_loam_value(self)
    }

    fn from_loam_value(value: Value) -> Result<Self, CoreError> {
        opt_from_loam_value(value)
    }
}

/// Recursive key-value CRDT map field type projected to SQLite **Present Table**s as canonical
/// binary `BLOB`.
///
/// Defaults to dynamic untyped [`LoamMap<MapKey, Value>`], or can be parameterized as a strongly
/// typed map such as `LoamMap<String, i64>`, `LoamMap<i64, String>`, `LoamMap<Vec<u8>, Vec<u8>>`,
/// or nested `LoamMap<String, LoamMap<i64, bool>>`. Dereferences directly to [`BTreeMap<K, V>`]
/// so callers manipulate it strictly like a standard Rust map.
///
/// # Examples
///
/// ```
/// use loam_core::LoamMap;
///
/// let mut scores: LoamMap<i64, String> = LoamMap::from([(1, "gold".to_string())]);
/// scores.insert(2, "silver".to_string());
/// assert_eq!(scores.get(&1).map(String::as_str), Some("gold"));
///
/// let bytes = scores.to_bytes().unwrap();
/// assert_eq!(LoamMap::<i64, String>::from_bytes(&bytes).unwrap(), scores);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "K: Ord + Serialize, V: Serialize",
    deserialize = "K: Ord + Deserialize<'de>, V: Deserialize<'de>"
))]
pub struct LoamMap<K = MapKey, V = Value>(BTreeMap<K, V>);

impl<K, V> Default for LoamMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> LoamMap<K, V> {
    /// Creates an empty [`LoamMap`].
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Borrows the underlying canonical `BTreeMap<K, V>`.
    #[must_use]
    pub const fn as_map(&self) -> &BTreeMap<K, V> {
        &self.0
    }

    /// Unwraps the underlying `BTreeMap<K, V>`.
    #[must_use]
    pub fn into_map(self) -> BTreeMap<K, V> {
        self.0
    }
}

impl<K: LoamMapKey, V: LoamValue> LoamMap<K, V> {
    /// Converts this map into an untyped canonical [`LoamMap`] (`LoamMap<MapKey, Value>`).
    #[must_use]
    pub fn to_untyped(&self) -> LoamMap {
        LoamMap(
            self.0
                .iter()
                .map(|(k, v)| (k.to_map_key(), v.clone().into_loam_value()))
                .collect(),
        )
    }

    /// Converts an untyped canonical [`LoamMap`] into a typed [`LoamMap<K, V>`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any key or value cannot be converted to `K` or `V`.
    pub fn from_untyped(map: LoamMap) -> Result<Self, CoreError> {
        let mut out = BTreeMap::new();
        for (k, v) in map.0 {
            let typed_k = K::from_map_key(k)?;
            let typed_v = V::from_loam_value(v)?;
            out.insert(typed_k, typed_v);
        }
        Ok(Self(out))
    }

    /// Serializes this [`LoamMap`] into canonical binary bytes for SQLite `BLOB` **Present Table**
    /// storage.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any string or byte slice exceeds `u32::MAX` bytes
    /// or nesting depth exceeds [`MAX_MAP_DEPTH`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        encode_map(&self.to_untyped())
    }

    /// Decodes a [`LoamMap`] from canonical binary bytes read from a SQLite `BLOB` **Present
    /// Table** column.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `bytes` is malformed, has trailing bytes, exceeds
    /// [`MAX_MAP_DEPTH`], or contains keys/values incompatible with `K`/`V`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let untyped = decode_map(bytes)?;
        Self::from_untyped(untyped)
    }
}

impl LoamMap<MapKey, Value> {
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
}

impl<K, V> Deref for LoamMap<K, V> {
    type Target = BTreeMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<K, V> DerefMut for LoamMap<K, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<K, V> From<BTreeMap<K, V>> for LoamMap<K, V> {
    fn from(map: BTreeMap<K, V>) -> Self {
        Self(map)
    }
}

impl<K: Ord, V, const N: usize> From<[(K, V); N]> for LoamMap<K, V> {
    fn from(entries: [(K, V); N]) -> Self {
        Self(BTreeMap::from(entries))
    }
}

impl<K, V> From<LoamMap<K, V>> for BTreeMap<K, V> {
    fn from(map: LoamMap<K, V>) -> Self {
        map.0
    }
}

impl<K: Ord, V, IK: Into<K>, IV: Into<V>> FromIterator<(IK, IV)> for LoamMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (IK, IV)>>(iter: I) -> Self {
        Self(
            iter.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

impl<K: Ord, V, IK: Into<K>, IV: Into<V>> Extend<(IK, IV)> for LoamMap<K, V> {
    fn extend<I: IntoIterator<Item = (IK, IV)>>(&mut self, iter: I) {
        self.0
            .extend(iter.into_iter().map(|(k, v)| (k.into(), v.into())));
    }
}

impl<K, V> IntoIterator for LoamMap<K, V> {
    type Item = (K, V);
    type IntoIter = btree_map::IntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, K, V> IntoIterator for &'a LoamMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = btree_map::Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a, K, V> IntoIterator for &'a mut LoamMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = btree_map::IterMut<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter_mut()
    }
}

/// Minimal recursive delta applied to a [`LoamMap`] field inside an [`crate::EventBlock`].
///
/// # Examples
///
/// ```
/// use loam_core::{MapDelta, MapKey, MapOp, Value};
///
/// let delta = MapDelta::new()
///     .set("theme", "dark")
///     .remove("legacy_flag")
///     .patch("ui", MapDelta::new().set(1_i64, 125_i64));
/// assert_eq!(
///     delta.ops.get(&MapKey::from("theme")),
///     Some(&MapOp::Set(Value::Text("dark".into())))
/// );
/// assert!(delta.contains_remove());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapDelta {
    /// Ordered per-key map operations.
    pub ops: BTreeMap<MapKey, MapOp>,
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
    pub fn set(mut self, key: impl Into<MapKey>, value: impl Into<Value>) -> Self {
        self.ops.insert(key.into(), MapOp::Set(value.into()));
        self
    }

    /// Records a nested [`MapOp::Patch`] for `key` and returns `self` for fluent chaining.
    #[must_use]
    pub fn patch(mut self, key: impl Into<MapKey>, delta: Self) -> Self {
        self.ops.insert(key.into(), MapOp::Patch(delta));
        self
    }

    /// Records a [`MapOp::Remove`] tombstone for `key` and returns `self` for fluent chaining.
    #[must_use]
    pub fn remove(mut self, key: impl Into<MapKey>) -> Self {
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
