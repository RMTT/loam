use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::clock::{Hlc, NodeId};
use crate::codec::{decode_mutations, decode_parents, encode_mutations, encode_parents};
use crate::error::CoreError;
use crate::map::{LoamMap, MapDelta, MapKey};

/// 32-byte SHA-256 content identifier for an [`EventBlock`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Cid(pub [u8; 32]);

impl Cid {
    /// Returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constructs a [`Cid`] from a 32-byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `bytes.len() != 32`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoreError> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            CoreError::InvalidEncoding(format!("cid must be 32 bytes, got {}", bytes.len()))
        })?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cid({})", &hex::encode(self.0)[..16])
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Supported field types on a Loam **Document** (projected to **Present Table** columns).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldType {
    /// Boolean value (projected to SQLite `INTEGER` `0` or `1`).
    Bool,
    /// Signed 64-bit integer (`INTEGER`).
    Integer,
    /// 64-bit IEEE-754 floating-point number (`REAL`).
    Real,
    /// UTF-8 string (`TEXT`).
    Text,
    /// Arbitrary byte buffer (`BLOB`).
    Bytes,
    /// Recursive CRDT map (projected to SQLite canonical binary `BLOB`).
    Map,
}

impl FieldType {
    /// Returns the canonical SQLite `STRICT` column type keyword for **Present Table** DDL.
    #[must_use]
    pub const fn sql_type_name(self) -> &'static str {
        match self {
            Self::Bool | Self::Integer => "INTEGER",
            Self::Real => "REAL",
            Self::Text => "TEXT",
            Self::Bytes | Self::Map => "BLOB",
        }
    }
}

/// Canonical field value stored inside [`EventBlock`] **Document** mutations and CRDT state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Value {
    /// Null / absent optional field value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer.
    Integer(i64),
    /// 64-bit floating-point number (canonicalized `-0.0 -> +0.0` and quiet NaN bits).
    Real(f64),
    /// UTF-8 text string.
    Text(String),
    /// Raw binary bytes.
    Bytes(Vec<u8>),
    /// Recursive [`LoamMap`] holding scalar values and nested [`LoamMap`]s.
    Map(LoamMap),
}

impl Value {
    /// Canonicalizes floating-point edge cases (`-0.0` and `NaN`) for deterministic hashing.
    #[must_use]
    pub fn canonical_f64_bits(v: f64) -> u64 {
        if v.is_nan() {
            0x7ff8_0000_0000_0000
        } else if v == 0.0 {
            0
        } else {
            v.to_bits()
        }
    }

    /// Returns `true` if the value is [`Value::Null`].
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Real(a), Self::Real(b)) => {
                Self::canonical_f64_bits(*a) == Self::canonical_f64_bits(*b)
            }
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::Map(a), Self::Map(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Self::Integer(v)
    }
}

impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Self::Integer(i64::from(v))
    }
}

impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Self::Integer(i64::from(v))
    }
}

impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Self::Real(v)
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}

impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8]> for Value {
    fn from(v: &[u8]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl<K: Into<MapKey>, V: Into<Value>> From<LoamMap<K, V>> for Value {
    fn from(v: LoamMap<K, V>) -> Self {
        Self::Map(v.into_untyped())
    }
}

impl<T: CollectionName> From<Id<T>> for Value {
    fn from(v: Id<T>) -> Self {
        Self::Text(v.id)
    }
}

impl<T: CollectionName> From<&Id<T>> for Value {
    fn from(v: &Id<T>) -> Self {
        Self::Text(v.id.clone())
    }
}

impl<T: Into<Self>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => Self::Null,
        }
    }
}

macro_rules! impl_direct_try_from_value {
    ($($ty:ty => $variant:ident),+ $(,)?) => {
        $(
            impl TryFrom<Value> for $ty {
                type Error = CoreError;

                fn try_from(value: Value) -> Result<Self, Self::Error> {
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

macro_rules! impl_narrow_int_try_from_value {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl TryFrom<Value> for $ty {
                type Error = CoreError;

                fn try_from(value: Value) -> Result<Self, Self::Error> {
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

impl_direct_try_from_value!(
    bool => Bool,
    i64 => Integer,
    f64 => Real,
    String => Text,
    Vec<u8> => Bytes,
);
impl_narrow_int_try_from_value!(i32, u32);

impl<T: CollectionName> TryFrom<Value> for Id<T> {
    type Error = CoreError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        match value {
            Value::Text(s) => Ok(Self::from_parts(T::collection_name(), s)),
            other => Err(CoreError::InvalidEncoding(format!(
                "expected Id Value::Text, got {other:?}"
            ))),
        }
    }
}

impl<K, V> TryFrom<Value> for LoamMap<K, V>
where
    K: Ord + TryFrom<MapKey>,
    K::Error: Into<CoreError>,
    V: TryFrom<Value>,
    V::Error: Into<CoreError>,
{
    type Error = CoreError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        match value {
            Value::Map(m) => Self::from_untyped(m),
            other => Err(CoreError::InvalidEncoding(format!(
                "expected LoamMap Value, got {other:?}"
            ))),
        }
    }
}

impl<T> TryFrom<Value> for Option<T>
where
    T: TryFrom<Value, Error = CoreError>,
{
    type Error = CoreError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        match value {
            Value::Null => Ok(None),
            other => T::try_from(other).map(Some),
        }
    }
}

/// Fluent canonical field map used for read-free patches and dynamic **Document** payloads.
///
/// Dereferences to [`BTreeMap<String, Value>`] while providing ergonomic [`Self::set`] (builder)
/// and [`Self::insert_value`] (in-place) helpers backed by `Into<Value>`.
///
/// # Examples
///
/// ```
/// use loam_core::{Fields, Value};
///
/// let fields = Fields::new().set("votes", 12).set("done", true);
/// assert_eq!(fields.get("votes"), Some(&Value::Integer(12)));
/// assert_eq!(fields.get("done"), Some(&Value::Bool(true)));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fields(BTreeMap<String, Value>);

impl Fields {
    /// Creates an empty [`Fields`] map.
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
}

impl Deref for Fields {
    type Target = BTreeMap<String, Value>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Fields {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl From<BTreeMap<String, Value>> for Fields {
    fn from(map: BTreeMap<String, Value>) -> Self {
        Self(map)
    }
}

impl From<Fields> for BTreeMap<String, Value> {
    fn from(fields: Fields) -> Self {
        fields.0
    }
}

impl<K: Into<String>, V: Into<Value>> FromIterator<(K, V)> for Fields {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self(
            iter.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

/// Static **Collection** name metadata implemented automatically by `#[collection]`.
///
/// Serves as the supertrait of `loam_db::Document` and enables typed [`Id<T>`] values to
/// round-trip through [`TryFrom<MapKey>`] and [`TryFrom<Value>`] inside typed
/// [`crate::LoamMap<K, V>`] fields without depending on `loam-db`.
pub trait CollectionName {
    /// Returns the static SQLite **Present Table** / **Collection** name for this document type.
    fn collection_name() -> &'static str;
}

/// Universal **Document** address `(collection, id)` parameterized by document type `T`.
///
/// Typed addresses (`Id<Task>`) carry compile-time **Collection** type safety with zero-allocation
/// `Cow::Borrowed` collection names, while untyped addresses (`Id` = `Id<Fields>`) address dynamic
/// **Document**s and serve as the canonical key inside [`EventBlock::mutations`].
///
/// # Examples
///
/// ```
/// use loam_core::Id;
///
/// let key = Id::raw("users", "u1");
/// assert_eq!(key.collection(), "users");
/// assert_eq!(key.as_str(), "u1");
/// ```
pub struct Id<T = Fields> {
    collection: Cow<'static, str>,
    id: String,
    _marker: PhantomData<fn() -> T>,
}

impl Id<Fields> {
    /// Constructs an untyped dynamic [`Id`] addressing `(collection, id)`.
    ///
    /// Static `&'static str` collection names avoid heap allocation via [`Cow::Borrowed`].
    #[must_use]
    pub fn raw(collection: impl Into<Cow<'static, str>>, id: impl Into<String>) -> Self {
        Self {
            collection: collection.into(),
            id: id.into(),
            _marker: PhantomData,
        }
    }
}

impl<T> Id<T> {
    /// Internal constructor used by `loam_db::Document::id` to build typed addresses.
    #[doc(hidden)]
    #[must_use]
    pub fn from_parts(collection: impl Into<Cow<'static, str>>, id: impl Into<String>) -> Self {
        Self {
            collection: collection.into(),
            id: id.into(),
            _marker: PhantomData,
        }
    }

    /// Returns the target **Collection** name.
    #[must_use]
    pub fn collection(&self) -> &str {
        self.collection.as_ref()
    }

    /// Returns the raw **Document** `_id` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// Clones this address as an untyped [`Id`] (`Id<Fields>`).
    #[must_use]
    pub fn untyped(&self) -> Id {
        Id {
            collection: self.collection.clone(),
            id: self.id.clone(),
            _marker: PhantomData,
        }
    }

    /// Converts this address into an untyped [`Id`] (`Id<Fields>`) without copying.
    #[must_use]
    pub fn into_untyped(self) -> Id {
        Id {
            collection: self.collection,
            id: self.id,
            _marker: PhantomData,
        }
    }
}

impl<T> Clone for Id<T> {
    fn clone(&self) -> Self {
        Self {
            collection: self.collection.clone(),
            id: self.id.clone(),
            _marker: PhantomData,
        }
    }
}

impl<T> PartialEq for Id<T> {
    fn eq(&self, other: &Self) -> bool {
        self.collection.as_ref() == other.collection.as_ref() && self.id == other.id
    }
}

impl<T> Eq for Id<T> {}

impl<T> PartialOrd for Id<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Id<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.collection.as_ref(), self.id.as_str())
            .cmp(&(other.collection.as_ref(), other.id.as_str()))
    }
}

impl<T> Hash for Id<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.collection.as_ref().hash(state);
        self.id.hash(state);
    }
}

impl<T> fmt::Debug for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({}:{})", self.collection, self.id)
    }
}

impl<T> fmt::Display for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.id)
    }
}

impl<T> AsRef<str> for Id<T> {
    fn as_ref(&self) -> &str {
        &self.id
    }
}

#[derive(Serialize, Deserialize)]
struct IdWire<'a> {
    collection: Cow<'a, str>,
    id: Cow<'a, str>,
}

impl<T> Serialize for Id<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = IdWire {
            collection: Cow::Borrowed(self.collection.as_ref()),
            id: Cow::Borrowed(&self.id),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Id<Fields> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = IdWire::deserialize(deserializer)?;
        Ok(Self {
            collection: Cow::Owned(wire.collection.into_owned()),
            id: wire.id.into_owned(),
            _marker: PhantomData,
        })
    }
}

/// Coalesced mutation applied to one [`Id`] within an [`EventBlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocOp {
    /// Upsert of one or more field values on the target **Document**.
    Upsert(BTreeMap<String, Value>),
    /// Combined field upserts and minimal recursive [`MapDelta`] operations on `LoamMap` fields.
    Patch {
        /// Scalar (or whole-field `Null`/initial) field assignments.
        fields: BTreeMap<String, Value>,
        /// Per-key recursive CRDT deltas on [`FieldType::Map`] fields.
        maps: BTreeMap<String, MapDelta>,
    },
    /// Full **Document** deletion tombstone.
    DeleteDoc,
}

/// Immutable, content-addressed causal unit recording all coalesced **Document** mutations from
/// one transaction.
///
/// Per ADR 0001, mutable replica/authority lifecycle flags (`is_stable`, `is_materialized`)
/// live outside `EventBlock` so block CIDs remain invariant across causal ratification.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{DocOp, EventBlock, Hlc, Id, NodeId, Value};
///
/// let mut mutations = BTreeMap::new();
/// mutations.insert(
///     Id::raw("users", "u1"),
///     DocOp::Upsert(BTreeMap::from([("name".to_string(), Value::Text("Alice".to_string()))])),
/// );
/// let hlc = Hlc::new(1_700_000_000_000, 0);
/// let block = EventBlock::new(Vec::new(), mutations, hlc, NodeId([1u8; 32])).unwrap();
/// assert!(block.verify().is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBlock {
    /// SHA-256 content identifier over the canonical preimage of all other fields.
    pub cid: Cid,
    /// Sorted, deduplicated **Materialized Frontier** CIDs observed at creation time.
    pub parents: Vec<Cid>,
    /// Canonical map of **Document** and field mutations produced by the transaction.
    pub mutations: BTreeMap<Id, DocOp>,
    /// Hybrid Logical Clock timestamp.
    pub hlc_ts: Hlc,
    /// Originating replica identifier.
    pub node_id: NodeId,
}

impl EventBlock {
    /// Constructs a canonical [`EventBlock`], sorting/deduplicating `parents` and computing `cid`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the block payload exceeds binary length limits.
    pub fn new(
        mut parents: Vec<Cid>,
        mutations: BTreeMap<Id, DocOp>,
        hlc_ts: Hlc,
        node_id: NodeId,
    ) -> Result<Self, CoreError> {
        parents.sort_unstable();
        parents.dedup();
        let mut block = Self {
            cid: Cid([0u8; 32]),
            parents,
            mutations,
            hlc_ts,
            node_id,
        };
        block.cid = block.compute_cid()?;
        Ok(block)
    }

    pub(crate) fn compute_cid_from_parts(
        canonical_parents: &[Cid],
        ops_bytes: &[u8],
        hlc_ts: Hlc,
        node_id: NodeId,
    ) -> Result<Cid, CoreError> {
        let mut hasher = Sha256::new();
        hasher.update(b"loam:event:v1:");
        hasher.update(encode_parents(canonical_parents)?);
        hasher.update(ops_bytes);
        hasher.update(hlc_ts.to_bytes());
        hasher.update(node_id.0);
        let digest: [u8; 32] = hasher.finalize().into();
        Ok(Cid(digest))
    }

    /// Computes the canonical SHA-256 [`Cid`] over `(parents, mutations, hlc_ts, node_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the block payload exceeds binary length limits.
    pub fn compute_cid(&self) -> Result<Cid, CoreError> {
        let mut canonical_parents = self.parents.clone();
        canonical_parents.sort_unstable();
        canonical_parents.dedup();
        let ops_bytes = encode_mutations(&self.mutations)?;
        Self::compute_cid_from_parts(&canonical_parents, &ops_bytes, self.hlc_ts, self.node_id)
    }

    /// Verifies structural invariants (canonical sorted `parents` and SHA-256 `cid`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `parents` ordering, encoding, or the SHA-256 CID is invalid.
    pub fn verify(&self) -> Result<(), CoreError> {
        if !self.parents.windows(2).all(|w| w[0] < w[1]) {
            return Err(CoreError::InvalidEncoding(
                "EventBlock parents must be strictly sorted and deduplicated".to_string(),
            ));
        }
        if self.cid != self.compute_cid()? {
            return Err(CoreError::CidMismatch);
        }
        Ok(())
    }

    /// Encodes `parents` into canonical binary bytes for `_loam_history_log.parents_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `parents` is not strictly sorted/deduplicated or
    /// `parents.len()` exceeds `u32::MAX`.
    pub fn encode_parents_blob(&self) -> Result<Vec<u8>, CoreError> {
        if !self.parents.windows(2).all(|w| w[0] < w[1]) {
            return Err(CoreError::InvalidEncoding(
                "EventBlock parents must be strictly sorted and deduplicated".to_string(),
            ));
        }
        encode_parents(&self.parents)
    }

    /// Encodes `mutations` into canonical binary bytes for `_loam_history_log.ops_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any mutation payload exceeds `u32::MAX`.
    pub fn encode_ops_blob(&self) -> Result<Vec<u8>, CoreError> {
        encode_mutations(&self.mutations)
    }

    /// Reconstructs and verifies an [`EventBlock`] from stored binary columns.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if any blob is malformed or the reconstructed CID mismatches.
    pub fn from_stored_parts(
        cid: Cid,
        parents_blob: &[u8],
        ops_blob: &[u8],
        hlc_ts: Hlc,
        node_id: NodeId,
    ) -> Result<Self, CoreError> {
        let parents = decode_parents(parents_blob)?;
        let mutations = decode_mutations(ops_blob)?;
        let block = Self {
            cid,
            parents,
            mutations,
            hlc_ts,
            node_id,
        };
        block.verify()?;
        Ok(block)
    }
}
