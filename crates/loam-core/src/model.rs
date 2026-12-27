use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::cipher::{
    DOMAIN_TAG_DOC, EncryptionContext, PayloadCipher, build_map_key_op_metas, encode_doc_op_bytes,
    generate_random_nonce, open_doc_payload, seal_doc_payload,
};
use crate::clock::{Hlc, NodeId};
use crate::codec::{decode_block_ops_blob, decode_parents, encode_block_ops_blob, encode_parents};
use crate::error::CoreError;
use crate::map::{LoamMap, MapDelta, MapKey};
use crate::merkle::{
    DocOpKindMeta, DocOpMeta, DocsMerkleProof, EventBlockMeta, FieldOpMeta,
    build_docs_merkle_proof, compute_docs_merkle_root, compute_payload_commitment,
    verify_docs_merkle_proof,
};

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
/// one transaction (or a verified sliced subset on a partial node).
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
    /// SHA-256 content identifier over key-independent metadata and `docs_merkle_root`.
    pub cid: Cid,
    /// Sorted, deduplicated **Materialized Frontier** CIDs observed at creation time.
    pub parents: Vec<Cid>,
    /// Canonical map of **Document** and field mutations (full or sliced subset).
    pub mutations: BTreeMap<Id, DocOp>,
    /// Optional immutable plaintext routing **Scope**s keyed by [`Id`] (present iff scoped).
    pub scopes: BTreeMap<Id, String>,
    /// Per-**Document** 16-byte random salts for non-`DeleteDoc` entries in `mutations`.
    pub payload_salts: BTreeMap<Id, [u8; 16]>,
    /// Total **Document** count in the original unsliced **EventBlock**.
    pub doc_count: u32,
    /// Compact Merkle multiproof present only when this block is a sliced subset.
    pub merkle_proof: Option<DocsMerkleProof>,
    /// Hybrid Logical Clock timestamp.
    pub hlc_ts: Hlc,
    /// Originating replica identifier.
    pub node_id: NodeId,
}

impl EventBlock {
    /// Constructs a canonical unsliced [`EventBlock`] with CSPRNG 16-byte salts per non-`DeleteDoc`
    /// mutation, sorting/deduplicating `parents` and computing the Merkle-rooted `cid`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the block payload exceeds binary length limits.
    pub fn new(
        parents: Vec<Cid>,
        mutations: BTreeMap<Id, DocOp>,
        hlc_ts: Hlc,
        node_id: NodeId,
    ) -> Result<Self, CoreError> {
        Self::new_scoped(parents, mutations, BTreeMap::new(), hlc_ts, node_id)
    }

    /// Constructs a canonical unsliced [`EventBlock`] carrying optional immutable **Scope** values
    /// and fresh CSPRNG 16-byte salts per non-`DeleteDoc` mutation.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any scope is empty or unknown, or if the payload
    /// exceeds binary length limits.
    pub fn new_scoped(
        parents: Vec<Cid>,
        mutations: BTreeMap<Id, DocOp>,
        scopes: BTreeMap<Id, String>,
        hlc_ts: Hlc,
        node_id: NodeId,
    ) -> Result<Self, CoreError> {
        let mut salts = BTreeMap::new();
        for (id, op) in &mutations {
            if !matches!(op, DocOp::DeleteDoc) {
                salts.insert(id.clone(), generate_random_nonce());
            }
        }
        Self::new_with_salts(parents, mutations, scopes, salts, hlc_ts, node_id)
    }

    /// Constructs a canonical unsliced [`EventBlock`] with caller-supplied `payload_salts`
    /// (useful for deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if salts, scopes, or encodings are invalid.
    pub fn new_with_salts(
        mut parents: Vec<Cid>,
        mutations: BTreeMap<Id, DocOp>,
        scopes: BTreeMap<Id, String>,
        payload_salts: BTreeMap<Id, [u8; 16]>,
        hlc_ts: Hlc,
        node_id: NodeId,
    ) -> Result<Self, CoreError> {
        parents.sort_unstable();
        parents.dedup();
        let doc_count = u32::try_from(mutations.len()).map_err(|_| {
            CoreError::InvalidEncoding(format!("doc_count {} exceeds u32::MAX", mutations.len()))
        })?;
        let mut block = Self {
            cid: Cid([0u8; 32]),
            parents,
            mutations,
            scopes,
            payload_salts,
            doc_count,
            merkle_proof: None,
            hlc_ts,
            node_id,
        };
        block.cid = block.compute_cid()?;
        Ok(block)
    }

    /// Constructs and verifies a sliced [`EventBlock`] from a subset of mutations, scopes, salts,
    /// and a compact [`DocsMerkleProof`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if invariants or the Merkle-rooted `Cid` fail verification.
    #[allow(clippy::too_many_arguments)]
    pub fn from_sliced(
        cid: Cid,
        parents: Vec<Cid>,
        mutations: BTreeMap<Id, DocOp>,
        scopes: BTreeMap<Id, String>,
        payload_salts: BTreeMap<Id, [u8; 16]>,
        doc_count: u32,
        merkle_proof: DocsMerkleProof,
        hlc_ts: Hlc,
        node_id: NodeId,
    ) -> Result<Self, CoreError> {
        let block = Self {
            cid,
            parents,
            mutations,
            scopes,
            payload_salts,
            doc_count,
            merkle_proof: Some(merkle_proof),
            hlc_ts,
            node_id,
        };
        block.verify()?;
        Ok(block)
    }

    /// Returns `true` if this block is a sliced subset of a larger multi-**Document** block.
    #[must_use]
    pub const fn is_sliced(&self) -> bool {
        self.merkle_proof.is_some()
    }

    /// Builds a plaintext [`EventBlockMeta`] (optionally populating `MapKeyOpMeta` digests when
    /// `cipher` is `Some`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if scopes, salts, `MapKeyOpMeta` hashes, or encodings are invalid.
    pub fn to_meta(&self, cipher: Option<&dyn PayloadCipher>) -> Result<EventBlockMeta, CoreError> {
        self.validate_aux_maps()?;
        let mut docs = Vec::with_capacity(self.mutations.len());
        for (id, op) in &self.mutations {
            let scope = self.scopes.get(id).cloned();
            let (commitment, map_ops) = if matches!(op, DocOp::DeleteDoc) {
                ([0u8; 32], None)
            } else {
                let salt = *self.payload_salts.get(id).ok_or_else(|| {
                    CoreError::InvalidEncoding(format!(
                        "missing payload_salt for non-DeleteDoc '{}:{}'",
                        id.collection(),
                        id.as_str()
                    ))
                })?;
                let doc_op_bytes = encode_doc_op_bytes(op)?;
                let commitment = compute_payload_commitment(salt, &doc_op_bytes);
                let map_ops = match (cipher, op) {
                    (Some(c), DocOp::Patch { maps, .. }) => {
                        let mut by_field = BTreeMap::new();
                        for (field_name, delta) in maps {
                            by_field.insert(
                                field_name.clone(),
                                build_map_key_op_metas(
                                    c,
                                    id.collection(),
                                    scope.as_deref(),
                                    id.as_str(),
                                    field_name,
                                    delta,
                                )?,
                            );
                        }
                        Some(by_field)
                    }
                    _ => None,
                };
                (commitment, map_ops)
            };
            let mut doc_meta = DocOpMeta::from_doc_op(id, scope, op, commitment)?;
            if let (Some(mut by_field), DocOpKindMeta::Patch(fields)) =
                (map_ops, &mut doc_meta.op_kind)
            {
                for field in fields.iter_mut() {
                    if let FieldOpMeta::MapDelta { name, ops, .. } = field
                        && let Some(key_ops) = by_field.remove(name)
                    {
                        *ops = key_ops;
                    }
                }
            }
            docs.push(doc_meta);
        }
        Ok(EventBlockMeta {
            cid: self.cid,
            hlc_ts: self.hlc_ts,
            node_id: self.node_id,
            parents: self.parents.clone(),
            doc_count: self.doc_count,
            docs,
        })
    }

    /// Produces a sliced [`EventBlock`] retaining only mutations matching `predicate` and
    /// attaching a compact [`DocsMerkleProof`] proving inclusion under the exact same global `Cid`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if this block is already sliced, no documents match, or encoding
    /// fails.
    pub fn slice(&self, predicate: impl Fn(&Id, Option<&str>) -> bool) -> Result<Self, CoreError> {
        if self.is_sliced() {
            return Err(CoreError::InvalidEncoding(
                "cannot re-slice an already sliced EventBlock".to_string(),
            ));
        }
        let meta = self.to_meta(None)?;
        let mut all_leaves = Vec::with_capacity(meta.docs.len());
        let mut selected_indices = Vec::new();
        let mut mutations = BTreeMap::new();
        let mut scopes = BTreeMap::new();
        let mut payload_salts = BTreeMap::new();

        for (idx, ((id, op), doc_meta)) in self.mutations.iter().zip(&meta.docs).enumerate() {
            all_leaves.push(doc_meta.compute_leaf_hash()?);
            let scope = self.scopes.get(id).map(String::as_str);
            if predicate(id, scope) {
                let idx_u32 = u32::try_from(idx).map_err(|_| {
                    CoreError::InvalidEncoding("doc index exceeds u32::MAX".to_string())
                })?;
                selected_indices.push(idx_u32);
                mutations.insert(id.clone(), op.clone());
                if let Some(s) = scope {
                    scopes.insert(id.clone(), s.to_owned());
                }
                if let Some(&salt) = self.payload_salts.get(id) {
                    payload_salts.insert(id.clone(), salt);
                }
            }
        }

        if selected_indices.len() == self.mutations.len() {
            return Ok(self.clone());
        }
        let proof = build_docs_merkle_proof(&all_leaves, &selected_indices)?;
        Self::from_sliced(
            self.cid,
            self.parents.clone(),
            mutations,
            scopes,
            payload_salts,
            self.doc_count,
            proof,
            self.hlc_ts,
            self.node_id,
        )
    }

    /// Splits this [`EventBlock`] into plaintext [`EventBlockMeta`] (with `MapKeyOpMeta` populated
    /// by `cipher`), a single fresh 16-byte `block_nonce`, and per-document encrypted ciphertexts
    /// (one entry per non-`DeleteDoc` item in `meta.docs`, in the same order).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if verification, encoding, or `cipher` operations fail.
    pub fn to_encrypted_parts(
        &self,
        cipher: &dyn PayloadCipher,
        block_nonce: [u8; 16],
    ) -> Result<(EventBlockMeta, Vec<Vec<u8>>), CoreError> {
        if self.is_sliced() {
            return Err(CoreError::InvalidEncoding(
                "cannot encrypt a sliced EventBlock".to_string(),
            ));
        }
        // TODO: Consolidate into a single pass reusing encoded `doc_op_bytes` and precomputed
        // `payload_commitment`s; `self.verify()`, `self.to_meta(Some(cipher))`, and the loop below
        // (`encode_doc_op_bytes` + `seal_doc_payload`) currently encode each `DocOp` and hash its
        // commitment 3x.
        self.verify()?;
        let meta = self.to_meta(Some(cipher))?;
        let mut ciphertexts = Vec::new();
        for (pos, ((id, op), doc_meta)) in self.mutations.iter().zip(&meta.docs).enumerate() {
            if matches!(op, DocOp::DeleteDoc) {
                continue;
            }
            let doc_index = self.original_doc_index(pos)?;
            let salt = *self.payload_salts.get(id).ok_or_else(|| {
                CoreError::InvalidEncoding(format!(
                    "missing payload_salt for non-DeleteDoc '{}:{}'",
                    id.collection(),
                    id.as_str()
                ))
            })?;
            let doc_op_bytes = encode_doc_op_bytes(op)?;
            let ctx = EncryptionContext {
                cid: self.cid,
                hlc_ts: self.hlc_ts,
                node_id: self.node_id,
                collection: &doc_meta.collection,
                doc_id: &doc_meta.doc_id,
                scope: doc_meta.scope.as_deref(),
                block_nonce,
                doc_index,
                domain_tag: DOMAIN_TAG_DOC,
            };
            ciphertexts.push(seal_doc_payload(
                cipher,
                &ctx,
                doc_meta,
                salt,
                &doc_op_bytes,
            )?);
        }
        Ok((meta, ciphertexts))
    }

    /// Reconstructs and cryptographically verifies a full or sliced [`EventBlock`] from
    /// plaintext metadata, optional [`DocsMerkleProof`], `block_nonce`, and per-document
    /// ciphertexts using `cipher`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if Merkle/`Cid` verification, AAD authentication, decryption,
    /// `payload_commitment`, or structural `DocOp` matching fails.
    pub fn from_encrypted_parts(
        meta: &EventBlockMeta,
        merkle_proof: Option<DocsMerkleProof>,
        block_nonce: [u8; 16],
        ciphertexts: &[Vec<u8>],
        cipher: &dyn PayloadCipher,
    ) -> Result<Self, CoreError> {
        match &merkle_proof {
            None => meta.verify_full()?,
            Some(proof) => meta.verify_sliced(proof)?,
        }
        let non_delete_count = meta
            .docs
            .iter()
            .filter(|d| !matches!(d.op_kind, DocOpKindMeta::DeleteDoc))
            .count();
        if ciphertexts.len() != non_delete_count {
            return Err(CoreError::InvalidEncoding(format!(
                "expected {non_delete_count} ciphertexts for EventBlockMeta, got {}",
                ciphertexts.len()
            )));
        }

        let mut mutations = BTreeMap::new();
        let mut scopes = BTreeMap::new();
        let mut payload_salts = BTreeMap::new();
        let mut ct_idx = 0usize;

        for (pos, doc_meta) in meta.docs.iter().enumerate() {
            let id = Id::raw(doc_meta.collection.clone(), doc_meta.doc_id.clone());
            if let Some(scope) = &doc_meta.scope {
                scopes.insert(id.clone(), scope.clone());
            }
            if matches!(doc_meta.op_kind, DocOpKindMeta::DeleteDoc) {
                mutations.insert(id, DocOp::DeleteDoc);
                continue;
            }
            let doc_index = match &merkle_proof {
                Some(proof) => proof.leaf_indices[pos],
                None => u32::try_from(pos).map_err(|_| {
                    CoreError::InvalidEncoding("doc index exceeds u32::MAX".to_string())
                })?,
            };
            let ctx = EncryptionContext {
                cid: meta.cid,
                hlc_ts: meta.hlc_ts,
                node_id: meta.node_id,
                collection: &doc_meta.collection,
                doc_id: &doc_meta.doc_id,
                scope: doc_meta.scope.as_deref(),
                block_nonce,
                doc_index,
                domain_tag: DOMAIN_TAG_DOC,
            };
            let (salt, op) = open_doc_payload(cipher, &ctx, doc_meta, &ciphertexts[ct_idx])?;
            ct_idx += 1;
            payload_salts.insert(id.clone(), salt);
            mutations.insert(id, op);
        }

        let block = Self {
            cid: meta.cid,
            parents: meta.parents.clone(),
            mutations,
            scopes,
            payload_salts,
            doc_count: meta.doc_count,
            merkle_proof,
            hlc_ts: meta.hlc_ts,
            node_id: meta.node_id,
        };
        // TODO: Remove this redundant `block.verify()`; `meta.verify_full()`/`verify_sliced()` and
        // `open_doc_payload()` already verified `meta.cid`, commitments, and structural `DocOp`
        // equivalence, so re-encoding every `DocOp` and re-hashing the Merkle tree wastes CPU.
        block.verify()?;
        Ok(block)
    }

    fn original_doc_index(&self, pos: usize) -> Result<u32, CoreError> {
        match &self.merkle_proof {
            Some(proof) => proof.leaf_indices.get(pos).copied().ok_or_else(|| {
                CoreError::InvalidEncoding(
                    "merkle_proof leaf_indices shorter than docs".to_string(),
                )
            }),
            None => u32::try_from(pos)
                .map_err(|_| CoreError::InvalidEncoding("doc index exceeds u32::MAX".to_string())),
        }
    }

    fn validate_aux_maps(&self) -> Result<(), CoreError> {
        for (id, scope) in &self.scopes {
            if scope.is_empty() {
                return Err(CoreError::InvalidEncoding(format!(
                    "scope for '{}:{}' cannot be empty",
                    id.collection(),
                    id.as_str()
                )));
            }
            if !self.mutations.contains_key(id) {
                return Err(CoreError::InvalidEncoding(format!(
                    "scope entry '{}:{}' has no matching mutation",
                    id.collection(),
                    id.as_str()
                )));
            }
        }
        for id in self.payload_salts.keys() {
            match self.mutations.get(id) {
                Some(DocOp::DeleteDoc) => {
                    return Err(CoreError::InvalidEncoding(format!(
                        "DeleteDoc '{}:{}' must not have a payload_salt",
                        id.collection(),
                        id.as_str()
                    )));
                }
                None => {
                    return Err(CoreError::InvalidEncoding(format!(
                        "payload_salt entry '{}:{}' has no matching mutation",
                        id.collection(),
                        id.as_str()
                    )));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Computes the key-independent canonical SHA-256 [`Cid`] over `(parents, hlc_ts, node_id,
    /// doc_count, docs_merkle_root)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if metadata or proof verification fails.
    pub fn compute_cid(&self) -> Result<Cid, CoreError> {
        let mut canonical_parents = self.parents.clone();
        canonical_parents.sort_unstable();
        canonical_parents.dedup();
        let meta = self.to_meta(None)?;
        let root = match &self.merkle_proof {
            None => {
                if meta.docs.len() != self.doc_count as usize {
                    return Err(CoreError::InvalidEncoding(format!(
                        "EventBlock doc_count {} disagrees with mutations.len() {}",
                        self.doc_count,
                        meta.docs.len()
                    )));
                }
                let mut leaves = Vec::with_capacity(meta.docs.len());
                for doc in &meta.docs {
                    leaves.push(doc.compute_leaf_hash()?);
                }
                compute_docs_merkle_root(&leaves)
            }
            Some(proof) => {
                if proof.leaf_indices.len() != meta.docs.len() {
                    return Err(CoreError::InvalidEncoding(format!(
                        "Merkle proof leaf_indices.len() {} disagrees with mutations.len() {}",
                        proof.leaf_indices.len(),
                        meta.docs.len()
                    )));
                }
                let mut included = Vec::with_capacity(meta.docs.len());
                for (&idx, doc) in proof.leaf_indices.iter().zip(&meta.docs) {
                    included.push((idx, doc.compute_leaf_hash()?));
                }
                verify_docs_merkle_proof(self.doc_count, &included, &proof.sibling_hashes)?
            }
        };
        EventBlockMeta::compute_cid_from_root(
            &canonical_parents,
            self.hlc_ts,
            self.node_id,
            self.doc_count,
            root,
        )
    }

    /// Verifies structural invariants (canonical sorted `parents`, valid scopes/salts, optional
    /// Merkle multiproof, and key-independent SHA-256 `cid`).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if any invariant or the SHA-256 CID is invalid.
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

    /// Encodes the block's mutations, scopes, salts, `doc_count`, and optional Merkle proof into
    /// canonical binary bytes for `_loam_history_log.ops_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any invariant fails or payload exceeds `u32::MAX`.
    pub fn encode_ops_blob(&self) -> Result<Vec<u8>, CoreError> {
        self.validate_aux_maps()?;
        encode_block_ops_blob(
            self.doc_count,
            &self.mutations,
            &self.scopes,
            &self.payload_salts,
            self.merkle_proof.as_ref(),
        )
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
        let (doc_count, mutations, scopes, payload_salts, merkle_proof) =
            decode_block_ops_blob(ops_blob)?;
        let block = Self {
            cid,
            parents,
            mutations,
            scopes,
            payload_salts,
            doc_count,
            merkle_proof,
            hlc_ts,
            node_id,
        };
        block.verify()?;
        Ok(block)
    }
}
