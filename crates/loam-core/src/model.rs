use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::clock::{Hlc, NodeId};
use crate::codec::{decode_mutations, decode_parents, encode_mutations, encode_parents};
use crate::error::CoreError;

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

/// Supported scalar field types on a Loam **Document** (projected to **Present Table** columns).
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
}

impl FieldType {
    /// Returns the canonical SQLite `STRICT` column type keyword for **Present Table** DDL.
    #[must_use]
    pub const fn sql_type_name(self) -> &'static str {
        match self {
            Self::Bool | Self::Integer => "INTEGER",
            Self::Real => "REAL",
            Self::Text => "TEXT",
            Self::Bytes => "BLOB",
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
            _ => false,
        }
    }
}

impl Eq for Value {}

/// Key-value address `(collection, id)` identifying a single **Document**.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DocKey {
    /// Target **Collection** name.
    pub collection: String,
    /// Target **Document** identifier.
    pub id: String,
}

impl DocKey {
    /// Constructs a new [`DocKey`].
    #[must_use]
    pub fn new(collection: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            collection: collection.into(),
            id: id.into(),
        }
    }
}

/// Coalesced mutation applied to one [`DocKey`] within an [`EventBlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocOp {
    /// Upsert of one or more field values on the target **Document**.
    Upsert(BTreeMap<String, Value>),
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
/// use loam_core::{DocKey, DocOp, EventBlock, Hlc, NodeId, Value};
///
/// let mut mutations = BTreeMap::new();
/// mutations.insert(
///     DocKey::new("users", "u1"),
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
    pub mutations: BTreeMap<DocKey, DocOp>,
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
        mutations: BTreeMap<DocKey, DocOp>,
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

    /// Computes the canonical SHA-256 [`Cid`] over `(parents, mutations, hlc_ts, node_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the block payload exceeds binary length limits.
    pub fn compute_cid(&self) -> Result<Cid, CoreError> {
        let mut canonical_parents = self.parents.clone();
        canonical_parents.sort_unstable();
        canonical_parents.dedup();

        let mut hasher = Sha256::new();
        hasher.update(b"loam:event:v1:");
        hasher.update(encode_parents(&canonical_parents)?);
        hasher.update(encode_mutations(&self.mutations)?);
        hasher.update(self.hlc_ts.to_bytes());
        hasher.update(self.node_id.0);
        let digest: [u8; 32] = hasher.finalize().into();
        Ok(Cid(digest))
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
    /// Returns [`CoreError::InvalidEncoding`] if `parents.len()` exceeds `u32::MAX`.
    pub fn encode_parents_blob(&self) -> Result<Vec<u8>, CoreError> {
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
