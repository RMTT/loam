//! Deterministic base-16 Merkle Search Tree (**MST**) over 42-byte `(hlc_ts, cid)` keys.
//!
//! Provides history-independent structural unicity (identical `root_hash` under arbitrary
//! insertion and deletion orders), compact binary node packing (`< 4096` bytes for typical
//! base-16 nodes), an $O(n)$ sorted right-spine bulk builder, and a bounded 512-node LRU cache
//! with pinned right-spine ancestors so monotonic appends require zero disk reads.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};

use crate::clock::Hlc;
use crate::codec::{BinaryReader, put_u32, put_u64};
use crate::error::CoreError;
use crate::model::Cid;
use crate::sync::{KeyInterval, ReconcileItem, SubtreeSummary};

/// Fixed binary length of an [`MstKey`]: 10-byte big-endian [`Hlc`] + 32-byte [`Cid`].
pub const MST_KEY_LEN: usize = 42;

/// Maximum number of non-pinned clean nodes kept in the [`Mst`] LRU cache.
pub const MAX_LRU_NODES: usize = 512;

/// Node-ID sentinel denoting an empty inter-key subtree in packed binary bytes and [`MstMeta`].
pub const EMPTY_CHILD_ID: MstNodeId = 0;

/// Binary encoding version for packed [`MstMeta`] blobs in `_loam_meta['mst_meta']`.
const MST_META_BLOB_VERSION: u8 = 1;

/// Canonical 32-byte SHA-256 root hash for an empty **MST**.
pub const EMPTY_ROOT_HASH: [u8; 32] = [0u8; 32];

/// Flag bit in packed `_mst_nodes.data` indicating a leaf node (child pointers omitted).
pub const FLAG_IS_LEAF: u16 = 0x0001;

/// SQLite-compatible 64-bit integer identifier for a persisted `_mst_nodes` page (`0` = empty).
pub type MstNodeId = u64;

/// 42-byte **MST** key ordered lexicographically by `(be_hlc_10b, cid)`.
///
/// # Examples
///
/// ```
/// use loam_core::mst::MstKey;
/// use loam_core::{Cid, Hlc};
///
/// let a = MstKey::new(Hlc::new(100, 0), Cid([1u8; 32]));
/// let b = MstKey::new(Hlc::new(100, 1), Cid([0u8; 32]));
/// assert!(a < b);
/// assert_eq!(a.as_bytes().len(), 42);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MstKey([u8; MST_KEY_LEN]);

impl MstKey {
    /// Constructs a 42-byte [`MstKey`] from `(hlc_ts, cid)`.
    #[must_use]
    pub fn new(hlc_ts: Hlc, cid: Cid) -> Self {
        let mut bytes = [0u8; MST_KEY_LEN];
        bytes[..10].copy_from_slice(&hlc_ts.to_bytes());
        bytes[10..].copy_from_slice(&cid.0);
        Self(bytes)
    }

    /// Wraps a raw 42-byte `[be_hlc_10b || cid_32b]` array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MST_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses a 42-byte slice into an [`MstKey`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `bytes.len() != 42`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoreError> {
        let arr: [u8; MST_KEY_LEN] = bytes.try_into().map_err(|_| {
            CoreError::InvalidEncoding(format!(
                "MstKey must be {MST_KEY_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(arr))
    }

    /// Returns the raw 42-byte big-endian key representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MST_KEY_LEN] {
        &self.0
    }

    /// Extracts the 10-byte [`Hlc`] timestamp component.
    #[must_use]
    pub fn hlc_ts(&self) -> Hlc {
        Hlc::from_bytes(self.0[..10].try_into().expect("10-byte slice"))
    }

    /// Extracts the 32-byte [`Cid`] component.
    #[must_use]
    pub fn cid(&self) -> Cid {
        Cid(self.0[10..].try_into().expect("32-byte slice"))
    }

    /// Computes the deterministic base-16 MST level $L(k)$: the count of leading zero 4-bit
    /// nibbles in `SHA-256(42-byte key)`.
    #[must_use]
    pub fn level(&self) -> u32 {
        let digest = Sha256::digest(self.0);
        let mut zeros = 0u32;
        for byte in digest {
            if byte == 0 {
                zeros += 2;
            } else {
                if byte >> 4 == 0 {
                    zeros += 1;
                }
                break;
            }
        }
        zeros
    }
}

impl fmt::Debug for MstKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MstKey({:?}, {:?})", self.hlc_ts(), self.cid())
    }
}

impl Serialize for MstKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for MstKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MstKeyVisitor;

        impl<'de> de::Visitor<'de> for MstKeyVisitor {
            type Value = MstKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{MST_KEY_LEN}-byte MstKey")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                MstKey::from_slice(v).map_err(de::Error::custom)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = [0u8; MST_KEY_LEN];
                for (idx, slot) in bytes.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::invalid_length(MST_KEY_LEN + 1, &self));
                }
                Ok(MstKey(bytes))
            }
        }

        deserializer.deserialize_bytes(MstKeyVisitor)
    }
}

/// Reference to a persisted [`MstNode`] carrying its local `id` alongside its canonical
/// SHA-256 `hash` and `subtree_count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MstNodeRef {
    /// Target `_mst_nodes.id` (non-zero).
    pub id: MstNodeId,
    /// Target node's 32-byte canonical SHA-256 hash.
    pub hash: [u8; 32],
    /// Total number of keys inside the referenced subtree.
    pub subtree_count: u64,
}

impl MstNodeRef {
    #[must_use]
    const fn summary(self) -> SubtreeSummary {
        SubtreeSummary {
            hash: self.hash,
            count: self.subtree_count,
        }
    }
}

/// Canonical base-16 **MST** node persisted in `_mst_nodes`.
///
/// # Examples
///
/// ```
/// use loam_core::mst::{MstKey, MstNode};
/// use loam_core::{Cid, Hlc};
///
/// let key = MstKey::new(Hlc::new(100, 0), Cid([1u8; 32]));
/// let node = MstNode::from_entries(key.level(), vec![key]);
/// let packed = node.pack().unwrap();
/// let unpacked = MstNode::unpack(node.level, node.hash, &packed).unwrap();
/// assert_eq!(unpacked, node);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MstNode {
    /// MST level of all keys in `entries`.
    pub level: u32,
    /// Total number of keys in this subtree (including `entries.len()`).
    pub subtree_count: u64,
    /// Canonical 32-byte SHA-256 digest (independent of local [`MstNodeId`] allocations).
    pub hash: [u8; 32],
    /// Strictly ascending 42-byte keys at `level`.
    pub entries: Vec<MstKey>,
    /// `entries.len() + 1` inter-key child pointers (`None` = `0`-sentinel empty subtree).
    pub children: Vec<Option<MstNodeRef>>,
}

impl MstNode {
    /// Constructs a canonical [`MstNode`] at `level` with no children (`children` are all `None`).
    #[must_use]
    pub fn from_entries(level: u32, entries: Vec<MstKey>) -> Self {
        let children = vec![None; entries.len() + 1];
        Self::from_parts(level, entries, children)
    }

    /// Constructs a canonical [`MstNode`], automatically computing `subtree_count` and `hash`.
    ///
    /// # Panics
    ///
    /// Panics if `children.len() != entries.len() + 1` or if total `subtree_count` overflows `u64`.
    #[must_use]
    pub fn from_parts(level: u32, entries: Vec<MstKey>, children: Vec<Option<MstNodeRef>>) -> Self {
        let (subtree_count, hash) = compute_node_summary(level, &entries, &children);
        Self {
            level,
            subtree_count,
            hash,
            entries,
            children,
        }
    }

    /// Recomputes `subtree_count` and `hash` after mutating `entries` or `children`.
    ///
    /// # Panics
    ///
    /// Panics if `self.children.len() != self.entries.len() + 1` or if total `subtree_count`
    /// overflows `u64`.
    pub fn recompute(&mut self) {
        let (subtree_count, hash) = compute_node_summary(self.level, &self.entries, &self.children);
        self.subtree_count = subtree_count;
        self.hash = hash;
    }

    /// Returns `true` if this node has no non-empty children.
    #[must_use]
    pub fn is_leaf(&self) -> bool {
        self.children.iter().all(Option::is_none)
    }

    /// Builds a [`MstNodeRef`] pointing to this node at `id`.
    #[must_use]
    const fn as_node_ref(&self, id: MstNodeId) -> MstNodeRef {
        MstNodeRef {
            id,
            hash: self.hash,
            subtree_count: self.subtree_count,
        }
    }

    /// Packs this node into compact binary bytes for `_mst_nodes.data`:
    /// `entry_count: u32 | flags: u16 | subtree_count: u64 | entries (42B * N) | children`.
    /// Only one bit of flags is used now actually, u16 is reserved for future usage.
    ///
    /// For leaf nodes (`FLAG_IS_LEAF`), child pointers are omitted. For non-leaf nodes, each of
    /// the `entry_count + 1` slots encodes either an 8-byte `0` sentinel or `(id: u64,
    /// hash: [u8; 32], subtree_count: u64)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `entries` is empty, exceeds `u32::MAX`, or
    /// `children.len() != entries.len() + 1`.
    pub fn pack(&self) -> Result<Vec<u8>, CoreError> {
        if self.entries.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "MST node cannot have zero entries".to_string(),
            ));
        }
        if self.children.len() != self.entries.len() + 1 {
            return Err(CoreError::InvalidEncoding(format!(
                "MST node children length {} != entries.len() + 1 ({})",
                self.children.len(),
                self.entries.len() + 1
            )));
        }
        let entry_count = u32::try_from(self.entries.len()).map_err(|_| {
            CoreError::InvalidEncoding(format!(
                "MST node entry_count {} exceeds u32::MAX",
                self.entries.len()
            ))
        })?;
        let is_leaf = self.is_leaf();
        let flags = if is_leaf { FLAG_IS_LEAF } else { 0 };
        let mut buf = Vec::with_capacity(14 + self.entries.len() * MST_KEY_LEN);
        put_u32(&mut buf, entry_count);
        buf.extend_from_slice(&flags.to_be_bytes());
        put_u64(&mut buf, self.subtree_count);
        for key in &self.entries {
            buf.extend_from_slice(key.as_bytes());
        }
        if !is_leaf {
            for child in &self.children {
                match child {
                    None => put_u64(&mut buf, EMPTY_CHILD_ID),
                    Some(c) => {
                        if c.id == EMPTY_CHILD_ID {
                            return Err(CoreError::InvalidEncoding(
                                "non-empty MST child cannot have id == EMPTY_CHILD_ID (0)"
                                    .to_string(),
                            ));
                        }
                        if c.subtree_count == 0 {
                            return Err(CoreError::InvalidEncoding(
                                "non-empty MST child cannot have subtree_count == 0".to_string(),
                            ));
                        }
                        put_u64(&mut buf, c.id);
                        buf.extend_from_slice(&c.hash);
                        put_u64(&mut buf, c.subtree_count);
                    }
                }
            }
        }
        Ok(buf)
    }

    /// Unpacks a packed `_mst_nodes.data` blob and verifies structural invariants and its canonical
    /// SHA-256 `expected_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if bytes are malformed, truncated, or violate
    /// canonical node invariants, or [`CoreError::CidMismatch`] if the recomputed hash disagrees
    /// with `expected_hash`.
    pub fn unpack(level: u32, expected_hash: [u8; 32], bytes: &[u8]) -> Result<Self, CoreError> {
        let mut reader = BinaryReader::new(bytes);
        let entry_count = usize::try_from(reader.read_u32()?).map_err(|_| {
            CoreError::InvalidEncoding("MST node entry_count exceeds usize::MAX".to_string())
        })?;
        if entry_count == 0 {
            return Err(CoreError::InvalidEncoding(
                "MST node cannot have entry_count == 0".to_string(),
            ));
        }
        let flags = u16::from_be_bytes(reader.read_array::<2>()?);
        if (flags & !FLAG_IS_LEAF) != 0 {
            return Err(CoreError::InvalidEncoding(format!(
                "unknown MST node flags: {flags:#06x}"
            )));
        }
        let subtree_count = reader.read_u64()?;
        if entry_count
            .checked_mul(MST_KEY_LEN)
            .is_none_or(|needed| needed > reader.remaining())
        {
            return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
        }

        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let key = MstKey::from_bytes(reader.read_array::<MST_KEY_LEN>()?);
            if key.level() != level {
                return Err(CoreError::InvalidEncoding(format!(
                    "MST key level {} does not match node level {level}",
                    key.level()
                )));
            }
            if entries.last().is_some_and(|&prev| key <= prev) {
                return Err(CoreError::InvalidEncoding(
                    "MST node entries must be strictly ascending".to_string(),
                ));
            }
            entries.push(key);
        }

        let is_leaf = (flags & FLAG_IS_LEAF) != 0;
        let mut children = Vec::with_capacity(entry_count + 1);
        if is_leaf {
            children.resize(entry_count + 1, None);
        } else {
            for _ in 0..=entry_count {
                let id = reader.read_u64()?;
                if id == EMPTY_CHILD_ID {
                    children.push(None);
                } else {
                    let hash = reader.read_array::<32>()?;
                    let count = reader.read_u64()?;
                    if count == 0 {
                        return Err(CoreError::InvalidEncoding(
                            "non-empty MST child cannot have subtree_count == 0".to_string(),
                        ));
                    }
                    children.push(Some(MstNodeRef {
                        id,
                        hash,
                        subtree_count: count,
                    }));
                }
            }
            if children.iter().all(Option::is_none) {
                return Err(CoreError::InvalidEncoding(
                    "non-leaf MST node has no non-empty children".to_string(),
                ));
            }
        }

        if !reader.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "trailing bytes in _mst_nodes.data".to_string(),
            ));
        }

        let expected_subtree_count = checked_subtree_count(entries.len(), &children)?;
        if subtree_count != expected_subtree_count {
            return Err(CoreError::InvalidEncoding(format!(
                "MST node subtree_count {subtree_count} != computed {expected_subtree_count}"
            )));
        }

        let computed = compute_node_hash(level, subtree_count, &entries, &children);
        if computed != expected_hash {
            return Err(CoreError::CidMismatch);
        }

        Ok(Self {
            level,
            subtree_count,
            hash: computed,
            entries,
            children,
        })
    }
}

fn compute_node_summary(
    level: u32,
    entries: &[MstKey],
    children: &[Option<MstNodeRef>],
) -> (u64, [u8; 32]) {
    assert_eq!(
        children.len(),
        entries.len() + 1,
        "MST node children length must equal entries.len() + 1"
    );
    let subtree_count =
        checked_subtree_count(entries.len(), children).expect("MST node subtree_count overflowed");
    let hash = compute_node_hash(level, subtree_count, entries, children);
    (subtree_count, hash)
}

fn checked_subtree_count(
    entry_len: usize,
    children: &[Option<MstNodeRef>],
) -> Result<u64, CoreError> {
    let mut total = u64::try_from(entry_len)
        .map_err(|_| CoreError::InvalidEncoding("entry_len overflows u64".to_string()))?;
    for child in children.iter().flatten() {
        total = total.checked_add(child.subtree_count).ok_or_else(|| {
            CoreError::InvalidEncoding("MST node subtree_count overflowed u64".to_string())
        })?;
    }
    Ok(total)
}

fn compute_node_hash(
    level: u32,
    subtree_count: u64,
    entries: &[MstKey],
    children: &[Option<MstNodeRef>],
) -> [u8; 32] {
    compute_node_hash_with(level, subtree_count, entries, |idx| {
        children[idx].map(|c| c.hash)
    })
}

fn compute_node_summary_from_parts(
    level: u32,
    entries: &[MstKey],
    children: &[Option<SubtreeSummary>],
) -> Result<SubtreeSummary, CoreError> {
    if children.len() != entries.len() + 1 {
        return Err(CoreError::InvalidEncoding(format!(
            "MST node children length {} != entries.len() + 1 ({})",
            children.len(),
            entries.len() + 1
        )));
    }
    let mut total = u64::try_from(entries.len())
        .map_err(|_| CoreError::InvalidEncoding("entry_len overflows u64".to_string()))?;
    for child in children.iter().flatten() {
        total = total.checked_add(child.count).ok_or_else(|| {
            CoreError::InvalidEncoding("MST interval subtree_count overflowed u64".to_string())
        })?;
    }
    let hash = compute_node_hash_with(level, total, entries, |idx| children[idx].map(|c| c.hash));
    Ok(SubtreeSummary { hash, count: total })
}

fn compute_node_hash_with(
    level: u32,
    subtree_count: u64,
    entries: &[MstKey],
    child_hash: impl Fn(usize) -> Option<[u8; 32]>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"loam:mst:node:v1:");
    hasher.update(level.to_be_bytes());
    hasher.update(subtree_count.to_be_bytes());
    hasher.update(
        u32::try_from(entries.len())
            .expect("MST node entry count fits in u32")
            .to_be_bytes(),
    );

    let hash_child = |h: &mut Sha256, child: Option<[u8; 32]>| match child {
        None => h.update([0u8]),
        Some(digest) => {
            h.update([1u8]);
            h.update(digest);
        }
    };

    for (idx, key) in entries.iter().enumerate() {
        hash_child(&mut hasher, child_hash(idx));
        hasher.update(key.as_bytes());
    }
    hash_child(&mut hasher, child_hash(entries.len()));
    hasher.finalize().into()
}

fn bounds_within(node_bounds: KeyInterval, target: KeyInterval) -> bool {
    let lower_ok = match (target.lower, node_bounds.lower) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(t), Some(n)) => t <= n,
    };
    let upper_ok = match (target.upper, node_bounds.upper) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(t), Some(n)) => n <= t,
    };
    lower_ok && upper_ok
}

fn partition_interval(entries: &[MstKey], interval: KeyInterval) -> (usize, usize) {
    let start = interval
        .lower
        .map_or(0, |lo| entries.partition_point(|&e| e <= lo));
    let end = interval
        .upper
        .map_or(entries.len(), |hi| entries.partition_point(|&e| e < hi));
    (start, end)
}

fn child_bounds(entries: &[MstKey], node_bounds: KeyInterval, idx: usize) -> KeyInterval {
    KeyInterval {
        lower: idx.checked_sub(1).map(|i| entries[i]).or(node_bounds.lower),
        upper: entries.get(idx).copied().or(node_bounds.upper),
    }
}

/// Backing page loader for [`Mst`] (implemented by SQLite `_mst_nodes` or in-memory tests).
pub trait MstStore {
    /// Loads the packed node identified by `id`, or `Ok(None)` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if reading or decoding the backing node fails.
    fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError>;
}

/// Persisted **MST** header metadata stored as a packed binary blob in `_loam_meta['mst_meta']`.
///
/// # Examples
///
/// ```
/// use loam_core::Hlc;
/// use loam_core::mst::MstMeta;
///
/// let meta = MstMeta {
///     root_id: 3,
///     root_hash: [7u8; 32],
///     entry_count: 12,
///     max_hlc: Some(Hlc::new(1_700_000_000_000, 1)),
///     next_id: 4,
/// };
/// assert_eq!(MstMeta::from_bytes(&meta.to_bytes()).unwrap(), meta);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MstMeta {
    /// Current root `_mst_nodes.id` (`0` when empty).
    pub root_id: MstNodeId,
    /// Current 32-byte canonical SHA-256 root hash (`EMPTY_ROOT_HASH` when empty).
    pub root_hash: [u8; 32],
    /// Current total entry count.
    pub entry_count: u64,
    /// Current maximum [`Hlc`] across all keys (`None` when empty).
    pub max_hlc: Option<Hlc>,
    /// Next unallocated `_mst_nodes.id`.
    pub next_id: MstNodeId,
}

impl Default for MstMeta {
    fn default() -> Self {
        Self {
            root_id: EMPTY_CHILD_ID,
            root_hash: EMPTY_ROOT_HASH,
            entry_count: 0,
            max_hlc: None,
            next_id: 1,
        }
    }
}

impl MstMeta {
    /// Serializes this [`MstMeta`] into a compact deterministic binary blob for
    /// `_loam_meta['mst_meta']`:
    /// `version: u8 | root_id: u64 | root_hash: [u8; 32] | entry_count: u64 | next_id: u64 | has_max_hlc: u8 [| max_hlc: [u8; 10]]`.
    #[must_use]
    pub fn to_bytes(self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(if self.max_hlc.is_some() { 68 } else { 58 });
        buf.push(MST_META_BLOB_VERSION);
        put_u64(&mut buf, self.root_id);
        buf.extend_from_slice(&self.root_hash);
        put_u64(&mut buf, self.entry_count);
        put_u64(&mut buf, self.next_id);
        match self.max_hlc {
            None => buf.push(0),
            Some(hlc) => {
                buf.push(1);
                buf.extend_from_slice(&hlc.to_bytes());
            }
        }
        buf
    }

    /// Deserializes an [`MstMeta`] from packed `_loam_meta['mst_meta']` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the version, tag, length, or trailing bytes are
    /// invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut reader = BinaryReader::new(bytes);
        let version = reader.read_u8()?;
        if version != MST_META_BLOB_VERSION {
            return Err(CoreError::InvalidEncoding(format!(
                "unsupported mst_meta version {version}"
            )));
        }
        let root_id = reader.read_u64()?;
        let root_hash = reader.read_array::<32>()?;
        let entry_count = reader.read_u64()?;
        let next_id = reader.read_u64()?;
        let max_hlc = match reader.read_u8()? {
            0 => None,
            1 => Some(Hlc::from_bytes(reader.read_array::<10>()?)),
            other => {
                return Err(CoreError::InvalidEncoding(format!(
                    "invalid mst_meta max_hlc tag {other}"
                )));
            }
        };
        if !reader.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "trailing bytes in mst_meta blob".to_string(),
            ));
        }
        Ok(Self {
            root_id,
            root_hash,
            entry_count,
            max_hlc,
            next_id,
        })
    }
}

/// Dirty node delta emitted by [`Mst::flush_dirty`] or [`Mst::rebuild_sorted`] for atomic
/// persistence into `_mst_nodes` and `_loam_meta['mst_meta']`.
#[derive(Debug, Clone, Default)]
pub struct MstFlushDelta {
    /// Nodes to `INSERT OR REPLACE` into `_mst_nodes`.
    pub dirty_nodes: BTreeMap<MstNodeId, MstNode>,
    /// Orphaned `_mst_nodes.id` values to `DELETE` from `_mst_nodes`.
    pub deleted_nodes: BTreeSet<MstNodeId>,
    /// Whether this delta replaces all existing `_mst_nodes` rows (from `rebuild_sorted`).
    pub full_replace: bool,
    /// Updated **MST** header metadata for `_loam_meta['mst_meta']`.
    pub meta: MstMeta,
}

/// A single row returned by [`Mst::range_with_node_meta`], carrying both the
/// 42-byte [`MstKey`] and metadata of the **MST** node that stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MstRangeEntry {
    /// The 42-byte `(hlc_ts, cid)` key.
    pub key: MstKey,
    /// Level of the node storing `key` (`0` = lowest level; higher levels may also be leaves).
    pub level: u32,
    /// SHA-256 hash of the node storing `key`.
    pub node_hash: [u8; 32],
    /// Total entries in the subtree rooted at the node storing `key`.
    pub subtree_count: u64,
}

/// Bounded 512-node LRU cache + pinned right-spine ancestors + uncommitted dirty/deleted staging.
#[derive(Debug, Clone, Default)]
struct NodeCache {
    dirty: BTreeMap<MstNodeId, MstNode>,
    created_in_tx: BTreeSet<MstNodeId>,
    deleted: BTreeSet<MstNodeId>,
    pinned_right_spine: HashMap<MstNodeId, MstNode>,
    lru: HashMap<MstNodeId, (u64, MstNode)>,
    lru_order: BTreeMap<u64, MstNodeId>,
    lru_clock: u64,
}

enum CacheUndo {
    Alloc(MstNodeId),
    WriteDirty {
        id: MstNodeId,
        prev_dirty: Option<MstNode>,
        was_deleted: bool,
    },
    Free {
        id: MstNodeId,
        prev_dirty: Option<MstNode>,
        prev_pinned: Option<MstNode>,
        was_created_in_tx: bool,
        was_deleted: bool,
    },
}

impl NodeCache {
    fn alloc_with_undo(
        &mut self,
        next_id: &mut MstNodeId,
        node: MstNode,
        undo: &mut Vec<CacheUndo>,
    ) -> Result<MstNodeRef, CoreError> {
        let id = *next_id;
        if id == EMPTY_CHILD_ID {
            return Err(CoreError::InvalidEncoding(
                "MST next_id cannot be EMPTY_CHILD_ID (0)".to_string(),
            ));
        }
        let incremented = id.checked_add(1).ok_or_else(|| {
            CoreError::InvalidEncoding("MST node ID space exhausted (u64::MAX)".to_string())
        })?;
        *next_id = incremented;
        let child_ref = node.as_node_ref(id);
        self.dirty.insert(id, node);
        self.created_in_tx.insert(id);
        undo.push(CacheUndo::Alloc(id));
        Ok(child_ref)
    }

    fn write_dirty_with_undo(
        &mut self,
        id: MstNodeId,
        node: MstNode,
        undo: &mut Vec<CacheUndo>,
    ) -> MstNodeRef {
        let child_ref = node.as_node_ref(id);
        let was_deleted = self.deleted.remove(&id);
        let prev_dirty = self.dirty.insert(id, node);
        undo.push(CacheUndo::WriteDirty {
            id,
            prev_dirty,
            was_deleted,
        });
        child_ref
    }

    fn free_with_undo(&mut self, id: MstNodeId, undo: &mut Vec<CacheUndo>) {
        let prev_dirty = self.dirty.remove(&id);
        let prev_pinned = self.pinned_right_spine.remove(&id);
        self.remove_lru(id);
        let was_created_in_tx = self.created_in_tx.remove(&id);
        let was_deleted = if was_created_in_tx {
            false
        } else {
            !self.deleted.insert(id)
        };
        undo.push(CacheUndo::Free {
            id,
            prev_dirty,
            prev_pinned,
            was_created_in_tx,
            was_deleted,
        });
    }

    fn rollback_undo(&mut self, mut undo: Vec<CacheUndo>) {
        while let Some(entry) = undo.pop() {
            match entry {
                CacheUndo::Alloc(id) => {
                    self.dirty.remove(&id);
                    self.created_in_tx.remove(&id);
                }
                CacheUndo::WriteDirty {
                    id,
                    prev_dirty,
                    was_deleted,
                } => {
                    if let Some(prev) = prev_dirty {
                        self.dirty.insert(id, prev);
                    } else {
                        self.dirty.remove(&id);
                    }
                    if was_deleted {
                        self.deleted.insert(id);
                    }
                }
                CacheUndo::Free {
                    id,
                    prev_dirty,
                    prev_pinned,
                    was_created_in_tx,
                    was_deleted,
                } => {
                    if let Some(prev) = prev_dirty {
                        self.dirty.insert(id, prev);
                    }
                    if let Some(prev) = prev_pinned {
                        self.pinned_right_spine.insert(id, prev);
                    }
                    if was_created_in_tx {
                        self.created_in_tx.insert(id);
                    }
                    if !was_deleted {
                        self.deleted.remove(&id);
                    }
                }
            }
        }
    }

    fn get_verified<S: MstStore>(
        &mut self,
        store: &mut S,
        expected: MstNodeRef,
        parent_level: Option<u32>,
    ) -> Result<MstNode, CoreError> {
        if expected.id == EMPTY_CHILD_ID {
            return Err(CoreError::InvalidEncoding(
                "cannot load MST node with EMPTY_CHILD_ID (0)".to_string(),
            ));
        }
        let node = if let Some(node) = self.dirty.get(&expected.id) {
            node.clone()
        } else if let Some(node) = self.pinned_right_spine.get(&expected.id) {
            node.clone()
        } else if let Some((old_tick, node)) = self.lru.remove(&expected.id) {
            self.lru_order.remove(&old_tick);
            self.lru_clock += 1;
            let tick = self.lru_clock;
            self.lru.insert(expected.id, (tick, node.clone()));
            self.lru_order.insert(tick, expected.id);
            node
        } else {
            let loaded = store.load_node(expected.id)?.ok_or_else(|| {
                CoreError::InvalidEncoding(format!(
                    "missing MST node {} in backing store",
                    expected.id
                ))
            })?;
            self.insert_lru(expected.id, loaded.clone());
            loaded
        };

        if node.hash != expected.hash {
            return Err(CoreError::CidMismatch);
        }
        if node.subtree_count != expected.subtree_count {
            return Err(CoreError::InvalidEncoding(format!(
                "node {} subtree_count {} disagrees with parent {}",
                expected.id, node.subtree_count, expected.subtree_count
            )));
        }
        if let Some(pl) = parent_level
            && node.level >= pl
        {
            return Err(CoreError::InvalidEncoding(format!(
                "MST node {} level {} is not strictly below parent level {pl}",
                expected.id, node.level
            )));
        }
        if node.entries.is_empty() || node.children.len() != node.entries.len() + 1 {
            return Err(CoreError::InvalidEncoding(format!(
                "MST node {} has invalid entries/children arity ({}/{})",
                expected.id,
                node.entries.len(),
                node.children.len()
            )));
        }
        Ok(node)
    }

    fn insert_lru(&mut self, id: MstNodeId, node: MstNode) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.pinned_right_spine.entry(id)
        {
            entry.insert(node);
            return;
        }
        self.remove_lru(id);
        self.lru_clock += 1;
        let tick = self.lru_clock;
        self.lru.insert(id, (tick, node));
        self.lru_order.insert(tick, id);
        while self.lru.len() > MAX_LRU_NODES {
            let Some((&oldest_tick, &evict_id)) = self.lru_order.iter().next() else {
                break;
            };
            self.lru_order.remove(&oldest_tick);
            self.lru.remove(&evict_id);
        }
    }

    fn remove_lru(&mut self, id: MstNodeId) {
        if let Some((old_tick, _)) = self.lru.remove(&id) {
            self.lru_order.remove(&old_tick);
        }
    }

    /// Refreshes the pinned right spine starting from `root`, validating every hop's hash,
    /// `subtree_count`, and strict level descent against its parent `MstNodeRef`, and returning the
    /// rightmost leaf's max `Hlc`.
    fn refresh_right_spine<S: MstStore>(
        &mut self,
        store: &mut S,
        root: Option<MstNodeRef>,
    ) -> Result<Option<Hlc>, CoreError> {
        let mut new_spine = HashMap::new();
        let mut cur = root;
        let mut parent_level: Option<u32> = None;
        let mut hops = 0usize;
        let mut rightmost_hlc = None;

        while let Some(expected) = cur {
            hops += 1;
            if hops > 65 {
                return Err(CoreError::InvalidEncoding(
                    "MST right spine exceeded maximum depth (65)".to_string(),
                ));
            }
            let node = self.get_verified(store, expected, parent_level)?;
            parent_level = Some(node.level);
            let next = node.children.last().copied().flatten();
            if next.is_none() {
                rightmost_hlc = node.entries.last().map(MstKey::hlc_ts);
            }
            new_spine.insert(expected.id, node);
            cur = next;
        }

        let old_spine = std::mem::replace(&mut self.pinned_right_spine, new_spine);
        for (id, node) in old_spine {
            if !self.pinned_right_spine.contains_key(&id)
                && !self.deleted.contains(&id)
                && !self.dirty.contains_key(&id)
            {
                self.insert_lru(id, node);
            }
        }
        let spine_ids: Vec<MstNodeId> = self.pinned_right_spine.keys().copied().collect();
        for id in spine_ids {
            self.remove_lru(id);
        }
        Ok(rightmost_hlc)
    }

    fn reset_with_right_spine(&mut self, right_spine: HashMap<MstNodeId, MstNode>) {
        *self = Self::default();
        self.pinned_right_spine = right_spine;
    }

    fn flush_dirty(&mut self, meta: MstMeta) -> MstFlushDelta {
        let dirty_nodes = std::mem::take(&mut self.dirty);
        let deleted_nodes = std::mem::take(&mut self.deleted);
        self.created_in_tx.clear();

        for (&id, node) in &dirty_nodes {
            self.insert_lru(id, node.clone());
        }
        for &id in &deleted_nodes {
            self.pinned_right_spine.remove(&id);
            self.remove_lru(id);
        }

        MstFlushDelta {
            dirty_nodes,
            deleted_nodes,
            full_replace: false,
            meta,
        }
    }
}

/// Pure base-16 **MST** engine with a 512-node LRU cache and pinned right-spine ancestors.
///
/// # Examples
///
/// ```
/// use loam_core::mst::{MstKey, MstNode, MstNodeId, MstStore, Mst};
/// use loam_core::{Cid, CoreError, Hlc};
///
/// struct NoopStore;
/// impl MstStore for NoopStore {
///     fn load_node(&mut self, _id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
///         Ok(None)
///     }
/// }
///
/// let mut mst = Mst::new();
/// let mut store = NoopStore;
/// mst.insert(&mut store, MstKey::new(Hlc::new(10, 0), Cid([1u8; 32]))).unwrap();
/// assert_eq!(mst.entry_count(), 1);
/// ```
#[derive(Debug, Clone, Default)]
pub struct Mst {
    meta: MstMeta,
    cache: NodeCache,
}

impl Mst {
    /// Creates an empty [`Mst`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rehydrates a [`Mst`] header from persisted [`MstMeta`], verifies root and right-spine
    /// consistency against `store`, and pins its right spine.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the persisted metadata is inconsistent with the root or right
    /// spine, or if loading nodes from `store` fails.
    pub fn from_persisted<S: MstStore>(store: &mut S, meta: MstMeta) -> Result<Self, CoreError> {
        if meta.next_id == EMPTY_CHILD_ID {
            return Err(CoreError::InvalidEncoding(
                "mst_meta.next_id cannot be 0".to_string(),
            ));
        }
        if meta.root_id == EMPTY_CHILD_ID {
            if meta.entry_count != 0 || meta.root_hash != EMPTY_ROOT_HASH || meta.max_hlc.is_some()
            {
                return Err(CoreError::InvalidEncoding(
                    "empty mst_meta root_id conflicts with non-empty metadata".to_string(),
                ));
            }
        } else if meta.entry_count == 0 {
            return Err(CoreError::InvalidEncoding(
                "non-zero mst_meta root_id conflicts with zero entry_count".to_string(),
            ));
        }

        let mut mst = Self {
            meta,
            cache: NodeCache::default(),
        };
        let rightmost_hlc = mst.cache.refresh_right_spine(store, mst.root_ref())?;
        if rightmost_hlc != meta.max_hlc {
            return Err(CoreError::InvalidEncoding(
                "rightmost MST key Hlc disagrees with mst_meta.max_hlc".to_string(),
            ));
        }
        if meta.root_id != EMPTY_CHILD_ID {
            let max_observed_id = mst
                .cache
                .pinned_right_spine
                .keys()
                .copied()
                .max()
                .unwrap_or(meta.root_id)
                .max(meta.root_id);
            if meta.next_id <= max_observed_id {
                return Err(CoreError::InvalidEncoding(format!(
                    "mst_meta.next_id {} must exceed observed node id {max_observed_id}",
                    meta.next_id
                )));
            }
        }
        Ok(mst)
    }

    /// Returns the persisted header [`MstMeta`] snapshot for this **MST**.
    #[must_use]
    pub const fn meta(&self) -> MstMeta {
        self.meta
    }

    /// Returns the root `_mst_nodes.id` (`0` when empty).
    #[must_use]
    pub const fn root_id(&self) -> MstNodeId {
        self.meta.root_id
    }

    /// Returns the canonical 32-byte `sync_root_hash` (`EMPTY_ROOT_HASH` when empty).
    #[must_use]
    pub const fn root_hash(&self) -> [u8; 32] {
        self.meta.root_hash
    }

    /// Returns the total number of indexed `(hlc_ts, cid)` keys.
    #[must_use]
    pub const fn entry_count(&self) -> u64 {
        self.meta.entry_count
    }

    /// Returns the maximum [`Hlc`] currently in the tree, if non-empty.
    #[must_use]
    pub const fn max_hlc(&self) -> Option<Hlc> {
        self.meta.max_hlc
    }

    /// Returns the next unallocated `_mst_nodes.id`.
    #[must_use]
    pub const fn next_id(&self) -> MstNodeId {
        self.meta.next_id
    }

    /// Returns the number of clean non-pinned nodes currently held in the LRU cache (`<= 512`).
    #[must_use]
    pub fn lru_len(&self) -> usize {
        self.cache.lru.len()
    }

    /// Returns the number of ancestor nodes currently pinned on the right spine.
    #[must_use]
    pub fn pinned_right_spine_len(&self) -> usize {
        self.cache.pinned_right_spine.len()
    }

    const fn root_ref(&self) -> Option<MstNodeRef> {
        if self.meta.root_id == EMPTY_CHILD_ID {
            None
        } else {
            Some(MstNodeRef {
                id: self.meta.root_id,
                hash: self.meta.root_hash,
                subtree_count: self.meta.entry_count,
            })
        }
    }

    /// Inserts `key` into the **MST**, staging dirty node updates in memory.
    ///
    /// Returns `Ok(true)` if inserted, or `Ok(false)` if `key` was already present.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if loading a required backing node fails.
    pub fn insert<S: MstStore>(&mut self, store: &mut S, key: MstKey) -> Result<bool, CoreError> {
        let saved_meta = self.meta;
        let mut undo = Vec::new();
        let res = (|| -> Result<bool, CoreError> {
            let (new_root, inserted) =
                self.insert_into(store, self.root_ref(), None, key, &mut undo)?;
            if !inserted {
                return Ok(false);
            }
            let root = new_root.expect("non-empty root after insert");
            let max_hlc = self.cache.refresh_right_spine(store, Some(root))?;
            self.meta.root_id = root.id;
            self.meta.root_hash = root.hash;
            self.meta.entry_count = root.subtree_count;
            self.meta.max_hlc = max_hlc;
            Ok(true)
        })();
        if res.is_err() {
            self.meta = saved_meta;
            self.cache.rollback_undo(undo);
        }
        res
    }

    /// Deletes `key` from the **MST**, staging dirty/freed node updates in memory.
    ///
    /// Returns `Ok(true)` if removed, or `Ok(false)` if `key` was absent.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if loading a required backing node fails.
    pub fn delete<S: MstStore>(&mut self, store: &mut S, key: MstKey) -> Result<bool, CoreError> {
        let saved_meta = self.meta;
        let mut undo = Vec::new();
        let res = (|| -> Result<bool, CoreError> {
            let (new_root, deleted) =
                self.delete_from(store, self.root_ref(), None, key, &mut undo)?;
            if !deleted {
                return Ok(false);
            }
            match new_root {
                None => {
                    self.meta.root_id = EMPTY_CHILD_ID;
                    self.meta.root_hash = EMPTY_ROOT_HASH;
                    self.meta.entry_count = 0;
                    self.meta.max_hlc = None;
                    self.cache.pinned_right_spine.clear();
                }
                Some(root) => {
                    let max_hlc = self.cache.refresh_right_spine(store, Some(root))?;
                    self.meta.root_id = root.id;
                    self.meta.root_hash = root.hash;
                    self.meta.entry_count = root.subtree_count;
                    self.meta.max_hlc = max_hlc;
                }
            }
            Ok(true)
        })();
        if res.is_err() {
            self.meta = saved_meta;
            self.cache.rollback_undo(undo);
        }
        res
    }

    /// Returns the full **MST** root [`SubtreeSummary`] (`hash` + `count`) with zero disk reads.
    #[must_use]
    pub const fn root_summary(&self) -> SubtreeSummary {
        SubtreeSummary {
            hash: self.meta.root_hash,
            count: self.meta.entry_count,
        }
    }

    /// Returns the root [`ReconcileItem`] (Level-1 child summaries for an internal root, or
    /// [`ReconcileItem::Keys`] for a leaf root) without reading any descendant nodes.
    ///
    /// Returns `Ok(None)` when the **MST** is empty.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if loading the root node from `store` fails when uncached.
    pub fn root_split<S: MstStore>(
        &mut self,
        store: &mut S,
    ) -> Result<Option<ReconcileItem>, CoreError> {
        let Some(root_ref) = self.root_ref() else {
            return Ok(None);
        };
        let root = self.cache.get_verified(store, root_ref, None)?;
        if root.is_leaf() {
            Ok(Some(ReconcileItem::Keys {
                interval: KeyInterval::ALL,
                keys: root.entries,
            }))
        } else {
            let children = root
                .children
                .into_iter()
                .map(|c| c.map(MstNodeRef::summary))
                .collect();
            Ok(Some(ReconcileItem::Split {
                interval: KeyInterval::ALL,
                entries: root.entries,
                children,
            }))
        }
    }

    /// Computes the canonical [`SubtreeSummary`] for all keys strictly inside `interval`,
    /// short-circuiting via inline parent descriptors whenever an entire subtree lies within
    /// `interval`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `interval` is invalid (`lower >= upper`) or loading an overlapping
    /// boundary node fails.
    pub fn interval_summary<S: MstStore>(
        &mut self,
        store: &mut S,
        interval: KeyInterval,
    ) -> Result<SubtreeSummary, CoreError> {
        interval.validate()?;
        Ok(self
            .interval_summary_in(store, self.root_ref(), None, KeyInterval::ALL, interval)?
            .unwrap_or(SubtreeSummary::EMPTY))
    }

    /// Returns the canonical root [`ReconcileItem`] for keys strictly inside `interval`
    /// (`Split` with boundary entries and child summaries, or `Keys` when no non-empty child
    /// subtrees remain inside `interval`), or `Ok(None)` when `interval` contains no keys.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `interval` is invalid (`lower >= upper`) or loading an overlapping
    /// node fails.
    pub fn interval_split<S: MstStore>(
        &mut self,
        store: &mut S,
        interval: KeyInterval,
    ) -> Result<Option<ReconcileItem>, CoreError> {
        interval.validate()?;
        self.interval_split_in(store, self.root_ref(), None, KeyInterval::ALL, interval)
    }

    /// Returns all keys strictly inside `interval` (`(lower, upper)`) in ascending order.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `interval` is invalid (`lower >= upper`) or loading an overlapping
    /// node fails.
    pub fn open_range_keys<S: MstStore>(
        &mut self,
        store: &mut S,
        interval: KeyInterval,
    ) -> Result<Vec<MstKey>, CoreError> {
        interval.validate()?;
        let mut out = Vec::new();
        self.collect_open_range_keys(store, self.root_ref(), None, interval, &mut out)?;
        Ok(out)
    }

    /// Returns all keys in `[lower, upper]` (inclusive bounds when `Some`) in ascending order.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if loading a backing node fails.
    pub fn range<S: MstStore>(
        &mut self,
        store: &mut S,
        lower: Option<MstKey>,
        upper: Option<MstKey>,
    ) -> Result<Vec<MstKey>, CoreError> {
        Ok(self
            .range_with_node_meta(store, lower, upper)?
            .into_iter()
            .map(|e| e.key)
            .collect())
    }

    /// Returns [`MstRangeEntry`] rows for keys in `[lower, upper]` in ascending key order.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if loading a backing node fails.
    pub fn range_with_node_meta<S: MstStore>(
        &mut self,
        store: &mut S,
        lower: Option<MstKey>,
        upper: Option<MstKey>,
    ) -> Result<Vec<MstRangeEntry>, CoreError> {
        if let (Some(lo), Some(hi)) = (lower, upper)
            && lo > hi
        {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        self.collect_range_meta(store, self.root_ref(), None, lower, upper, &mut out)?;
        Ok(out)
    }

    /// Reconstructs the entire **MST** in $O(n)$ time and $O(\log_{16} n)$ memory by
    /// streaming sorted `(hlc_ts, cid)` keys through a right-spine stack and invoking `emit_node`
    /// as each node is finalized.
    ///
    /// Only the active open stack (and resulting pinned right spine) is held in memory; finalized
    /// left-subtree nodes are dropped immediately after `emit_node` returns. `self` is updated
    /// only after the entire stream and all `emit_node` calls succeed.
    ///
    /// # Errors
    ///
    /// Returns an error if `sorted_keys` yields an error, keys are not monotonically
    /// non-decreasing, or `emit_node` fails.
    pub fn rebuild_sorted_streaming<I, F, E>(
        &mut self,
        sorted_keys: I,
        mut emit_node: F,
    ) -> Result<MstMeta, E>
    where
        I: IntoIterator<Item = Result<MstKey, E>>,
        F: FnMut(MstNodeId, &MstNode) -> Result<(), E>,
        E: From<CoreError>,
    {
        struct OpenNode {
            level: u32,
            entries: Vec<MstKey>,
            children: Vec<Option<MstNodeRef>>,
        }

        let mut next_id: MstNodeId = 1;
        let mut stack: Vec<OpenNode> = Vec::new();
        let mut prev_key: Option<MstKey> = None;

        let build_node =
            |mut open: OpenNode, right_child: Option<MstNodeRef>, next_id: &mut MstNodeId| {
                if let Some(last) = open.children.last_mut() {
                    *last = right_child;
                }
                let id = *next_id;
                *next_id = id.checked_add(1).ok_or_else(|| {
                    CoreError::InvalidEncoding("MST node ID space exhausted (u64::MAX)".to_string())
                })?;
                let node = MstNode::from_parts(open.level, open.entries, open.children);
                let child_ref = node.as_node_ref(id);
                Ok::<_, CoreError>((id, node, child_ref))
            };

        for item in sorted_keys {
            let key = item?;
            if let Some(prev) = prev_key {
                if key == prev {
                    continue;
                }
                if key < prev {
                    return Err(CoreError::InvalidEncoding(
                        "rebuild_sorted_streaming requires keys in ascending (hlc_ts, cid) order"
                            .to_string(),
                    )
                    .into());
                }
            }
            prev_key = Some(key);

            let k_level = key.level();
            let mut pending_left = None;
            while stack.last().is_some_and(|top| top.level < k_level) {
                let popped = stack.pop().expect("checked non-empty");
                let (id, node, child_ref) = build_node(popped, pending_left, &mut next_id)?;
                emit_node(id, &node)?;
                pending_left = Some(child_ref);
            }

            if let Some(top) = stack.last_mut()
                && top.level == k_level
            {
                if let Some(last) = top.children.last_mut() {
                    *last = pending_left;
                }
                top.entries.push(key);
                top.children.push(None);
            } else {
                stack.push(OpenNode {
                    level: k_level,
                    entries: vec![key],
                    children: vec![pending_left, None],
                });
            }
        }

        // The remaining stack entries form the exact final right spine (bottom-up).
        let mut root_ref = None;
        let mut right_spine = HashMap::with_capacity(stack.len());
        while let Some(popped) = stack.pop() {
            let (id, node, child_ref) = build_node(popped, root_ref, &mut next_id)?;
            emit_node(id, &node)?;
            right_spine.insert(id, node);
            root_ref = Some(child_ref);
        }

        self.meta = match root_ref {
            Some(r) => MstMeta {
                root_id: r.id,
                root_hash: r.hash,
                entry_count: r.subtree_count,
                max_hlc: prev_key.as_ref().map(MstKey::hlc_ts),
                next_id,
            },
            None => MstMeta::default(),
        };
        self.cache.reset_with_right_spine(right_spine);
        Ok(self.meta)
    }

    /// Reconstructs the entire **MST** in $O(n)$ linear time from keys supplied in ascending
    /// `(hlc_ts, cid)` order via a sorted right-spine stack, collecting all built nodes into an
    /// [`MstFlushDelta`].
    ///
    /// For large logs, prefer [`Self::rebuild_sorted_streaming`] to keep peak RAM $O(\log_{16} n)$.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `sorted_keys` is not monotonically non-decreasing.
    pub fn rebuild_sorted<I>(&mut self, sorted_keys: I) -> Result<MstFlushDelta, CoreError>
    where
        I: IntoIterator<Item = MstKey>,
    {
        let mut built_nodes = BTreeMap::new();
        let meta = self.rebuild_sorted_streaming(
            sorted_keys.into_iter().map(Ok::<_, CoreError>),
            |id, node| {
                built_nodes.insert(id, node.clone());
                Ok(())
            },
        )?;
        Ok(MstFlushDelta {
            dirty_nodes: built_nodes,
            deleted_nodes: BTreeSet::new(),
            full_replace: true,
            meta,
        })
    }

    /// Drains all staged dirty and deleted nodes into an [`MstFlushDelta`] for persistence,
    /// moving committed nodes into the pinned right spine or bounded 512-node LRU cache.
    pub fn flush_dirty(&mut self) -> MstFlushDelta {
        self.cache.flush_dirty(self.meta)
    }

    fn split_subtree<S: MstStore>(
        &mut self,
        store: &mut S,
        node_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        pivot: MstKey,
        undo: &mut Vec<CacheUndo>,
    ) -> Result<(Option<MstNodeRef>, Option<MstNodeRef>), CoreError> {
        let Some(r) = node_ref else {
            return Ok((None, None));
        };
        let node = self.cache.get_verified(store, r, parent_level)?;
        let pos = node.entries.partition_point(|e| *e < pivot);
        let (mid_left, mid_right) =
            self.split_subtree(store, node.children[pos], Some(node.level), pivot, undo)?;

        let left_entries = node.entries[..pos].to_vec();
        let right_entries = node.entries[pos..].to_vec();

        let left = if left_entries.is_empty() {
            mid_left
        } else {
            let mut left_children = node.children[..pos].to_vec();
            left_children.push(mid_left);
            Some(self.cache.alloc_with_undo(
                &mut self.meta.next_id,
                MstNode::from_parts(node.level, left_entries, left_children),
                undo,
            )?)
        };

        let right = if right_entries.is_empty() {
            mid_right
        } else {
            let mut right_children = Vec::with_capacity(right_entries.len() + 1);
            right_children.push(mid_right);
            right_children.extend_from_slice(&node.children[pos + 1..]);
            Some(self.cache.alloc_with_undo(
                &mut self.meta.next_id,
                MstNode::from_parts(node.level, right_entries, right_children),
                undo,
            )?)
        };

        self.cache.free_with_undo(r.id, undo);
        Ok((left, right))
    }

    fn merge_subtrees<S: MstStore>(
        &mut self,
        store: &mut S,
        left_ref: Option<MstNodeRef>,
        right_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        undo: &mut Vec<CacheUndo>,
    ) -> Result<Option<MstNodeRef>, CoreError> {
        let (Some(l_ref), Some(r_ref)) = (left_ref, right_ref) else {
            return Ok(left_ref.or(right_ref));
        };
        let mut left = self.cache.get_verified(store, l_ref, parent_level)?;
        let mut right = self.cache.get_verified(store, r_ref, parent_level)?;

        match left.level.cmp(&right.level) {
            Ordering::Equal => {
                let l_level = left.level;
                let l_last = left.children.pop().flatten();
                let r_first = right.children.remove(0);
                let mid = self.merge_subtrees(store, l_last, r_first, Some(l_level), undo)?;

                left.entries.extend(right.entries);
                left.children.push(mid);
                left.children.extend(right.children);
                left.recompute();

                self.cache.free_with_undo(r_ref.id, undo);
                Ok(Some(self.cache.write_dirty_with_undo(l_ref.id, left, undo)))
            }
            Ordering::Greater => {
                let l_level = left.level;
                let l_last = left.children.last().copied().flatten();
                let merged =
                    self.merge_subtrees(store, l_last, Some(r_ref), Some(l_level), undo)?;
                if let Some(slot) = left.children.last_mut() {
                    *slot = merged;
                }
                left.recompute();
                Ok(Some(self.cache.write_dirty_with_undo(l_ref.id, left, undo)))
            }
            Ordering::Less => {
                let r_level = right.level;
                let merged = self.merge_subtrees(
                    store,
                    Some(l_ref),
                    right.children[0],
                    Some(r_level),
                    undo,
                )?;
                right.children[0] = merged;
                right.recompute();
                Ok(Some(
                    self.cache.write_dirty_with_undo(r_ref.id, right, undo),
                ))
            }
        }
    }

    fn insert_into<S: MstStore>(
        &mut self,
        store: &mut S,
        node_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        key: MstKey,
        undo: &mut Vec<CacheUndo>,
    ) -> Result<(Option<MstNodeRef>, bool), CoreError> {
        let k_level = key.level();
        let Some(r) = node_ref else {
            let created = self.cache.alloc_with_undo(
                &mut self.meta.next_id,
                MstNode::from_entries(k_level, vec![key]),
                undo,
            )?;
            return Ok((Some(created), true));
        };
        let mut node = self.cache.get_verified(store, r, parent_level)?;
        match k_level.cmp(&node.level) {
            Ordering::Greater => {
                let (left, right) = self.split_subtree(store, Some(r), parent_level, key, undo)?;
                let created = self.cache.alloc_with_undo(
                    &mut self.meta.next_id,
                    MstNode::from_parts(k_level, vec![key], vec![left, right]),
                    undo,
                )?;
                Ok((Some(created), true))
            }
            Ordering::Equal => match node.entries.binary_search(&key) {
                Ok(_) => Ok((Some(r), false)),
                Err(pos) => {
                    let (left, right) =
                        self.split_subtree(store, node.children[pos], Some(node.level), key, undo)?;
                    node.entries.insert(pos, key);
                    node.children[pos] = left;
                    node.children.insert(pos + 1, right);
                    node.recompute();
                    Ok((
                        Some(self.cache.write_dirty_with_undo(r.id, node, undo)),
                        true,
                    ))
                }
            },
            Ordering::Less => {
                let pos = node.entries.partition_point(|e| *e < key);
                let (new_child, inserted) =
                    self.insert_into(store, node.children[pos], Some(node.level), key, undo)?;
                if !inserted {
                    return Ok((Some(r), false));
                }
                node.children[pos] = new_child;
                node.recompute();
                Ok((
                    Some(self.cache.write_dirty_with_undo(r.id, node, undo)),
                    true,
                ))
            }
        }
    }

    fn delete_from<S: MstStore>(
        &mut self,
        store: &mut S,
        node_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        key: MstKey,
        undo: &mut Vec<CacheUndo>,
    ) -> Result<(Option<MstNodeRef>, bool), CoreError> {
        let Some(r) = node_ref else {
            return Ok((None, false));
        };
        let mut node = self.cache.get_verified(store, r, parent_level)?;
        match key.level().cmp(&node.level) {
            Ordering::Greater => Ok((Some(r), false)),
            Ordering::Equal => match node.entries.binary_search(&key) {
                Err(_) => Ok((Some(r), false)),
                Ok(pos) => {
                    let merged = self.merge_subtrees(
                        store,
                        node.children[pos],
                        node.children[pos + 1],
                        Some(node.level),
                        undo,
                    )?;
                    node.entries.remove(pos);
                    node.children[pos] = merged;
                    node.children.remove(pos + 1);
                    if node.entries.is_empty() {
                        self.cache.free_with_undo(r.id, undo);
                        Ok((merged, true))
                    } else {
                        node.recompute();
                        Ok((
                            Some(self.cache.write_dirty_with_undo(r.id, node, undo)),
                            true,
                        ))
                    }
                }
            },
            Ordering::Less => {
                let pos = node.entries.partition_point(|e| *e < key);
                let (new_child, deleted) =
                    self.delete_from(store, node.children[pos], Some(node.level), key, undo)?;
                if !deleted {
                    return Ok((Some(r), false));
                }
                node.children[pos] = new_child;
                node.recompute();
                Ok((
                    Some(self.cache.write_dirty_with_undo(r.id, node, undo)),
                    true,
                ))
            }
        }
    }

    fn collect_range_meta<S: MstStore>(
        &mut self,
        store: &mut S,
        node_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        lower: Option<MstKey>,
        upper: Option<MstKey>,
        out: &mut Vec<MstRangeEntry>,
    ) -> Result<(), CoreError> {
        let Some(r) = node_ref else {
            return Ok(());
        };
        let node = self.cache.get_verified(store, r, parent_level)?;
        for (idx, &entry) in node.entries.iter().enumerate() {
            if lower.is_none_or(|lo| lo < entry) {
                self.collect_range_meta(
                    store,
                    node.children[idx],
                    Some(node.level),
                    lower,
                    upper,
                    out,
                )?;
            }
            if lower.is_none_or(|lo| entry >= lo) && upper.is_none_or(|hi| entry <= hi) {
                out.push(MstRangeEntry {
                    key: entry,
                    level: node.level,
                    node_hash: node.hash,
                    subtree_count: node.subtree_count,
                });
            }
            if upper.is_some_and(|hi| entry >= hi) {
                return Ok(());
            }
        }
        self.collect_range_meta(
            store,
            node.children[node.entries.len()],
            Some(node.level),
            lower,
            upper,
            out,
        )
    }

    fn interval_summary_in<S: MstStore>(
        &mut self,
        store: &mut S,
        node_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        node_bounds: KeyInterval,
        target: KeyInterval,
    ) -> Result<Option<SubtreeSummary>, CoreError> {
        let Some(r) = node_ref else {
            return Ok(None);
        };
        if bounds_within(node_bounds, target) {
            return Ok(Some(r.summary()));
        }
        let node = self.cache.get_verified(store, r, parent_level)?;
        let (start, end) = partition_interval(&node.entries, target);
        if start > end {
            return Ok(None);
        }
        if start == end {
            return self.interval_summary_in(
                store,
                node.children[start],
                Some(node.level),
                child_bounds(&node.entries, node_bounds, start),
                target,
            );
        }

        let child_summaries =
            self.trimmed_child_summaries(store, &node, node_bounds, start, end, target)?;
        let summary = compute_node_summary_from_parts(
            node.level,
            &node.entries[start..end],
            &child_summaries,
        )?;
        Ok(Some(summary))
    }

    fn interval_split_in<S: MstStore>(
        &mut self,
        store: &mut S,
        node_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        node_bounds: KeyInterval,
        target: KeyInterval,
    ) -> Result<Option<ReconcileItem>, CoreError> {
        let Some(r) = node_ref else {
            return Ok(None);
        };
        let node = self.cache.get_verified(store, r, parent_level)?;
        let (start, end) = partition_interval(&node.entries, target);
        if start > end {
            return Ok(None);
        }
        if start == end {
            return self.interval_split_in(
                store,
                node.children[start],
                Some(node.level),
                child_bounds(&node.entries, node_bounds, start),
                target,
            );
        }

        let child_summaries =
            self.trimmed_child_summaries(store, &node, node_bounds, start, end, target)?;
        let entries = node.entries[start..end].to_vec();
        if child_summaries.iter().all(Option::is_none) {
            Ok(Some(ReconcileItem::Keys {
                interval: target,
                keys: entries,
            }))
        } else {
            Ok(Some(ReconcileItem::Split {
                interval: target,
                entries,
                children: child_summaries,
            }))
        }
    }

    fn trimmed_child_summaries<S: MstStore>(
        &mut self,
        store: &mut S,
        node: &MstNode,
        node_bounds: KeyInterval,
        start: usize,
        end: usize,
        target: KeyInterval,
    ) -> Result<Vec<Option<SubtreeSummary>>, CoreError> {
        let mut child_summaries = Vec::with_capacity(end - start + 1);
        child_summaries.push(self.interval_summary_in(
            store,
            node.children[start],
            Some(node.level),
            child_bounds(&node.entries, node_bounds, start),
            KeyInterval {
                lower: target.lower,
                upper: Some(node.entries[start]),
            },
        )?);
        for idx in (start + 1)..end {
            child_summaries.push(node.children[idx].map(MstNodeRef::summary));
        }
        child_summaries.push(self.interval_summary_in(
            store,
            node.children[end],
            Some(node.level),
            child_bounds(&node.entries, node_bounds, end),
            KeyInterval {
                lower: Some(node.entries[end - 1]),
                upper: target.upper,
            },
        )?);
        Ok(child_summaries)
    }

    fn collect_open_range_keys<S: MstStore>(
        &mut self,
        store: &mut S,
        node_ref: Option<MstNodeRef>,
        parent_level: Option<u32>,
        interval: KeyInterval,
        out: &mut Vec<MstKey>,
    ) -> Result<(), CoreError> {
        let Some(r) = node_ref else {
            return Ok(());
        };
        let node = self.cache.get_verified(store, r, parent_level)?;
        let (start, end) = partition_interval(&node.entries, interval);
        if start > end {
            return Ok(());
        }
        for idx in start..end {
            self.collect_open_range_keys(
                store,
                node.children[idx],
                Some(node.level),
                interval,
                out,
            )?;
            out.push(node.entries[idx]);
        }
        self.collect_open_range_keys(store, node.children[end], Some(node.level), interval, out)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use sha2::{Digest, Sha256};

    use super::{MAX_LRU_NODES, Mst, MstKey, MstNode, MstNodeId, MstStore};
    use crate::{Cid, CoreError, Hlc};

    #[derive(Default)]
    struct CountingStore {
        nodes: BTreeMap<MstNodeId, MstNode>,
        loads: usize,
    }

    impl MstStore for CountingStore {
        fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
            self.loads += 1;
            Ok(self.nodes.get(&id).cloned())
        }
    }

    fn make_key(ms: u64, seed: u64) -> MstKey {
        let digest = Sha256::digest(seed.to_be_bytes());
        MstKey::new(Hlc::new(ms, 0), Cid(digest.into()))
    }

    #[test]
    fn lru_cache_caps_at_512_and_pinned_right_spine_avoids_disk_reads() {
        let mut mst = Mst::new();
        let mut store = CountingStore::default();

        let initial_keys: Vec<MstKey> = (0..12_000u64)
            .map(|i| make_key(1_700_000_000_000 + i, i + 1))
            .collect();
        let bulk_delta = mst.rebuild_sorted(initial_keys.iter().copied()).unwrap();
        assert!(
            bulk_delta.dirty_nodes.len() > MAX_LRU_NODES,
            "need > {MAX_LRU_NODES} nodes to exercise LRU eviction"
        );
        for (id, node) in bulk_delta.dirty_nodes {
            store.nodes.insert(id, node);
        }

        let scanned = mst.range(&mut store, None, None).unwrap();
        assert_eq!(scanned.len(), initial_keys.len());
        assert!(mst.lru_len() <= MAX_LRU_NODES);
        assert!(mst.pinned_right_spine_len() >= 1);

        let loads_before = store.loads;
        for i in 12_000..12_200u64 {
            mst.insert(&mut store, make_key(1_700_000_000_000 + i, i + 1))
                .unwrap();
        }
        assert_eq!(
            store.loads, loads_before,
            "monotonic right-spine appends must incur zero disk loads"
        );
    }
}
