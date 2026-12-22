use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::clock::{Hlc, NodeId};
use crate::error::CoreError;
use crate::map::{LoamMap, MapDelta, MapKey, MapOp, check_map_depth};
use crate::merkle::{
    DocOpKindMeta, DocOpMeta, DocsMerkleProof, EventBlockMeta, FieldOpMeta, MapKeyOpKind,
    MapKeyOpMeta,
};
use crate::model::{Cid, DocOp, EventBlock, Id, Value};

const MAP_BLOB_VERSION: u8 = 1;
const FRONTIER_WIRE_VERSION: u8 = 1;
const EVENT_BLOCK_WIRE_VERSION: u8 = 1;
const EVENT_BLOCK_BATCH_WIRE_VERSION: u8 = 1;
const EVENT_BLOCK_META_WIRE_VERSION: u8 = 1;
pub(crate) const MIN_EVENT_BLOCK_BODY_BYTES: usize = 32 + 10 + 32 + 4 + 4 + 4 + 4 + 1;

const MAP_KEY_TAG_BOOL: u8 = 0;
const MAP_KEY_TAG_INTEGER: u8 = 1;
const MAP_KEY_TAG_TEXT: u8 = 2;
const MAP_KEY_TAG_BYTES: u8 = 3;

const VALUE_TAG_NULL: u8 = 0;
const VALUE_TAG_BOOL: u8 = 1;
const VALUE_TAG_INTEGER: u8 = 2;
const VALUE_TAG_REAL: u8 = 3;
const VALUE_TAG_TEXT: u8 = 4;
const VALUE_TAG_BYTES: u8 = 5;
const VALUE_TAG_MAP: u8 = 6;

const MAP_OP_TAG_REMOVE: u8 = 0;
const MAP_OP_TAG_SET: u8 = 1;
const MAP_OP_TAG_PATCH: u8 = 2;

const DOC_OP_TAG_DELETE_DOC: u8 = 0;
const DOC_OP_TAG_UPSERT: u8 = 1;
const DOC_OP_TAG_PATCH: u8 = 2;

/// Appends a big-endian `u32` to `buf`.
pub fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

/// Appends a big-endian `u64` to `buf`.
pub fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

/// Appends a big-endian `u32` length prefix, failing if `len > u32::MAX`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `len` exceeds `u32::MAX`.
pub fn put_len(buf: &mut Vec<u8>, len: usize) -> Result<(), CoreError> {
    let len_u32 = u32::try_from(len)
        .map_err(|_| CoreError::InvalidEncoding(format!("length {len} exceeds u32::MAX")))?;
    put_u32(buf, len_u32);
    Ok(())
}

/// Appends a length-prefixed UTF-8 string to `buf`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `s.len()` exceeds `u32::MAX`.
pub fn put_str(buf: &mut Vec<u8>, s: &str) -> Result<(), CoreError> {
    let bytes = s.as_bytes();
    put_len(buf, bytes.len())?;
    buf.extend_from_slice(bytes);
    Ok(())
}

/// Appends a length-prefixed byte slice to `buf`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `bytes.len()` exceeds `u32::MAX`.
pub fn put_bytes(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CoreError> {
    put_len(buf, bytes.len())?;
    buf.extend_from_slice(bytes);
    Ok(())
}

/// Bounds-checked cursor for deterministic binary decoding.
pub struct BinaryReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinaryReader<'a> {
    /// Creates a new [`BinaryReader`] positioned at byte `0` of `data`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Returns `true` if all input bytes have been consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos == self.data.len()
    }

    /// Returns the number of unread bytes remaining in the slice.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::codec::BinaryReader;
    ///
    /// let mut r = BinaryReader::new(&[1, 2, 3]);
    /// assert_eq!(r.remaining(), 3);
    /// assert_eq!(r.read_u8().unwrap(), 1);
    /// assert_eq!(r.remaining(), 2);
    /// ```
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Reads exactly `len` bytes from the cursor.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] on length overflow or unexpected EOF.
    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CoreError::InvalidEncoding("length overflow".to_string()))?;
        if end > self.data.len() {
            return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads a fixed-size byte array `[u8; N]`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if fewer than `N` bytes remain.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CoreError> {
        self.read_exact(N)?
            .try_into()
            .map_err(|_| CoreError::InvalidEncoding("fixed array slice error".to_string()))
    }

    /// Reads a single `u8` byte.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] on unexpected EOF.
    pub fn read_u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.read_exact(1)?[0])
    }

    /// Reads a big-endian `u32`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] on unexpected EOF.
    pub fn read_u32(&mut self) -> Result<u32, CoreError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    /// Reads a big-endian `u64`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] on unexpected EOF.
    pub fn read_u64(&mut self) -> Result<u64, CoreError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    /// Reads a big-endian `i64`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] on unexpected EOF.
    pub fn read_i64(&mut self) -> Result<i64, CoreError> {
        Ok(i64::from_be_bytes(self.read_array::<8>()?))
    }

    /// Reads a length-prefixed `Vec<u8>`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] on unexpected EOF.
    pub fn read_vec(&mut self) -> Result<Vec<u8>, CoreError> {
        let len = self.read_u32()? as usize;
        Ok(self.read_exact(len)?.to_vec())
    }

    /// Reads a length-prefixed UTF-8 `String`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] on unexpected EOF or invalid UTF-8.
    pub fn read_str(&mut self) -> Result<String, CoreError> {
        let bytes = self.read_vec()?;
        String::from_utf8(bytes)
            .map_err(|e| CoreError::InvalidEncoding(format!("invalid UTF-8: {e}")))
    }
}

/// Encodes a canonical [`MapKey`] into deterministic bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if a string or byte slice key exceeds `u32::MAX` bytes.
pub fn encode_map_key(buf: &mut Vec<u8>, key: &MapKey) -> Result<(), CoreError> {
    match key {
        MapKey::Bool(v) => {
            buf.push(MAP_KEY_TAG_BOOL);
            buf.push(u8::from(*v));
        }
        MapKey::Integer(v) => {
            buf.push(MAP_KEY_TAG_INTEGER);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        MapKey::Text(s) => {
            buf.push(MAP_KEY_TAG_TEXT);
            put_str(buf, s)?;
        }
        MapKey::Bytes(b) => {
            buf.push(MAP_KEY_TAG_BYTES);
            put_bytes(buf, b)?;
        }
    }
    Ok(())
}

/// Decodes a canonical [`MapKey`] from a [`BinaryReader`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the tag or payload is malformed.
pub fn decode_map_key(reader: &mut BinaryReader<'_>) -> Result<MapKey, CoreError> {
    match reader.read_u8()? {
        MAP_KEY_TAG_BOOL => match reader.read_u8()? {
            0 => Ok(MapKey::Bool(false)),
            1 => Ok(MapKey::Bool(true)),
            other => Err(CoreError::InvalidEncoding(format!(
                "invalid MapKey bool byte {other}"
            ))),
        },
        MAP_KEY_TAG_INTEGER => Ok(MapKey::Integer(reader.read_i64()?)),
        MAP_KEY_TAG_TEXT => Ok(MapKey::Text(reader.read_str()?)),
        MAP_KEY_TAG_BYTES => Ok(MapKey::Bytes(reader.read_vec()?)),
        tag => Err(CoreError::InvalidEncoding(format!(
            "unknown MapKey tag {tag}"
        ))),
    }
}

fn encode_map_entries_depth(
    buf: &mut Vec<u8>,
    map: &LoamMap,
    depth: usize,
) -> Result<(), CoreError> {
    check_map_depth(depth, "LoamMap")?;
    put_len(buf, map.len())?;
    for (key, val) in map.iter() {
        encode_map_key(buf, key)?;
        encode_value_depth(buf, val, depth + 1)?;
    }
    Ok(())
}

fn decode_map_entries_depth(
    reader: &mut BinaryReader<'_>,
    depth: usize,
) -> Result<LoamMap, CoreError> {
    check_map_depth(depth, "LoamMap")?;
    let count = reader.read_u32()? as usize;
    let mut entries = BTreeMap::new();
    let mut prev_key: Option<MapKey> = None;
    for _ in 0..count {
        let key = decode_map_key(reader)?;
        if prev_key.as_ref().is_some_and(|p| p >= &key) {
            return Err(CoreError::InvalidEncoding(
                "LoamMap keys must be strictly sorted and deduplicated".to_string(),
            ));
        }
        prev_key = Some(key.clone());
        let val = decode_value_depth(reader, depth + 1)?;
        entries.insert(key, val);
    }
    Ok(LoamMap::from(entries))
}

/// Encodes an untyped [`LoamMap`] into canonical deterministic bytes for SQLite `BLOB`
/// **Present Table** columns.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if any string/byte payload exceeds `u32::MAX` or
/// nesting depth exceeds the maximum.
pub fn encode_map(map: &LoamMap) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::new();
    buf.push(MAP_BLOB_VERSION);
    encode_map_entries_depth(&mut buf, map, 0)?;
    Ok(buf)
}

pub(crate) fn encode_typed_map<K, V>(map: &BTreeMap<K, V>) -> Result<Vec<u8>, CoreError>
where
    K: Clone + Into<MapKey>,
    V: Clone + Into<Value>,
{
    let mut buf = Vec::new();
    buf.push(MAP_BLOB_VERSION);
    // Keys may re-order under `K -> MapKey` if custom `K::Ord` differs from `MapKey::Ord`;
    // collect canonical `(MapKey, Value)` pairs if needed, or encode directly when `K` matches.
    // Using a `BTreeMap<MapKey, Value>` ensures canonical `MapKey` ordering without duplicating
    // if `K` already orders identically; however to guarantee canonical `MapKey` order for any `K`,
    // build a sorted `Vec<(MapKey, Value)>` in one pass with no intermediate tree nodes.
    let mut canonical: Vec<(MapKey, Value)> = Vec::with_capacity(map.len());
    for (k, v) in map {
        canonical.push((k.clone().into(), v.clone().into()));
    }
    canonical.sort_by(|(a, _), (b, _)| a.cmp(b));
    canonical.dedup_by(|(a, _), (b, _)| a == b);
    check_map_depth(0, "LoamMap")?;
    put_len(&mut buf, canonical.len())?;
    for (key, val) in &canonical {
        encode_map_key(&mut buf, key)?;
        encode_value_depth(&mut buf, val, 1)?;
    }
    Ok(buf)
}

/// Decodes an untyped [`LoamMap`] from canonical binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the version byte or payload is malformed, exceeds
/// maximum nesting depth, or contains trailing bytes.
pub fn decode_map(bytes: &[u8]) -> Result<LoamMap, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != MAP_BLOB_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported LoamMap blob version {version}"
        )));
    }
    let map = decode_map_entries_depth(&mut reader, 0)?;
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in LoamMap blob".to_string(),
        ));
    }
    Ok(map)
}

/// Encodes a [`Value`] into canonical deterministic bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if a string/byte slice exceeds `u32::MAX` bytes or a
/// nested [`LoamMap`] exceeds maximum nesting depth.
pub fn encode_value(buf: &mut Vec<u8>, value: &Value) -> Result<(), CoreError> {
    encode_value_depth(buf, value, 0)
}

fn encode_value_depth(buf: &mut Vec<u8>, value: &Value, depth: usize) -> Result<(), CoreError> {
    match value {
        Value::Null => buf.push(VALUE_TAG_NULL),
        Value::Bool(v) => {
            buf.push(VALUE_TAG_BOOL);
            buf.push(u8::from(*v));
        }
        Value::Integer(v) => {
            buf.push(VALUE_TAG_INTEGER);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        Value::Real(v) => {
            buf.push(VALUE_TAG_REAL);
            put_u64(buf, Value::canonical_f64_bits(*v));
        }
        Value::Text(s) => {
            buf.push(VALUE_TAG_TEXT);
            put_str(buf, s)?;
        }
        Value::Bytes(b) => {
            buf.push(VALUE_TAG_BYTES);
            put_bytes(buf, b)?;
        }
        Value::Map(map) => {
            buf.push(VALUE_TAG_MAP);
            encode_map_entries_depth(buf, map, depth)?;
        }
    }
    Ok(())
}

/// Decodes a [`Value`] from a [`BinaryReader`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the tag or payload is malformed or exceeds nesting
/// depth limits.
pub fn decode_value(reader: &mut BinaryReader<'_>) -> Result<Value, CoreError> {
    decode_value_depth(reader, 0)
}

fn decode_value_depth(reader: &mut BinaryReader<'_>, depth: usize) -> Result<Value, CoreError> {
    match reader.read_u8()? {
        VALUE_TAG_NULL => Ok(Value::Null),
        VALUE_TAG_BOOL => match reader.read_u8()? {
            0 => Ok(Value::Bool(false)),
            1 => Ok(Value::Bool(true)),
            other => Err(CoreError::InvalidEncoding(format!(
                "invalid bool byte {other}"
            ))),
        },
        VALUE_TAG_INTEGER => Ok(Value::Integer(reader.read_i64()?)),
        VALUE_TAG_REAL => {
            let bits = reader.read_u64()?;
            let float = f64::from_bits(bits);
            if bits != Value::canonical_f64_bits(float) {
                return Err(CoreError::InvalidEncoding(format!(
                    "non-canonical f64 bit pattern 0x{bits:016x}"
                )));
            }
            Ok(Value::Real(float))
        }
        VALUE_TAG_TEXT => Ok(Value::Text(reader.read_str()?)),
        VALUE_TAG_BYTES => Ok(Value::Bytes(reader.read_vec()?)),
        VALUE_TAG_MAP => Ok(Value::Map(decode_map_entries_depth(reader, depth)?)),
        tag => Err(CoreError::InvalidEncoding(format!(
            "unknown Value tag {tag}"
        ))),
    }
}

/// Encodes a recursive [`MapDelta`] into canonical deterministic bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if any length exceeds `u32::MAX` or nesting depth
/// exceeds the maximum.
pub fn encode_map_delta(buf: &mut Vec<u8>, delta: &MapDelta) -> Result<(), CoreError> {
    encode_map_delta_depth(buf, delta, 0)
}

fn encode_map_delta_depth(
    buf: &mut Vec<u8>,
    delta: &MapDelta,
    depth: usize,
) -> Result<(), CoreError> {
    check_map_depth(depth, "MapDelta")?;
    buf.push(u8::from(delta.ensure_map));
    put_len(buf, delta.ops.len())?;
    for (key, op) in &delta.ops {
        encode_map_key(buf, key)?;
        match op {
            MapOp::Remove => buf.push(MAP_OP_TAG_REMOVE),
            MapOp::Set(val) => {
                buf.push(MAP_OP_TAG_SET);
                encode_value_depth(buf, val, depth + 1)?;
            }
            MapOp::Patch(child) => {
                buf.push(MAP_OP_TAG_PATCH);
                encode_map_delta_depth(buf, child, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// Decodes a recursive [`MapDelta`] from a [`BinaryReader`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if malformed or exceeding nesting depth limits.
pub fn decode_map_delta(reader: &mut BinaryReader<'_>) -> Result<MapDelta, CoreError> {
    decode_map_delta_depth(reader, 0)
}

fn decode_map_delta_depth(
    reader: &mut BinaryReader<'_>,
    depth: usize,
) -> Result<MapDelta, CoreError> {
    check_map_depth(depth, "MapDelta")?;
    let ensure_map = match reader.read_u8()? {
        0 => false,
        1 => true,
        other => {
            return Err(CoreError::InvalidEncoding(format!(
                "invalid MapDelta ensure_map flag {other}"
            )));
        }
    };
    let count = reader.read_u32()? as usize;
    let mut ops = BTreeMap::new();
    let mut prev_key: Option<MapKey> = None;
    for _ in 0..count {
        let key = decode_map_key(reader)?;
        if prev_key.as_ref().is_some_and(|p| p >= &key) {
            return Err(CoreError::InvalidEncoding(
                "MapDelta keys must be strictly sorted and deduplicated".to_string(),
            ));
        }
        prev_key = Some(key.clone());
        let op = match reader.read_u8()? {
            MAP_OP_TAG_REMOVE => MapOp::Remove,
            MAP_OP_TAG_SET => MapOp::Set(decode_value_depth(reader, depth + 1)?),
            MAP_OP_TAG_PATCH => MapOp::Patch(decode_map_delta_depth(reader, depth + 1)?),
            tag => {
                return Err(CoreError::InvalidEncoding(format!(
                    "unknown MapOp tag {tag}"
                )));
            }
        };
        ops.insert(key, op);
    }
    Ok(MapDelta { ops, ensure_map })
}

/// Encodes sorted `parents` CIDs into canonical deterministic bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `parents.len()` exceeds `u32::MAX`.
pub fn encode_parents(parents: &[Cid]) -> Result<Vec<u8>, CoreError> {
    let len_u32 = u32::try_from(parents.len()).map_err(|_| {
        CoreError::InvalidEncoding(format!("length {} exceeds u32::MAX", parents.len()))
    })?;
    let mut buf = Vec::with_capacity(4usize.saturating_add(parents.len().saturating_mul(32)));
    put_u32(&mut buf, len_u32);
    for parent in parents {
        buf.extend_from_slice(&parent.0);
    }
    Ok(buf)
}

pub(crate) fn read_cid_vec(
    reader: &mut BinaryReader<'_>,
    count: usize,
    require_strict_order: bool,
) -> Result<Vec<Cid>, CoreError> {
    if count
        .checked_mul(32)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut out = Vec::with_capacity(count);
    let mut prev: Option<Cid> = None;
    for _ in 0..count {
        let cid = Cid(reader.read_array::<32>()?);
        if require_strict_order
            && let Some(p) = prev
            && p >= cid
        {
            return Err(CoreError::InvalidEncoding(
                "wire CIDs must be strictly sorted and deduplicated".to_string(),
            ));
        }
        prev = Some(cid);
        out.push(cid);
    }
    Ok(out)
}

/// Decodes a parent CID list from canonical binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if truncated or containing trailing bytes.
pub fn decode_parents(bytes: &[u8]) -> Result<Vec<Cid>, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let count = reader.read_u32()? as usize;
    let out = read_cid_vec(&mut reader, count, true)?;
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in parents_blob".to_string(),
        ));
    }
    Ok(out)
}

/// Encodes a **Materialized Frontier** CID list into canonical, versioned wire bytes.
///
/// Unsorted or duplicate CIDs are sorted and deduplicated before encoding so the output is
/// deterministic across replicas.
///
/// # Examples
///
/// ```
/// use loam_core::{Cid, decode_frontier, encode_frontier};
///
/// let a = Cid([1u8; 32]);
/// let b = Cid([2u8; 32]);
/// let bytes = encode_frontier(&[b, a, b]).unwrap();
/// assert_eq!(decode_frontier(&bytes).unwrap(), vec![a, b]);
/// ```
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `frontier.len()` exceeds `u32::MAX`.
pub fn encode_frontier(frontier: &[Cid]) -> Result<Vec<u8>, CoreError> {
    let canonical: Cow<'_, [Cid]> = if frontier.windows(2).all(|w| w[0] < w[1]) {
        Cow::Borrowed(frontier)
    } else {
        let mut sorted = frontier.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        Cow::Owned(sorted)
    };

    let len_u32 = u32::try_from(canonical.len()).map_err(|_| {
        CoreError::InvalidEncoding(format!("length {} exceeds u32::MAX", canonical.len()))
    })?;
    let mut buf = Vec::with_capacity(5usize.saturating_add(canonical.len().saturating_mul(32)));
    buf.push(FRONTIER_WIRE_VERSION);
    put_u32(&mut buf, len_u32);
    for cid in canonical.iter() {
        buf.extend_from_slice(&cid.0);
    }
    Ok(buf)
}

/// Decodes a canonical, versioned **Materialized Frontier** CID list from wire bytes.
///
/// # Examples
///
/// ```
/// use loam_core::{Cid, decode_frontier, encode_frontier};
///
/// let cid = Cid([7u8; 32]);
/// let bytes = encode_frontier(&[cid]).unwrap();
/// assert_eq!(decode_frontier(&bytes).unwrap(), vec![cid]);
/// ```
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the version byte is unsupported, CIDs are not
/// strictly ascending and deduplicated, the payload is truncated, or trailing bytes are present.
pub fn decode_frontier(bytes: &[u8]) -> Result<Vec<Cid>, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != FRONTIER_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported frontier wire version {version}"
        )));
    }
    let count = reader.read_u32()? as usize;
    let out = read_cid_vec(&mut reader, count, true)?;
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in frontier payload".to_string(),
        ));
    }
    Ok(out)
}

pub(crate) fn encode_event_block_body(
    buf: &mut Vec<u8>,
    block: &EventBlock,
) -> Result<(), CoreError> {
    block.verify()?;
    let ops = block.encode_ops_blob()?;
    buf.extend_from_slice(&block.cid.0);
    buf.extend_from_slice(&block.hlc_ts.to_bytes());
    buf.extend_from_slice(&block.node_id.0);
    put_len(buf, block.parents.len())?;
    for parent in &block.parents {
        buf.extend_from_slice(&parent.0);
    }
    put_bytes(buf, &ops)?;
    Ok(())
}

pub(crate) fn decode_event_block_body(
    reader: &mut BinaryReader<'_>,
) -> Result<EventBlock, CoreError> {
    let cid = Cid(reader.read_array::<32>()?);
    let hlc_ts = Hlc::from_bytes(reader.read_array::<10>()?);
    let node_id = NodeId(reader.read_array::<32>()?);
    let parent_count = reader.read_u32()? as usize;
    let parents = read_cid_vec(reader, parent_count, true)?;
    let ops_len = reader.read_u32()? as usize;
    let ops_slice = reader.read_exact(ops_len)?;
    let (doc_count, mutations, scopes, payload_salts, merkle_proof) =
        decode_block_ops_blob(ops_slice)?;
    let block = EventBlock {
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

/// Encodes a single verified [`EventBlock`] into canonical, versioned wire bytes.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{
///     DocOp, EventBlock, Hlc, Id, NodeId, Value, decode_event_block, encode_event_block,
/// };
///
/// let block = EventBlock::new(
///     Vec::new(),
///     BTreeMap::from([(
///         Id::raw("notes", "n1"),
///         DocOp::Upsert(BTreeMap::from([("title".to_string(), Value::from("hi"))])),
///     )]),
///     Hlc::new(1_000, 0),
///     NodeId([1u8; 32]),
/// )
/// .unwrap();
/// let bytes = encode_event_block(&block).unwrap();
/// assert_eq!(decode_event_block(&bytes).unwrap(), block);
/// ```
///
/// # Errors
///
/// Returns [`CoreError`] if `block` fails CID/parent verification or exceeds binary length limits.
pub fn encode_event_block(block: &EventBlock) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::with_capacity(1 + MIN_EVENT_BLOCK_BODY_BYTES);
    buf.push(EVENT_BLOCK_WIRE_VERSION);
    encode_event_block_body(&mut buf, block)?;
    Ok(buf)
}

/// Decodes and verifies a single [`EventBlock`] from canonical, versioned wire bytes.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{EventBlock, Hlc, NodeId, decode_event_block, encode_event_block};
///
/// let block = EventBlock::new(Vec::new(), BTreeMap::new(), Hlc::new(10, 0), NodeId([1u8; 32])).unwrap();
/// let bytes = encode_event_block(&block).unwrap();
/// assert_eq!(decode_event_block(&bytes).unwrap(), block);
/// ```
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the version byte, framing, or trailing bytes are
/// invalid, or [`CoreError::CidMismatch`] if the decoded block fails CID verification.
pub fn decode_event_block(bytes: &[u8]) -> Result<EventBlock, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != EVENT_BLOCK_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported EventBlock wire version {version}"
        )));
    }
    let block = decode_event_block_body(&mut reader)?;
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in EventBlock payload".to_string(),
        ));
    }
    Ok(block)
}

/// Verifies the outer envelope framing, header `(cid, hlc_ts)`, strictly ordered `parents`,
/// and canonical SHA-256 `Cid` digest of a single encoded [`EventBlock`] frame.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if framing, version, `parents`, or trailing bytes are
/// invalid, or [`CoreError::CidMismatch`] if the header `(cid, hlc_ts)` or SHA-256 preimage
/// disagrees with the wire bytes.
pub fn verify_event_block_envelope_header(
    expected_cid: Cid,
    expected_hlc: Hlc,
    bytes: &[u8],
) -> Result<(), CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != EVENT_BLOCK_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported EventBlock wire version {version}"
        )));
    }
    let cid = Cid(reader.read_array::<32>()?);
    let hlc_ts = Hlc::from_bytes(reader.read_array::<10>()?);
    if cid != expected_cid || hlc_ts != expected_hlc {
        return Err(CoreError::CidMismatch);
    }
    let mut full_reader = BinaryReader::new(&bytes[1..]);
    let _block = decode_event_block_body(&mut full_reader)?;
    if !full_reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in EventBlock payload".to_string(),
        ));
    }
    Ok(())
}

/// Encodes a slice of verified [`EventBlock`]s into a canonical, versioned binary batch frame,
/// preserving the caller's slice order.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{EventBlock, Hlc, NodeId, decode_event_blocks, encode_event_blocks};
///
/// let block = EventBlock::new(Vec::new(), BTreeMap::new(), Hlc::new(10, 0), NodeId([1u8; 32])).unwrap();
/// let bytes = encode_event_blocks(&[block.clone()]).unwrap();
/// assert_eq!(decode_event_blocks(&bytes).unwrap(), vec![block]);
/// ```
///
/// # Errors
///
/// Returns [`CoreError`] if any block fails verification or if counts/payloads exceed `u32::MAX`.
pub fn encode_event_blocks(blocks: &[EventBlock]) -> Result<Vec<u8>, CoreError> {
    let len_u32 = u32::try_from(blocks.len()).map_err(|_| {
        CoreError::InvalidEncoding(format!("length {} exceeds u32::MAX", blocks.len()))
    })?;
    let mut buf = Vec::with_capacity(
        5usize.saturating_add(blocks.len().saturating_mul(MIN_EVENT_BLOCK_BODY_BYTES)),
    );
    buf.push(EVENT_BLOCK_BATCH_WIRE_VERSION);
    put_u32(&mut buf, len_u32);
    for block in blocks {
        encode_event_block_body(&mut buf, block)?;
    }
    Ok(buf)
}

/// Decodes and verifies a batch of [`EventBlock`]s from canonical, versioned wire bytes.
///
/// # Examples
///
/// ```
/// use loam_core::{decode_event_blocks, encode_event_blocks};
///
/// let bytes = encode_event_blocks(&[]).unwrap();
/// assert!(decode_event_blocks(&bytes).unwrap().is_empty());
/// ```
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the version byte, framing, or trailing bytes are
/// invalid, or [`CoreError::CidMismatch`] if any decoded block fails CID verification.
pub fn decode_event_blocks(bytes: &[u8]) -> Result<Vec<EventBlock>, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != EVENT_BLOCK_BATCH_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported EventBlock batch wire version {version}"
        )));
    }
    let count = reader.read_u32()? as usize;
    if count
        .checked_mul(MIN_EVENT_BLOCK_BODY_BYTES)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        blocks.push(decode_event_block_body(&mut reader)?);
    }
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in EventBlock batch payload".to_string(),
        ));
    }
    Ok(blocks)
}

fn encode_fields(buf: &mut Vec<u8>, fields: &BTreeMap<String, Value>) -> Result<(), CoreError> {
    put_len(buf, fields.len())?;
    for (field_name, val) in fields {
        put_str(buf, field_name)?;
        encode_value(buf, val)?;
    }
    Ok(())
}

fn decode_fields(reader: &mut BinaryReader<'_>) -> Result<BTreeMap<String, Value>, CoreError> {
    let field_count = reader.read_u32()? as usize;
    if field_count
        .checked_mul(5)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut fields = BTreeMap::new();
    let mut prev_name: Option<String> = None;
    for _ in 0..field_count {
        let field_name = reader.read_str()?;
        if prev_name
            .as_deref()
            .is_some_and(|p| p >= field_name.as_str())
        {
            return Err(CoreError::InvalidEncoding(
                "DocOp field names must be strictly sorted and deduplicated".to_string(),
            ));
        }
        prev_name = Some(field_name.clone());
        let val = decode_value(reader)?;
        fields.insert(field_name, val);
    }
    Ok(fields)
}

/// Encodes a single [`DocOp`] into canonical deterministic bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if any field/map payload exceeds `u32::MAX` or
/// `DocOp::Patch` has overlapping keys in `fields` and `maps`.
pub fn encode_doc_op(buf: &mut Vec<u8>, op: &DocOp) -> Result<(), CoreError> {
    match op {
        DocOp::DeleteDoc => buf.push(DOC_OP_TAG_DELETE_DOC),
        DocOp::Upsert(fields) => {
            buf.push(DOC_OP_TAG_UPSERT);
            encode_fields(buf, fields)?;
        }
        DocOp::Patch { fields, maps } => {
            buf.push(DOC_OP_TAG_PATCH);
            encode_fields(buf, fields)?;
            put_len(buf, maps.len())?;
            for (field_name, delta) in maps {
                if fields.contains_key(field_name) {
                    return Err(CoreError::InvalidEncoding(format!(
                        "DocOp::Patch field '{field_name}' cannot appear in both fields and maps"
                    )));
                }
                put_str(buf, field_name)?;
                encode_map_delta(buf, delta)?;
            }
        }
    }
    Ok(())
}

/// Decodes a single [`DocOp`] from canonical binary bytes (requiring no trailing bytes).
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if malformed, unsorted, or containing trailing bytes.
pub fn decode_doc_op(bytes: &[u8]) -> Result<DocOp, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let op = decode_doc_op_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in DocOp payload".to_string(),
        ));
    }
    Ok(op)
}

fn decode_doc_op_from_reader(reader: &mut BinaryReader<'_>) -> Result<DocOp, CoreError> {
    match reader.read_u8()? {
        DOC_OP_TAG_DELETE_DOC => Ok(DocOp::DeleteDoc),
        DOC_OP_TAG_UPSERT => Ok(DocOp::Upsert(decode_fields(reader)?)),
        DOC_OP_TAG_PATCH => {
            let fields = decode_fields(reader)?;
            let map_count = reader.read_u32()? as usize;
            let mut maps = BTreeMap::new();
            let mut prev_map_field: Option<String> = None;
            for _ in 0..map_count {
                let field_name = reader.read_str()?;
                if prev_map_field
                    .as_deref()
                    .is_some_and(|p| p >= field_name.as_str())
                {
                    return Err(CoreError::InvalidEncoding(
                        "DocOp::Patch map field names must be strictly sorted and deduplicated"
                            .to_string(),
                    ));
                }
                prev_map_field = Some(field_name.clone());
                if fields.contains_key(&field_name) {
                    return Err(CoreError::InvalidEncoding(format!(
                        "DocOp::Patch field '{field_name}' appears in both fields and maps"
                    )));
                }
                let delta = decode_map_delta(reader)?;
                maps.insert(field_name, delta);
            }
            Ok(DocOp::Patch { fields, maps })
        }
        tag => Err(CoreError::InvalidEncoding(format!(
            "unknown DocOp tag {tag}"
        ))),
    }
}

/// Encodes a [`DocsMerkleProof`] into canonical binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `leaf_indices` or `sibling_hashes` exceeds `u32::MAX`
/// or `leaf_indices` is not strictly ascending.
pub fn encode_merkle_proof(buf: &mut Vec<u8>, proof: &DocsMerkleProof) -> Result<(), CoreError> {
    if !proof.leaf_indices.windows(2).all(|w| w[0] < w[1]) {
        return Err(CoreError::InvalidEncoding(
            "Merkle proof leaf_indices must be strictly ascending and deduplicated".to_string(),
        ));
    }
    put_len(buf, proof.leaf_indices.len())?;
    for &idx in &proof.leaf_indices {
        put_u32(buf, idx);
    }
    put_len(buf, proof.sibling_hashes.len())?;
    for hash in &proof.sibling_hashes {
        buf.extend_from_slice(hash);
    }
    Ok(())
}

/// Decodes a [`DocsMerkleProof`] from a [`BinaryReader`] with bounded length checks.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if counts overflow remaining bytes or indices are
/// unsorted/duplicated.
pub fn decode_merkle_proof(reader: &mut BinaryReader<'_>) -> Result<DocsMerkleProof, CoreError> {
    let idx_count = reader.read_u32()? as usize;
    if idx_count
        .checked_mul(4)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut leaf_indices = Vec::with_capacity(idx_count);
    let mut prev: Option<u32> = None;
    for _ in 0..idx_count {
        let idx = reader.read_u32()?;
        if prev.is_some_and(|p| p >= idx) {
            return Err(CoreError::InvalidEncoding(
                "Merkle proof leaf_indices must be strictly ascending and deduplicated".to_string(),
            ));
        }
        prev = Some(idx);
        leaf_indices.push(idx);
    }
    let sib_count = reader.read_u32()? as usize;
    if sib_count
        .checked_mul(32)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut sibling_hashes = Vec::with_capacity(sib_count);
    for _ in 0..sib_count {
        sibling_hashes.push(reader.read_array::<32>()?);
    }
    Ok(DocsMerkleProof {
        leaf_indices,
        sibling_hashes,
    })
}

/// Encodes a single [`DocOpMeta`] (including optional `MapKeyOpMeta` digests) into canonical
/// binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if metadata invariants fail or lengths exceed `u32::MAX`.
pub fn encode_doc_op_meta(buf: &mut Vec<u8>, meta: &DocOpMeta) -> Result<(), CoreError> {
    meta.validate()?;
    let fields = meta.op_kind.fields();
    put_str(buf, &meta.collection)?;
    put_str(buf, &meta.doc_id)?;
    match &meta.scope {
        None => buf.push(0),
        Some(scope) => {
            buf.push(1);
            put_str(buf, scope)?;
        }
    }
    buf.push(meta.op_kind.tag());
    if !matches!(meta.op_kind, DocOpKindMeta::DeleteDoc) {
        put_len(buf, fields.len())?;
        for field in fields {
            put_str(buf, field.name())?;
            buf.push(field.kind_tag());
            if let FieldOpMeta::MapDelta {
                ensure_map, ops, ..
            } = field
            {
                buf.push(u8::from(*ensure_map));
                put_len(buf, ops.len())?;
                for op in ops {
                    buf.extend_from_slice(&op.key_hash);
                    put_len(buf, op.parent_hashes.len())?;
                    for parent in &op.parent_hashes {
                        buf.extend_from_slice(parent);
                    }
                    buf.push(op.kind.tag());
                }
            }
        }
    }
    buf.extend_from_slice(&meta.payload_commitment);
    Ok(())
}

/// Decodes a single [`DocOpMeta`] from a [`BinaryReader`] with bounded length checks.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if malformed, unsorted, or truncated.
pub fn decode_doc_op_meta(reader: &mut BinaryReader<'_>) -> Result<DocOpMeta, CoreError> {
    let collection = reader.read_str()?;
    let doc_id = reader.read_str()?;
    let scope = match reader.read_u8()? {
        0 => None,
        1 => {
            let s = reader.read_str()?;
            if s.is_empty() {
                return Err(CoreError::InvalidEncoding(
                    "DocOpMeta scope cannot be empty".to_string(),
                ));
            }
            Some(s)
        }
        other => {
            return Err(CoreError::InvalidEncoding(format!(
                "invalid optional scope flag {other}"
            )));
        }
    };
    let op_tag = reader.read_u8()?;
    let op_kind = match op_tag {
        DOC_OP_TAG_DELETE_DOC => DocOpKindMeta::DeleteDoc,
        DOC_OP_TAG_UPSERT | DOC_OP_TAG_PATCH => {
            let field_count = reader.read_u32()? as usize;
            if field_count
                .checked_mul(5)
                .is_none_or(|needed| needed > reader.remaining())
            {
                return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
            }
            let mut fields = Vec::with_capacity(field_count);
            let mut prev_name: Option<String> = None;
            for _ in 0..field_count {
                let name = reader.read_str()?;
                if prev_name.as_deref().is_some_and(|p| p >= name.as_str()) {
                    return Err(CoreError::InvalidEncoding(
                        "DocOpMeta field names must be strictly sorted and deduplicated"
                            .to_string(),
                    ));
                }
                prev_name = Some(name.clone());
                let kind_tag = reader.read_u8()?;
                let field = match kind_tag {
                    0 => FieldOpMeta::Scalar { name },
                    1 => FieldOpMeta::MapFull { name },
                    2 => {
                        if op_tag != DOC_OP_TAG_PATCH {
                            return Err(CoreError::InvalidEncoding(
                                "MapDelta is only valid inside DocOpKindMeta::Patch".to_string(),
                            ));
                        }
                        let ensure_map = match reader.read_u8()? {
                            0 => false,
                            1 => true,
                            other => {
                                return Err(CoreError::InvalidEncoding(format!(
                                    "invalid ensure_map flag {other}"
                                )));
                            }
                        };
                        let op_count = reader.read_u32()? as usize;
                        if op_count
                            .checked_mul(21)
                            .is_none_or(|needed| needed > reader.remaining())
                        {
                            return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
                        }
                        let mut ops = Vec::with_capacity(op_count);
                        let mut prev_hash: Option<[u8; 16]> = None;
                        for _ in 0..op_count {
                            let key_hash = reader.read_array::<16>()?;
                            if prev_hash.is_some_and(|p| p >= key_hash) {
                                return Err(CoreError::InvalidEncoding(
                                    "MapDelta MapKeyOpMeta entries must be strictly sorted by key_hash"
                                        .to_string(),
                                ));
                            }
                            prev_hash = Some(key_hash);
                            let parent_count = reader.read_u32()? as usize;
                            if parent_count
                                .checked_mul(16)
                                .is_none_or(|needed| needed > reader.remaining())
                            {
                                return Err(CoreError::InvalidEncoding(
                                    "unexpected EOF".to_string(),
                                ));
                            }
                            let mut parent_hashes = Vec::with_capacity(parent_count);
                            for _ in 0..parent_count {
                                parent_hashes.push(reader.read_array::<16>()?);
                            }
                            let kind = MapKeyOpKind::from_tag(reader.read_u8()?)?;
                            ops.push(MapKeyOpMeta {
                                key_hash,
                                parent_hashes,
                                kind,
                            });
                        }
                        FieldOpMeta::MapDelta {
                            name,
                            ensure_map,
                            ops,
                        }
                    }
                    other => {
                        return Err(CoreError::InvalidEncoding(format!(
                            "unknown FieldOpMeta kind tag {other}"
                        )));
                    }
                };
                fields.push(field);
            }
            if op_tag == DOC_OP_TAG_UPSERT {
                DocOpKindMeta::Upsert(fields)
            } else {
                DocOpKindMeta::Patch(fields)
            }
        }
        other => {
            return Err(CoreError::InvalidEncoding(format!(
                "unknown DocOpMeta tag {other}"
            )));
        }
    };
    let payload_commitment = reader.read_array::<32>()?;
    if matches!(op_kind, DocOpKindMeta::DeleteDoc) && payload_commitment != [0u8; 32] {
        return Err(CoreError::InvalidEncoding(
            "DeleteDoc must carry an all-zero payload_commitment".to_string(),
        ));
    }
    Ok(DocOpMeta {
        collection,
        doc_id,
        scope,
        op_kind,
        payload_commitment,
    })
}

/// Encodes an [`EventBlockMeta`] (full or sliced) into versioned canonical binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if ordering or length invariants fail.
pub fn encode_event_block_meta(meta: &EventBlockMeta) -> Result<Vec<u8>, CoreError> {
    if !meta.parents.windows(2).all(|w| w[0] < w[1]) {
        return Err(CoreError::InvalidEncoding(
            "EventBlock parents must be strictly sorted and deduplicated".to_string(),
        ));
    }
    if !meta.docs.windows(2).all(|w| {
        (w[0].collection.as_str(), w[0].doc_id.as_str())
            < (w[1].collection.as_str(), w[1].doc_id.as_str())
    }) {
        return Err(CoreError::InvalidEncoding(
            "EventBlockMeta docs must be strictly sorted by (collection, doc_id)".to_string(),
        ));
    }
    let mut buf = Vec::with_capacity(128);
    buf.push(EVENT_BLOCK_META_WIRE_VERSION);
    buf.extend_from_slice(&meta.cid.0);
    buf.extend_from_slice(&meta.hlc_ts.to_bytes());
    buf.extend_from_slice(&meta.node_id.0);
    put_len(&mut buf, meta.parents.len())?;
    for parent in &meta.parents {
        buf.extend_from_slice(&parent.0);
    }
    put_u32(&mut buf, meta.doc_count);
    put_len(&mut buf, meta.docs.len())?;
    for doc in &meta.docs {
        encode_doc_op_meta(&mut buf, doc)?;
    }
    Ok(buf)
}

/// Decodes an [`EventBlockMeta`] from versioned canonical binary bytes with bounded length checks.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if version, ordering, framing, or trailing bytes fail.
pub fn decode_event_block_meta(bytes: &[u8]) -> Result<EventBlockMeta, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != EVENT_BLOCK_META_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported EventBlockMeta wire version {version}"
        )));
    }
    let cid = Cid(reader.read_array::<32>()?);
    let hlc_ts = Hlc::from_bytes(reader.read_array::<10>()?);
    let node_id = NodeId(reader.read_array::<32>()?);
    let parent_count = reader.read_u32()? as usize;
    let parents = read_cid_vec(&mut reader, parent_count, true)?;
    let doc_count = reader.read_u32()?;
    let entry_count = reader.read_u32()? as usize;
    if entry_count
        .checked_mul(42)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut docs = Vec::with_capacity(entry_count);
    let mut prev_key: Option<(String, String)> = None;
    for _ in 0..entry_count {
        let doc = decode_doc_op_meta(&mut reader)?;
        let key = (doc.collection.clone(), doc.doc_id.clone());
        if prev_key.as_ref().is_some_and(|p| p >= &key) {
            return Err(CoreError::InvalidEncoding(
                "EventBlockMeta docs must be strictly sorted by (collection, doc_id)".to_string(),
            ));
        }
        prev_key = Some(key);
        docs.push(doc);
    }
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in EventBlockMeta payload".to_string(),
        ));
    }
    Ok(EventBlockMeta {
        cid,
        hlc_ts,
        node_id,
        parents,
        doc_count,
        docs,
    })
}

/// Encodes an [`EventBlock`]'s `doc_count`, per-document `(id, opt_scope, op_tag, salt,
/// doc_op_bytes)`, and optional [`DocsMerkleProof`] into canonical v1 `_loam_history_log.ops_blob`.
pub(crate) fn encode_block_ops_blob(
    doc_count: u32,
    mutations: &BTreeMap<Id, DocOp>,
    scopes: &BTreeMap<Id, String>,
    payload_salts: &BTreeMap<Id, [u8; 16]>,
    merkle_proof: Option<&DocsMerkleProof>,
) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::new();
    put_u32(&mut buf, doc_count);
    put_len(&mut buf, mutations.len())?;
    for (id, op) in mutations {
        put_str(&mut buf, id.collection())?;
        put_str(&mut buf, id.as_str())?;
        match scopes.get(id) {
            None => buf.push(0),
            Some(scope) => {
                if scope.is_empty() {
                    return Err(CoreError::InvalidEncoding(
                        "EventBlock scope cannot be empty".to_string(),
                    ));
                }
                buf.push(1);
                put_str(&mut buf, scope)?;
            }
        }
        if matches!(op, DocOp::DeleteDoc) {
            buf.push(DOC_OP_TAG_DELETE_DOC);
        } else {
            let salt = payload_salts.get(id).ok_or_else(|| {
                CoreError::InvalidEncoding(format!(
                    "missing payload_salt for '{}:{}'",
                    id.collection(),
                    id.as_str()
                ))
            })?;
            let mut op_bytes = Vec::new();
            encode_doc_op(&mut op_bytes, op)?;
            buf.push(match op {
                DocOp::Upsert(_) => DOC_OP_TAG_UPSERT,
                DocOp::Patch { .. } => DOC_OP_TAG_PATCH,
                DocOp::DeleteDoc => unreachable!(),
            });
            buf.extend_from_slice(salt);
            put_bytes(&mut buf, &op_bytes)?;
        }
    }
    match merkle_proof {
        None => buf.push(0),
        Some(proof) => {
            buf.push(1);
            encode_merkle_proof(&mut buf, proof)?;
        }
    }
    Ok(buf)
}

#[allow(clippy::type_complexity)]
pub(crate) fn decode_block_ops_blob(
    bytes: &[u8],
) -> Result<
    (
        u32,
        BTreeMap<Id, DocOp>,
        BTreeMap<Id, String>,
        BTreeMap<Id, [u8; 16]>,
        Option<DocsMerkleProof>,
    ),
    CoreError,
> {
    let mut reader = BinaryReader::new(bytes);
    let doc_count = reader.read_u32()?;
    let entry_count = reader.read_u32()? as usize;
    if entry_count
        .checked_mul(10)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut mutations = BTreeMap::new();
    let mut scopes = BTreeMap::new();
    let mut payload_salts = BTreeMap::new();
    let mut prev_id: Option<Id> = None;
    for _ in 0..entry_count {
        let collection = reader.read_str()?;
        let doc_id = reader.read_str()?;
        let key = Id::raw(collection, doc_id);
        if prev_id.as_ref().is_some_and(|p| p >= &key) {
            return Err(CoreError::InvalidEncoding(
                "EventBlock mutation keys must be strictly sorted and deduplicated".to_string(),
            ));
        }
        prev_id = Some(key.clone());
        match reader.read_u8()? {
            0 => {}
            1 => {
                let s = reader.read_str()?;
                if s.is_empty() {
                    return Err(CoreError::InvalidEncoding(
                        "EventBlock scope cannot be empty".to_string(),
                    ));
                }
                scopes.insert(key.clone(), s);
            }
            other => {
                return Err(CoreError::InvalidEncoding(format!(
                    "invalid optional scope flag {other}"
                )));
            }
        }
        let op_tag = reader.read_u8()?;
        if op_tag == DOC_OP_TAG_DELETE_DOC {
            mutations.insert(key, DocOp::DeleteDoc);
        } else {
            let salt = reader.read_array::<16>()?;
            let op_bytes = reader.read_vec()?;
            let op = decode_doc_op(&op_bytes)?;
            let actual_tag = match &op {
                DocOp::DeleteDoc => DOC_OP_TAG_DELETE_DOC,
                DocOp::Upsert(_) => DOC_OP_TAG_UPSERT,
                DocOp::Patch { .. } => DOC_OP_TAG_PATCH,
            };
            if actual_tag != op_tag {
                return Err(CoreError::InvalidEncoding(
                    "EventBlock entry op_tag disagrees with DocOp payload".to_string(),
                ));
            }
            payload_salts.insert(key.clone(), salt);
            mutations.insert(key, op);
        }
    }
    let merkle_proof = match reader.read_u8()? {
        0 => None,
        1 => Some(decode_merkle_proof(&mut reader)?),
        other => {
            return Err(CoreError::InvalidEncoding(format!(
                "invalid merkle_proof flag {other}"
            )));
        }
    };
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in ops_blob".to_string(),
        ));
    }
    Ok((doc_count, mutations, scopes, payload_salts, merkle_proof))
}

/// Encodes a canonical **Document** mutation map into deterministic binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if any collection count or payload exceeds `u32::MAX`.
pub fn encode_mutations(mutations: &BTreeMap<Id, DocOp>) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::new();
    put_len(&mut buf, mutations.len())?;
    for (key, op) in mutations {
        put_str(&mut buf, key.collection())?;
        put_str(&mut buf, key.as_str())?;
        encode_doc_op(&mut buf, op)?;
    }
    Ok(buf)
}

/// Decodes a canonical **Document** mutation map from binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if malformed or containing trailing bytes.
pub fn decode_mutations(bytes: &[u8]) -> Result<BTreeMap<Id, DocOp>, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let count = reader.read_u32()? as usize;
    if count
        .checked_mul(9)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut map = BTreeMap::new();
    let mut prev_id: Option<Id> = None;
    for _ in 0..count {
        let collection = reader.read_str()?;
        let id = reader.read_str()?;
        let key = Id::raw(collection, id);
        if prev_id.as_ref().is_some_and(|p| p >= &key) {
            return Err(CoreError::InvalidEncoding(
                "EventBlock mutation keys must be strictly sorted and deduplicated".to_string(),
            ));
        }
        prev_id = Some(key.clone());
        let op = decode_doc_op_from_reader(&mut reader)?;
        map.insert(key, op);
    }
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in ops_blob".to_string(),
        ));
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::{
        BinaryReader, DOC_OP_TAG_PATCH, EVENT_BLOCK_BATCH_WIRE_VERSION,
        EVENT_BLOCK_META_WIRE_VERSION, EVENT_BLOCK_WIRE_VERSION, FRONTIER_WIRE_VERSION,
        decode_doc_op_meta, decode_event_block, decode_event_block_meta, decode_event_blocks,
        decode_frontier, decode_merkle_proof, decode_parents, put_str,
    };
    use crate::CoreError;

    #[test]
    fn decode_parents_rejects_oversized_length_prefix_without_oom() {
        let err = decode_parents(&u32::MAX.to_be_bytes())
            .expect_err("truncated u32::MAX parent count must fail without allocating");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));
    }

    #[test]
    fn decode_frontier_rejects_oversized_length_prefix_without_oom() {
        let mut bytes = vec![FRONTIER_WIRE_VERSION];
        bytes.extend_from_slice(&u32::MAX.to_be_bytes());
        let err = decode_frontier(&bytes)
            .expect_err("truncated u32::MAX frontier count must fail without allocating");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));
    }

    #[test]
    fn decode_event_blocks_rejects_oversized_length_prefix_without_oom() {
        let mut bytes = vec![EVENT_BLOCK_BATCH_WIRE_VERSION];
        bytes.extend_from_slice(&u32::MAX.to_be_bytes());
        let err = decode_event_blocks(&bytes)
            .expect_err("truncated u32::MAX batch count must fail without allocating");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));
    }

    #[test]
    fn decode_merkle_proof_rejects_oversized_length_prefix_without_oom() {
        let err = decode_merkle_proof(&mut BinaryReader::new(&u32::MAX.to_be_bytes()))
            .expect_err("truncated u32::MAX leaf index count must fail without allocating");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));

        let mut sib_oom = Vec::new();
        sib_oom.extend_from_slice(&0u32.to_be_bytes());
        sib_oom.extend_from_slice(&u32::MAX.to_be_bytes());
        let err = decode_merkle_proof(&mut BinaryReader::new(&sib_oom))
            .expect_err("truncated u32::MAX sibling count must fail without allocating");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));
    }

    #[test]
    fn decode_event_block_meta_and_single_reject_oversized_length_prefixes_without_oom() {
        let mut meta = vec![EVENT_BLOCK_META_WIRE_VERSION];
        meta.extend_from_slice(&[0u8; 32]); // cid
        meta.extend_from_slice(&[0u8; 10]); // hlc_ts
        meta.extend_from_slice(&[0u8; 32]); // node_id
        meta.extend_from_slice(&0u32.to_be_bytes()); // parents
        meta.extend_from_slice(&1u32.to_be_bytes()); // doc_count
        meta.extend_from_slice(&u32::MAX.to_be_bytes()); // entry_count
        assert!(matches!(
            decode_event_block_meta(&meta),
            Err(CoreError::InvalidEncoding(_))
        ));

        let mut single = vec![EVENT_BLOCK_WIRE_VERSION];
        single.extend_from_slice(&[0u8; 32]); // cid
        single.extend_from_slice(&[0u8; 10]); // hlc_ts
        single.extend_from_slice(&[0u8; 32]); // node_id
        single.extend_from_slice(&u32::MAX.to_be_bytes()); // parent_count
        assert!(matches!(
            decode_event_block(&single),
            Err(CoreError::InvalidEncoding(_))
        ));
    }

    #[test]
    fn decode_doc_op_meta_rejects_oversized_inner_counts_without_oom() {
        let mut prefix = Vec::new();
        put_str(&mut prefix, "tasks").unwrap();
        put_str(&mut prefix, "t1").unwrap();
        prefix.push(0); // scope = None
        prefix.push(DOC_OP_TAG_PATCH);

        // field_count = u32::MAX
        let mut bad_fields = prefix.clone();
        bad_fields.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_doc_op_meta(&mut BinaryReader::new(&bad_fields)),
            Err(CoreError::InvalidEncoding(_))
        ));

        // op_count = u32::MAX inside MapDelta
        let mut bad_ops = prefix.clone();
        bad_ops.extend_from_slice(&1u32.to_be_bytes()); // field_count
        put_str(&mut bad_ops, "meta").unwrap();
        bad_ops.push(2); // FieldOpMeta::MapDelta
        bad_ops.push(0); // ensure_map = false
        bad_ops.extend_from_slice(&u32::MAX.to_be_bytes()); // op_count
        assert!(matches!(
            decode_doc_op_meta(&mut BinaryReader::new(&bad_ops)),
            Err(CoreError::InvalidEncoding(_))
        ));

        // parent_count = u32::MAX inside MapKeyOpMeta
        let mut bad_parents = prefix;
        bad_parents.extend_from_slice(&1u32.to_be_bytes()); // field_count
        put_str(&mut bad_parents, "meta").unwrap();
        bad_parents.push(2); // FieldOpMeta::MapDelta
        bad_parents.push(0); // ensure_map = false
        bad_parents.extend_from_slice(&1u32.to_be_bytes()); // op_count
        bad_parents.extend_from_slice(&[0x11; 16]); // key_hash
        bad_parents.extend_from_slice(&u32::MAX.to_be_bytes()); // parent_count
        assert!(matches!(
            decode_doc_op_meta(&mut BinaryReader::new(&bad_parents)),
            Err(CoreError::InvalidEncoding(_))
        ));
    }
}
