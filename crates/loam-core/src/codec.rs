use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::clock::{Hlc, NodeId};
use crate::error::CoreError;
use crate::map::{LoamMap, MapDelta, MapKey, MapOp, check_map_depth};
use crate::model::{Cid, DocOp, EventBlock, Id, Value};

const MAP_BLOB_VERSION: u8 = 1;
const FRONTIER_WIRE_VERSION: u8 = 1;
const EVENT_BLOCK_WIRE_VERSION: u8 = 1;
const EVENT_BLOCK_BATCH_WIRE_VERSION: u8 = 1;
pub(crate) const MIN_EVENT_BLOCK_BODY_BYTES: usize = 32 + 10 + 32 + 4 + 4 + 4;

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
    if !block.parents.windows(2).all(|w| w[0] < w[1]) {
        return Err(CoreError::InvalidEncoding(
            "EventBlock parents must be strictly sorted and deduplicated".to_string(),
        ));
    }
    let ops = encode_mutations(&block.mutations)?;
    let computed_cid =
        EventBlock::compute_cid_from_parts(&block.parents, &ops, block.hlc_ts, block.node_id)?;
    if computed_cid != block.cid {
        return Err(CoreError::CidMismatch);
    }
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
    let mutations = decode_mutations(ops_slice)?;
    let computed_cid = EventBlock::compute_cid_from_parts(&parents, ops_slice, hlc_ts, node_id)?;
    if computed_cid != cid {
        return Err(CoreError::CidMismatch);
    }
    Ok(EventBlock {
        cid,
        parents,
        mutations,
        hlc_ts,
        node_id,
    })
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

/// Verifies the outer envelope framing, header `(cid, hlc_ts)`, strictly ordered `parents_blob`,
/// and canonical SHA-256 `Cid` digest of a single encoded [`EventBlock`] frame without parsing
/// the opaque `ops_bytes` payload.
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
    let node_id = NodeId(reader.read_array::<32>()?);
    let parent_count = reader.read_u32()? as usize;
    let parents = read_cid_vec(&mut reader, parent_count, true)?;
    let ops_len = reader.read_u32()? as usize;
    let ops_slice = reader.read_exact(ops_len)?;
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in EventBlock payload".to_string(),
        ));
    }
    let computed = EventBlock::compute_cid_from_parts(&parents, ops_slice, hlc_ts, node_id)?;
    if computed != cid {
        return Err(CoreError::CidMismatch);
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
        match op {
            DocOp::DeleteDoc => buf.push(DOC_OP_TAG_DELETE_DOC),
            DocOp::Upsert(fields) => {
                buf.push(DOC_OP_TAG_UPSERT);
                encode_fields(&mut buf, fields)?;
            }
            DocOp::Patch { fields, maps } => {
                buf.push(DOC_OP_TAG_PATCH);
                encode_fields(&mut buf, fields)?;
                put_len(&mut buf, maps.len())?;
                for (field_name, delta) in maps {
                    if fields.contains_key(field_name) {
                        return Err(CoreError::InvalidEncoding(format!(
                            "DocOp::Patch field '{field_name}' cannot appear in both fields and maps"
                        )));
                    }
                    put_str(&mut buf, field_name)?;
                    encode_map_delta(&mut buf, delta)?;
                }
            }
        }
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
        let op = match reader.read_u8()? {
            DOC_OP_TAG_DELETE_DOC => DocOp::DeleteDoc,
            DOC_OP_TAG_UPSERT => DocOp::Upsert(decode_fields(&mut reader)?),
            DOC_OP_TAG_PATCH => {
                let fields = decode_fields(&mut reader)?;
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
                    let delta = decode_map_delta(&mut reader)?;
                    maps.insert(field_name, delta);
                }
                DocOp::Patch { fields, maps }
            }
            tag => {
                return Err(CoreError::InvalidEncoding(format!(
                    "unknown DocOp tag {tag}"
                )));
            }
        };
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
        EVENT_BLOCK_BATCH_WIRE_VERSION, FRONTIER_WIRE_VERSION, decode_event_blocks,
        decode_frontier, decode_parents,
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
}
