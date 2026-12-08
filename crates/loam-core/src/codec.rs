use std::collections::BTreeMap;

use crate::error::CoreError;
use crate::map::{LoamMap, MapDelta, MapKey, MapOp, check_map_depth};
use crate::model::{Cid, DocOp, Id, Value};

const MAP_BLOB_VERSION: u8 = 1;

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
    for _ in 0..count {
        let key = decode_map_key(reader)?;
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
        VALUE_TAG_REAL => Ok(Value::Real(f64::from_bits(reader.read_u64()?))),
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
    for _ in 0..count {
        let key = decode_map_key(reader)?;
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
    let mut buf = Vec::with_capacity(4 + parents.len() * 32);
    put_len(&mut buf, parents.len())?;
    for parent in parents {
        buf.extend_from_slice(&parent.0);
    }
    Ok(buf)
}

/// Decodes a parent CID list from canonical binary bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if truncated or containing trailing bytes.
pub fn decode_parents(bytes: &[u8]) -> Result<Vec<Cid>, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let count = reader.read_u32()? as usize;
    if count
        .checked_mul(32)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(Cid(reader.read_array::<32>()?));
    }
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in parents_blob".to_string(),
        ));
    }
    Ok(out)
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
    for _ in 0..field_count {
        let field_name = reader.read_str()?;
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
    for _ in 0..count {
        let collection = reader.read_str()?;
        let id = reader.read_str()?;
        let op = match reader.read_u8()? {
            DOC_OP_TAG_DELETE_DOC => DocOp::DeleteDoc,
            DOC_OP_TAG_UPSERT => DocOp::Upsert(decode_fields(&mut reader)?),
            DOC_OP_TAG_PATCH => {
                let fields = decode_fields(&mut reader)?;
                let map_count = reader.read_u32()? as usize;
                let mut maps = BTreeMap::new();
                for _ in 0..map_count {
                    let field_name = reader.read_str()?;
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
        map.insert(Id::raw(collection, id), op);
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
    use super::decode_parents;
    use crate::CoreError;

    #[test]
    fn decode_parents_rejects_oversized_length_prefix_without_oom() {
        let err = decode_parents(&u32::MAX.to_be_bytes())
            .expect_err("truncated u32::MAX parent count must fail without allocating");
        assert!(matches!(err, CoreError::InvalidEncoding(_)));
    }
}
