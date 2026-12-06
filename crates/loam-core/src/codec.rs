use std::collections::BTreeMap;

use crate::error::CoreError;
use crate::model::{Cid, DocOp, Id, Value};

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

/// Encodes a [`Value`] into canonical deterministic bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if a string or byte slice exceeds `u32::MAX` bytes.
pub fn encode_value(buf: &mut Vec<u8>, value: &Value) -> Result<(), CoreError> {
    match value {
        Value::Null => buf.push(0),
        Value::Bool(v) => {
            buf.push(1);
            buf.push(u8::from(*v));
        }
        Value::Integer(v) => {
            buf.push(2);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        Value::Real(v) => {
            buf.push(3);
            put_u64(buf, Value::canonical_f64_bits(*v));
        }
        Value::Text(s) => {
            buf.push(4);
            put_str(buf, s)?;
        }
        Value::Bytes(b) => {
            buf.push(5);
            put_bytes(buf, b)?;
        }
    }
    Ok(())
}

/// Decodes a [`Value`] from a [`BinaryReader`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the tag or payload is malformed.
pub fn decode_value(reader: &mut BinaryReader<'_>) -> Result<Value, CoreError> {
    match reader.read_u8()? {
        0 => Ok(Value::Null),
        1 => match reader.read_u8()? {
            0 => Ok(Value::Bool(false)),
            1 => Ok(Value::Bool(true)),
            other => Err(CoreError::InvalidEncoding(format!(
                "invalid bool byte {other}"
            ))),
        },
        2 => Ok(Value::Integer(reader.read_i64()?)),
        3 => Ok(Value::Real(f64::from_bits(reader.read_u64()?))),
        4 => Ok(Value::Text(reader.read_str()?)),
        5 => Ok(Value::Bytes(reader.read_vec()?)),
        tag => Err(CoreError::InvalidEncoding(format!(
            "unknown Value tag {tag}"
        ))),
    }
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
            DocOp::DeleteDoc => buf.push(0),
            DocOp::Upsert(fields) => {
                buf.push(1);
                put_len(&mut buf, fields.len())?;
                for (field_name, val) in fields {
                    put_str(&mut buf, field_name)?;
                    encode_value(&mut buf, val)?;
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
            0 => DocOp::DeleteDoc,
            1 => {
                let field_count = reader.read_u32()? as usize;
                let mut fields = BTreeMap::new();
                for _ in 0..field_count {
                    let field_name = reader.read_str()?;
                    let val = decode_value(&mut reader)?;
                    fields.insert(field_name, val);
                }
                DocOp::Upsert(fields)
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
