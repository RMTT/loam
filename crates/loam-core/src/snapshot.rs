//! Canonical replica-exported [`SnapshotBlock`] baseline format, validation, and binary codec.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::clock::{Hlc, LwwStamp, NodeId};
use crate::codec::{
    BinaryReader, decode_map_key, decode_value, encode_map_key, encode_value, put_len, put_str,
    read_cid_vec,
};
use crate::error::CoreError;
use crate::map::{MapKey, check_map_depth};
use crate::model::{Cid, Value};

/// Wire format version for canonical [`SnapshotBlock`] frames.
pub const SNAPSHOT_WIRE_VERSION: u8 = 1;

/// Maximum total [`SnapshotMapEntry`] nodes permitted when decoding a [`SnapshotBlock`].
pub const MAX_SNAPSHOT_MAP_ENTRIES: usize = 4_000_000;

const SNAP_MAP_HAS_SCALAR: u8 = 1 << 0;
const SNAP_MAP_HAS_TOMBSTONE: u8 = 1 << 1;
const SNAP_MAP_HAS_MAP_STAMP: u8 = 1 << 2;
const SNAP_MAP_HAS_ENTRIES: u8 = 1 << 3;
const SNAP_MAP_KNOWN_MASK: u8 =
    SNAP_MAP_HAS_SCALAR | SNAP_MAP_HAS_TOMBSTONE | SNAP_MAP_HAS_MAP_STAMP | SNAP_MAP_HAS_ENTRIES;

/// Winning `(LwwStamp, is_stable)` metadata stored inside a [`SnapshotBlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotStamp {
    /// Winning `(hlc_ts, node_id)` LWW stamp.
    pub stamp: LwwStamp,
    /// Whether this stamp is **Causally Stable** (`true` at snapshot export time).
    pub is_stable: bool,
}

/// Winning scalar (or `Null`) field value and stamp inside a [`SnapshotDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotField {
    /// Winning `(hlc_ts, node_id)` LWW stamp.
    pub stamp: LwwStamp,
    /// Whether this field value is **Causally Stable** (`true` at snapshot export time).
    pub is_stable: bool,
    /// Winning field [`Value`].
    pub value: Value,
}

/// Recursive per-key CRDT state for a [`crate::LoamMap`] field or nested key inside a
/// [`SnapshotDocument`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMapEntry {
    /// Winning scalar (or `Value::Null`) overwrite at this key, if any.
    pub scalar: Option<SnapshotField>,
    /// Surviving per-key deletion tombstone watermark, if any.
    pub tombstone: Option<SnapshotStamp>,
    /// Existence stamp of this nested map itself, if any.
    pub map_stamp: Option<SnapshotStamp>,
    /// Child key entries in canonical [`MapKey`] order.
    pub entries: BTreeMap<MapKey, Self>,
}

impl SnapshotMapEntry {
    fn is_empty_node(&self) -> bool {
        self.scalar.is_none()
            && self.tombstone.is_none()
            && self.map_stamp.is_none()
            && self.entries.is_empty()
    }

    fn validate(&self, depth: usize, horizon_hlc: Hlc, context: &str) -> Result<(), CoreError> {
        check_map_depth(depth, "SnapshotMapEntry")?;
        if self.is_empty_node() {
            return Err(CoreError::InvalidEncoding(format!(
                "SnapshotMapEntry at '{context}' cannot be empty"
            )));
        }
        if let Some(scalar) = &self.scalar {
            if matches!(scalar.value, Value::Map(_)) {
                return Err(CoreError::InvalidEncoding(format!(
                    "SnapshotMapEntry scalar at '{context}' cannot hold Value::Map"
                )));
            }
            validate_snapshot_stamp(scalar.stamp, scalar.is_stable, horizon_hlc, context)?;
        }
        if let Some(tomb) = self.tombstone {
            validate_snapshot_stamp(tomb.stamp, tomb.is_stable, horizon_hlc, context)?;
        }
        if let Some(ms) = self.map_stamp {
            validate_snapshot_stamp(ms.stamp, ms.is_stable, horizon_hlc, context)?;
        }
        for child in self.entries.values() {
            child.validate(depth + 1, horizon_hlc, context)?;
        }
        Ok(())
    }
}

/// Compacted CRDT state for one **Document** inside a [`SnapshotCollection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDocument {
    /// **Document** `_id` primary key.
    pub doc_id: String,
    /// Winning scalar fields keyed by field name.
    pub fields: BTreeMap<String, SnapshotField>,
    /// Recursive `LoamMap` CRDT field states keyed by field name.
    pub map_fields: BTreeMap<String, SnapshotMapEntry>,
    /// Optional **Document** tombstone watermark retained inside the snapshot, if any.
    pub tombstone: Option<SnapshotStamp>,
}

/// Compacted **Document**s belonging to one replicated **Collection** inside a [`SnapshotBlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCollection {
    /// Replicated **Collection** name.
    pub collection: String,
    /// Documents sorted strictly ascending by `doc_id`.
    pub documents: Vec<SnapshotDocument>,
}

/// Immutable baseline exported by a synced replica at a **Stability Horizon** (`horizon_hlc`),
/// capturing compacted stable **Collection** state, frontier CIDs, and
/// **Compacted Boundary Anchor**s for cold-starting or fast-forwarding replicas.
///
/// # Examples
///
/// ```
/// use loam_core::{
///     Cid, Hlc, SNAPSHOT_WIRE_VERSION, SnapshotBlock, decode_snapshot_block,
///     encode_snapshot_block,
/// };
///
/// let snap = SnapshotBlock {
///     version: SNAPSHOT_WIRE_VERSION,
///     horizon_hlc: Hlc::new(1_000, 0),
///     frontier: vec![Cid([1u8; 32])],
///     boundary_anchors: vec![Cid([2u8; 32])],
///     collections: Vec::new(),
/// };
/// let bytes = encode_snapshot_block(&snap).unwrap();
/// assert_eq!(decode_snapshot_block(&bytes).unwrap(), snap);
/// assert_eq!(snap.sha256().unwrap().len(), 32);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotBlock {
    /// Wire format version (`SNAPSHOT_WIRE_VERSION = 1`).
    pub version: u8,
    /// **Stability Horizon** timestamp captured by this snapshot (`> Hlc::ZERO`).
    pub horizon_hlc: Hlc,
    /// Strictly ascending, deduplicated snapshot frontier [`Cid`]s.
    pub frontier: Vec<Cid>,
    /// Strictly ascending, deduplicated **Compacted Boundary Anchor** [`Cid`]s referenced by
    /// surviving post-horizon blocks.
    pub boundary_anchors: Vec<Cid>,
    /// Replicated **Collection**s sorted strictly ascending by `collection` name.
    pub collections: Vec<SnapshotCollection>,
}

impl SnapshotBlock {
    /// Validates structural, canonical ordering, and horizon/stability invariants on this
    /// [`SnapshotBlock`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `version != SNAPSHOT_WIRE_VERSION`,
    /// `horizon_hlc == Hlc::ZERO`, any list is unsorted/duplicated, any stamp has
    /// `hlc_ts > horizon_hlc` or `is_stable == false`, or nesting exceeds [`crate::MAX_MAP_DEPTH`].
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != SNAPSHOT_WIRE_VERSION {
            return Err(CoreError::InvalidEncoding(format!(
                "unsupported SnapshotBlock version {}",
                self.version
            )));
        }
        if self.horizon_hlc == Hlc::ZERO {
            return Err(CoreError::InvalidEncoding(
                "SnapshotBlock horizon_hlc must be > Hlc::ZERO".to_string(),
            ));
        }
        if !self.frontier.windows(2).all(|w| w[0] < w[1]) {
            return Err(CoreError::InvalidEncoding(
                "SnapshotBlock frontier CIDs must be strictly sorted and deduplicated".to_string(),
            ));
        }
        if !self.boundary_anchors.windows(2).all(|w| w[0] < w[1]) {
            return Err(CoreError::InvalidEncoding(
                "SnapshotBlock boundary_anchors must be strictly sorted and deduplicated"
                    .to_string(),
            ));
        }
        if !self
            .collections
            .windows(2)
            .all(|w| w[0].collection < w[1].collection)
        {
            return Err(CoreError::InvalidEncoding(
                "SnapshotBlock collections must be strictly sorted and deduplicated".to_string(),
            ));
        }
        for col in &self.collections {
            if col.collection.is_empty() {
                return Err(CoreError::InvalidEncoding(
                    "SnapshotBlock collection name cannot be empty".to_string(),
                ));
            }
            if !col.documents.windows(2).all(|w| w[0].doc_id < w[1].doc_id) {
                return Err(CoreError::InvalidEncoding(format!(
                    "SnapshotBlock documents in '{}' must be strictly sorted and deduplicated",
                    col.collection
                )));
            }
            for doc in &col.documents {
                if doc.doc_id.is_empty() {
                    return Err(CoreError::InvalidEncoding(format!(
                        "SnapshotBlock document id in '{}' cannot be empty",
                        col.collection
                    )));
                }
                if doc.fields.is_empty() && doc.map_fields.is_empty() && doc.tombstone.is_none() {
                    return Err(CoreError::InvalidEncoding(format!(
                        "SnapshotDocument '{}:{}' cannot be completely empty",
                        col.collection, doc.doc_id
                    )));
                }
                for (key, field) in &doc.fields {
                    if doc.map_fields.contains_key(key) {
                        return Err(CoreError::InvalidEncoding(format!(
                            "SnapshotDocument '{}:{}' field '{key}' cannot appear in both fields and map_fields",
                            col.collection, doc.doc_id
                        )));
                    }
                    if matches!(field.value, Value::Map(_)) {
                        return Err(CoreError::InvalidEncoding(format!(
                            "SnapshotDocument '{}:{}' scalar field '{key}' cannot hold Value::Map",
                            col.collection, doc.doc_id
                        )));
                    }
                    validate_snapshot_stamp_lazy(
                        field.stamp,
                        field.is_stable,
                        self.horizon_hlc,
                        || format!("{}:{}.{key}", col.collection, doc.doc_id),
                    )?;
                }
                for (key, entry) in &doc.map_fields {
                    if entry.is_empty_node()
                        || entry
                            .scalar
                            .as_ref()
                            .is_some_and(|s| matches!(s.value, Value::Map(_)))
                    {
                        let ctx = format!("{}:{}.{key}", col.collection, doc.doc_id);
                        entry.validate(0, self.horizon_hlc, &ctx)?;
                    } else {
                        entry.validate_lazy(0, self.horizon_hlc, || {
                            format!("{}:{}.{key}", col.collection, doc.doc_id)
                        })?;
                    }
                }
                if let Some(tomb) = doc.tombstone {
                    validate_snapshot_stamp_lazy(
                        tomb.stamp,
                        tomb.is_stable,
                        self.horizon_hlc,
                        || format!("{}:{}.tombstone", col.collection, doc.doc_id),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Encodes this [`SnapshotBlock`] canonically and computes its 32-byte SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if validation or binary encoding fails.
    pub fn sha256(&self) -> Result<[u8; 32], CoreError> {
        let bytes = encode_snapshot_block(self)?;
        Ok(Sha256::digest(&bytes).into())
    }
}

fn validate_snapshot_stamp_lazy(
    stamp: LwwStamp,
    is_stable: bool,
    horizon_hlc: Hlc,
    context: impl FnOnce() -> String,
) -> Result<(), CoreError> {
    if !is_stable {
        return Err(CoreError::InvalidEncoding(format!(
            "SnapshotBlock stamp at '{}' must have is_stable == true",
            context()
        )));
    }
    if stamp.hlc_ts > horizon_hlc {
        return Err(CoreError::InvalidEncoding(format!(
            "SnapshotBlock stamp at '{}' ({:?}) exceeds horizon_hlc ({horizon_hlc:?})",
            context(),
            stamp.hlc_ts
        )));
    }
    Ok(())
}

fn validate_snapshot_stamp(
    stamp: LwwStamp,
    is_stable: bool,
    horizon_hlc: Hlc,
    context: &str,
) -> Result<(), CoreError> {
    validate_snapshot_stamp_lazy(stamp, is_stable, horizon_hlc, || context.to_string())
}

impl SnapshotMapEntry {
    fn validate_lazy(
        &self,
        depth: usize,
        horizon_hlc: Hlc,
        context: impl FnOnce() -> String + Copy,
    ) -> Result<(), CoreError> {
        check_map_depth(depth, "SnapshotMapEntry")?;
        if self.is_empty_node() {
            return Err(CoreError::InvalidEncoding(format!(
                "SnapshotMapEntry at '{}' cannot be empty",
                context()
            )));
        }
        if let Some(scalar) = &self.scalar {
            if matches!(scalar.value, Value::Map(_)) {
                return Err(CoreError::InvalidEncoding(format!(
                    "SnapshotMapEntry scalar at '{}' cannot hold Value::Map",
                    context()
                )));
            }
            validate_snapshot_stamp_lazy(scalar.stamp, scalar.is_stable, horizon_hlc, context)?;
        }
        if let Some(tomb) = self.tombstone {
            validate_snapshot_stamp_lazy(tomb.stamp, tomb.is_stable, horizon_hlc, context)?;
        }
        if let Some(ms) = self.map_stamp {
            validate_snapshot_stamp_lazy(ms.stamp, ms.is_stable, horizon_hlc, context)?;
        }
        for child in self.entries.values() {
            child.validate_lazy(depth + 1, horizon_hlc, context)?;
        }
        Ok(())
    }
}

/// Verifies the 11-byte [`SnapshotBlock`] header (`version == SNAPSHOT_WIRE_VERSION` and
/// `horizon_hlc == expected_horizon_hlc`) without decoding collections.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the header is truncated, has an unsupported version,
/// or disagrees with `expected_horizon_hlc`.
pub fn verify_snapshot_block_header(
    expected_horizon_hlc: Hlc,
    bytes: &[u8],
) -> Result<(), CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != SNAPSHOT_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported SnapshotBlock wire version {version}"
        )));
    }
    let horizon_hlc = Hlc::from_bytes(reader.read_array::<10>()?);
    if horizon_hlc == Hlc::ZERO || horizon_hlc != expected_horizon_hlc {
        return Err(CoreError::InvalidEncoding(format!(
            "SnapshotBlock header horizon_hlc {horizon_hlc:?} does not match expected {expected_horizon_hlc:?}"
        )));
    }
    Ok(())
}

/// Encodes a [`SnapshotBlock`] into canonical binary wire bytes (`SNAPSHOT_WIRE_VERSION = 1`).
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `block` fails validation or exceeds binary limits.
pub fn encode_snapshot_block(block: &SnapshotBlock) -> Result<Vec<u8>, CoreError> {
    block.validate()?;
    let mut buf = Vec::new();
    buf.push(block.version);
    buf.extend_from_slice(&block.horizon_hlc.to_bytes());
    encode_cid_list(&mut buf, &block.frontier)?;
    encode_cid_list(&mut buf, &block.boundary_anchors)?;
    put_len(&mut buf, block.collections.len())?;
    for col in &block.collections {
        put_str(&mut buf, &col.collection)?;
        put_len(&mut buf, col.documents.len())?;
        for doc in &col.documents {
            put_str(&mut buf, &doc.doc_id)?;
            put_len(&mut buf, doc.fields.len())?;
            for (name, field) in &doc.fields {
                put_str(&mut buf, name)?;
                encode_snapshot_stamp(
                    &mut buf,
                    SnapshotStamp {
                        stamp: field.stamp,
                        is_stable: field.is_stable,
                    },
                );
                encode_value(&mut buf, &field.value)?;
            }
            put_len(&mut buf, doc.map_fields.len())?;
            for (name, entry) in &doc.map_fields {
                put_str(&mut buf, name)?;
                encode_snapshot_map_entry(&mut buf, entry, 0)?;
            }
            match doc.tombstone {
                None => buf.push(0),
                Some(tomb) => {
                    buf.push(1);
                    encode_snapshot_stamp(&mut buf, tomb);
                }
            }
        }
    }
    Ok(buf)
}

/// Decodes and validates a [`SnapshotBlock`] from canonical binary wire bytes.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the frame is malformed, unsorted, contains unstable
/// or post-horizon stamps, exceeds depth or remaining-byte bounds, or contains trailing bytes.
pub fn decode_snapshot_block(bytes: &[u8]) -> Result<SnapshotBlock, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != SNAPSHOT_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported SnapshotBlock wire version {version}"
        )));
    }
    let horizon_hlc = Hlc::from_bytes(reader.read_array::<10>()?);
    if horizon_hlc == Hlc::ZERO {
        return Err(CoreError::InvalidEncoding(
            "SnapshotBlock horizon_hlc must be > Hlc::ZERO".to_string(),
        ));
    }
    let frontier_count = reader.read_u32()? as usize;
    let frontier = read_cid_vec(&mut reader, frontier_count, true)?;
    let anchor_count = reader.read_u32()? as usize;
    let boundary_anchors = read_cid_vec(&mut reader, anchor_count, true)?;

    let col_count = reader.read_u32()? as usize;
    check_remaining_for_items(&reader, col_count, 8, "SnapshotBlock collections")?;
    let mut total_map_entries = 0usize;
    let mut collections = Vec::with_capacity(col_count);
    let mut prev_col: Option<String> = None;
    for _ in 0..col_count {
        let collection = reader.read_str()?;
        if collection.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "SnapshotBlock collection name cannot be empty".to_string(),
            ));
        }
        if prev_col
            .as_deref()
            .is_some_and(|p| p >= collection.as_str())
        {
            return Err(CoreError::InvalidEncoding(
                "SnapshotBlock collections must be strictly sorted and deduplicated".to_string(),
            ));
        }
        prev_col = Some(collection.clone());

        let doc_count = reader.read_u32()? as usize;
        check_remaining_for_items(&reader, doc_count, 13, "SnapshotBlock documents")?;
        let mut documents = Vec::with_capacity(doc_count);
        let mut prev_doc_id: Option<String> = None;
        for _ in 0..doc_count {
            let doc_id = reader.read_str()?;
            if doc_id.is_empty() {
                return Err(CoreError::InvalidEncoding(
                    "SnapshotBlock doc_id cannot be empty".to_string(),
                ));
            }
            if prev_doc_id.as_deref().is_some_and(|p| p >= doc_id.as_str()) {
                return Err(CoreError::InvalidEncoding(
                    "SnapshotBlock documents must be strictly sorted and deduplicated".to_string(),
                ));
            }
            prev_doc_id = Some(doc_id.clone());

            let field_count = reader.read_u32()? as usize;
            check_remaining_for_items(&reader, field_count, 48, "SnapshotDocument fields")?;
            let mut fields = BTreeMap::new();
            let mut prev_field: Option<String> = None;
            for _ in 0..field_count {
                let name = reader.read_str()?;
                if prev_field.as_deref().is_some_and(|p| p >= name.as_str()) {
                    return Err(CoreError::InvalidEncoding(
                        "SnapshotDocument fields must be strictly sorted and deduplicated"
                            .to_string(),
                    ));
                }
                prev_field = Some(name.clone());
                let st = decode_snapshot_stamp(&mut reader)?;
                validate_snapshot_stamp(st.stamp, st.is_stable, horizon_hlc, &name)?;
                let value = decode_value(&mut reader)?;
                if matches!(value, Value::Map(_)) {
                    return Err(CoreError::InvalidEncoding(format!(
                        "SnapshotDocument scalar field '{name}' cannot hold Value::Map"
                    )));
                }
                fields.insert(
                    name,
                    SnapshotField {
                        stamp: st.stamp,
                        is_stable: st.is_stable,
                        value,
                    },
                );
            }

            let map_count = reader.read_u32()? as usize;
            check_remaining_for_items(&reader, map_count, 5, "SnapshotDocument map_fields")?;
            let mut map_fields = BTreeMap::new();
            let mut prev_map_field: Option<String> = None;
            for _ in 0..map_count {
                let name = reader.read_str()?;
                if prev_map_field
                    .as_deref()
                    .is_some_and(|p| p >= name.as_str())
                {
                    return Err(CoreError::InvalidEncoding(
                        "SnapshotDocument map_fields must be strictly sorted and deduplicated"
                            .to_string(),
                    ));
                }
                if fields.contains_key(&name) {
                    return Err(CoreError::InvalidEncoding(format!(
                        "SnapshotDocument field '{name}' appears in both fields and map_fields"
                    )));
                }
                prev_map_field = Some(name.clone());
                let entry = decode_snapshot_map_entry(
                    &mut reader,
                    0,
                    horizon_hlc,
                    &name,
                    &mut total_map_entries,
                )?;
                map_fields.insert(name, entry);
            }

            let tombstone = match reader.read_u8()? {
                0 => None,
                1 => {
                    let st = decode_snapshot_stamp(&mut reader)?;
                    validate_snapshot_stamp(st.stamp, st.is_stable, horizon_hlc, "tombstone")?;
                    Some(st)
                }
                other => {
                    return Err(CoreError::InvalidEncoding(format!(
                        "invalid SnapshotDocument tombstone flag {other}"
                    )));
                }
            };

            if fields.is_empty() && map_fields.is_empty() && tombstone.is_none() {
                return Err(CoreError::InvalidEncoding(format!(
                    "SnapshotDocument '{collection}:{doc_id}' cannot be completely empty"
                )));
            }

            documents.push(SnapshotDocument {
                doc_id,
                fields,
                map_fields,
                tombstone,
            });
        }
        collections.push(SnapshotCollection {
            collection,
            documents,
        });
    }

    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in SnapshotBlock".to_string(),
        ));
    }

    Ok(SnapshotBlock {
        version,
        horizon_hlc,
        frontier,
        boundary_anchors,
        collections,
    })
}

fn check_remaining_for_items(
    reader: &BinaryReader<'_>,
    count: usize,
    min_bytes_per_item: usize,
    label: &str,
) -> Result<(), CoreError> {
    if count
        .checked_mul(min_bytes_per_item)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding(format!(
            "{label} count {count} exceeds remaining payload bytes"
        )));
    }
    Ok(())
}

fn encode_cid_list(buf: &mut Vec<u8>, cids: &[Cid]) -> Result<(), CoreError> {
    put_len(buf, cids.len())?;
    for cid in cids {
        buf.extend_from_slice(&cid.0);
    }
    Ok(())
}

fn encode_snapshot_stamp(buf: &mut Vec<u8>, st: SnapshotStamp) {
    buf.extend_from_slice(&st.stamp.hlc_ts.to_bytes());
    buf.extend_from_slice(&st.stamp.node_id.0);
    buf.push(u8::from(st.is_stable));
}

fn decode_snapshot_stamp(reader: &mut BinaryReader<'_>) -> Result<SnapshotStamp, CoreError> {
    let hlc_ts = Hlc::from_bytes(reader.read_array::<10>()?);
    let node_id = NodeId(reader.read_array::<32>()?);
    let is_stable = match reader.read_u8()? {
        0 => false,
        1 => true,
        other => {
            return Err(CoreError::InvalidEncoding(format!(
                "invalid SnapshotStamp is_stable byte {other}"
            )));
        }
    };
    Ok(SnapshotStamp {
        stamp: LwwStamp::new(hlc_ts, node_id),
        is_stable,
    })
}

fn encode_snapshot_map_entry(
    buf: &mut Vec<u8>,
    entry: &SnapshotMapEntry,
    depth: usize,
) -> Result<(), CoreError> {
    check_map_depth(depth, "SnapshotMapEntry")?;
    let mut mask = 0u8;
    if entry.scalar.is_some() {
        mask |= SNAP_MAP_HAS_SCALAR;
    }
    if entry.tombstone.is_some() {
        mask |= SNAP_MAP_HAS_TOMBSTONE;
    }
    if entry.map_stamp.is_some() {
        mask |= SNAP_MAP_HAS_MAP_STAMP;
    }
    if !entry.entries.is_empty() {
        mask |= SNAP_MAP_HAS_ENTRIES;
    }
    buf.push(mask);
    if let Some(scalar) = &entry.scalar {
        encode_snapshot_stamp(
            buf,
            SnapshotStamp {
                stamp: scalar.stamp,
                is_stable: scalar.is_stable,
            },
        );
        encode_value(buf, &scalar.value)?;
    }
    if let Some(tomb) = entry.tombstone {
        encode_snapshot_stamp(buf, tomb);
    }
    if let Some(ms) = entry.map_stamp {
        encode_snapshot_stamp(buf, ms);
    }
    if !entry.entries.is_empty() {
        put_len(buf, entry.entries.len())?;
        for (k, child) in &entry.entries {
            encode_map_key(buf, k)?;
            encode_snapshot_map_entry(buf, child, depth + 1)?;
        }
    }
    Ok(())
}

fn decode_snapshot_map_entry(
    reader: &mut BinaryReader<'_>,
    depth: usize,
    horizon_hlc: Hlc,
    context: &str,
    budget: &mut usize,
) -> Result<SnapshotMapEntry, CoreError> {
    check_map_depth(depth, "SnapshotMapEntry")?;
    *budget = budget.checked_add(1).ok_or_else(|| {
        CoreError::InvalidEncoding("SnapshotMapEntry count overflowed".to_string())
    })?;
    if *budget > MAX_SNAPSHOT_MAP_ENTRIES {
        return Err(CoreError::InvalidEncoding(format!(
            "SnapshotMapEntry total node count exceeds maximum {MAX_SNAPSHOT_MAP_ENTRIES}"
        )));
    }
    let mask = reader.read_u8()?;
    if (mask & !SNAP_MAP_KNOWN_MASK) != 0 {
        return Err(CoreError::InvalidEncoding(format!(
            "unknown SnapshotMapEntry flags 0x{mask:02x}"
        )));
    }
    if mask == 0 {
        return Err(CoreError::InvalidEncoding(format!(
            "SnapshotMapEntry at '{context}' cannot have empty flags mask 0x00"
        )));
    }
    let scalar = if (mask & SNAP_MAP_HAS_SCALAR) != 0 {
        let st = decode_snapshot_stamp(reader)?;
        validate_snapshot_stamp(st.stamp, st.is_stable, horizon_hlc, context)?;
        let value = decode_value(reader)?;
        if matches!(value, Value::Map(_)) {
            return Err(CoreError::InvalidEncoding(format!(
                "SnapshotMapEntry scalar at '{context}' cannot hold Value::Map"
            )));
        }
        Some(SnapshotField {
            stamp: st.stamp,
            is_stable: st.is_stable,
            value,
        })
    } else {
        None
    };
    let tombstone = if (mask & SNAP_MAP_HAS_TOMBSTONE) != 0 {
        let st = decode_snapshot_stamp(reader)?;
        validate_snapshot_stamp(st.stamp, st.is_stable, horizon_hlc, context)?;
        Some(st)
    } else {
        None
    };
    let map_stamp = if (mask & SNAP_MAP_HAS_MAP_STAMP) != 0 {
        let st = decode_snapshot_stamp(reader)?;
        validate_snapshot_stamp(st.stamp, st.is_stable, horizon_hlc, context)?;
        Some(st)
    } else {
        None
    };
    let mut entries = BTreeMap::new();
    if (mask & SNAP_MAP_HAS_ENTRIES) != 0 {
        let count = reader.read_u32()? as usize;
        if count == 0 {
            return Err(CoreError::InvalidEncoding(
                "SnapshotMapEntry SNAP_MAP_HAS_ENTRIES set with 0 entries".to_string(),
            ));
        }
        check_remaining_for_items(reader, count, 3, "SnapshotMapEntry entries")?;
        let mut prev_key: Option<MapKey> = None;
        for _ in 0..count {
            let key = decode_map_key(reader)?;
            if prev_key.as_ref().is_some_and(|p| p >= &key) {
                return Err(CoreError::InvalidEncoding(
                    "SnapshotMapEntry keys must be strictly sorted and deduplicated".to_string(),
                ));
            }
            prev_key = Some(key.clone());
            let child = decode_snapshot_map_entry(reader, depth + 1, horizon_hlc, context, budget)?;
            entries.insert(key, child);
        }
    }
    Ok(SnapshotMapEntry {
        scalar,
        tombstone,
        map_stamp,
        entries,
    })
}
