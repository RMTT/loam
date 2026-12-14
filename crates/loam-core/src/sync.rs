//! Sans-I/O RBSR synchronization protocol messages and canonical binary codecs.

use serde::{Deserialize, Serialize};

use crate::codec::{
    BinaryReader, MIN_EVENT_BLOCK_BODY_BYTES, decode_event_block_body, encode_event_block_body,
    put_len, put_u64,
};
use crate::error::CoreError;
use crate::model::EventBlock;
use crate::mst::{EMPTY_ROOT_HASH, MST_KEY_LEN, MstKey};

/// RBSR recursion truncation threshold: divergent **MST** subtrees with strictly fewer than `30`
/// entries emit their raw 42-byte `(hlc_ts, cid)` key list instead of descending further.
pub const RBSR_TRUNCATION_THRESHOLD: u64 = 30;

/// Default maximum number of [`EventBlock`]s packed into a single Phase 3 topological infill
/// message.
pub const DEFAULT_SYNC_CHUNK_BLOCKS: usize = 64;

/// Maximum number of [`ReconcileItem`] entries permitted in a single [`SyncMessage::Step`].
pub const MAX_RECONCILE_ITEMS_PER_MSG: usize = 4_096;

/// Maximum number of `want_keys` permitted in a single [`SyncMessage::Step`].
pub const MAX_WANT_KEYS_PER_MSG: usize = 65_536;

const SYNC_MSG_WIRE_VERSION: u8 = 1;
const SYNC_MSG_TAG_HELLO: u8 = 0;
const SYNC_MSG_TAG_STEP: u8 = 1;
const SYNC_MSG_TAG_DONE: u8 = 2;

const RECONCILE_TAG_SPLIT: u8 = 0;
const RECONCILE_TAG_KEYS: u8 = 1;
const RECONCILE_TAG_NEED_RANGE: u8 = 2;

/// Exclusive-bound key interval `(lower, upper)` over 42-byte [`MstKey`]s.
///
/// `None` denotes an unbounded side (`-inf` or `+inf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KeyInterval {
    /// Exclusive lower bound (`None` = `-inf`).
    pub lower: Option<MstKey>,
    /// Exclusive upper bound (`None` = `+inf`).
    pub upper: Option<MstKey>,
}

impl KeyInterval {
    /// Unbounded interval covering the entire **MST** key space `(-inf, +inf)`.
    pub const ALL: Self = Self {
        lower: None,
        upper: None,
    };

    /// Returns `true` if `lower < upper` whenever both bounds are present.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match (self.lower, self.upper) {
            (Some(lo), Some(hi)) => lo < hi,
            _ => true,
        }
    }

    /// Returns `true` if `key` lies strictly inside `(self.lower, self.upper)`.
    #[must_use]
    pub fn contains(&self, key: MstKey) -> bool {
        self.lower.is_none_or(|lo| key > lo) && self.upper.is_none_or(|hi| key < hi)
    }

    /// Ensures this interval is valid, returning [`CoreError::InvalidEncoding`] otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::KeyInterval;
    ///
    /// assert!(KeyInterval::ALL.validate().is_ok());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `lower >= upper`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !self.is_valid() {
            return Err(CoreError::InvalidEncoding(
                "KeyInterval lower bound must be strictly less than upper bound".to_string(),
            ));
        }
        Ok(())
    }
}

/// Canonical digest and entry cardinality for an **MST** subtree or bounded key interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtreeSummary {
    /// Canonical 32-byte SHA-256 hash (`EMPTY_ROOT_HASH` when empty).
    pub hash: [u8; 32],
    /// Total number of `(hlc_ts, cid)` keys inside the subtree or interval.
    pub count: u64,
}

impl SubtreeSummary {
    /// Empty subtree/interval summary (`EMPTY_ROOT_HASH`, `count = 0`).
    pub const EMPTY: Self = Self {
        hash: EMPTY_ROOT_HASH,
        count: 0,
    };
}

impl Default for SubtreeSummary {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Range reconciliation unit exchanged during Phase 1 and Phase 2 of RBSR sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconcileItem {
    /// Level-1 or interior **MST** split node covering `interval`, exposing `entries` and the
    /// `entries.len() + 1` inter-key child [`SubtreeSummary`] descriptors.
    Split {
        /// Key interval covered by this split.
        interval: KeyInterval,
        /// Strictly ascending boundary keys at the split node's level inside `interval`.
        entries: Vec<MstKey>,
        /// `entries.len() + 1` child summaries (`None` = empty child range).
        children: Vec<Option<SubtreeSummary>>,
    },
    /// Truncated key list (`< RBSR_TRUNCATION_THRESHOLD` or leaf) for direct set-difference.
    Keys {
        /// Key interval covered by `keys`.
        interval: KeyInterval,
        /// Strictly ascending 42-byte keys inside `interval`.
        keys: Vec<MstKey>,
    },
    /// Signals that the sender has zero entries in `interval` and wants all remote entries in it.
    NeedRange {
        /// Key interval requested from the peer.
        interval: KeyInterval,
    },
}

impl ReconcileItem {
    /// Validates structural invariants of this reconciliation item.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{KeyInterval, ReconcileItem};
    ///
    /// let item = ReconcileItem::NeedRange {
    ///     interval: KeyInterval::ALL,
    /// };
    /// assert!(item.validate().is_ok());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if intervals, ordering, or child lengths are invalid.
    pub fn validate(&self) -> Result<(), CoreError> {
        match self {
            Self::Split {
                interval,
                entries,
                children,
            } => {
                interval.validate()?;
                if entries.is_empty() {
                    return Err(CoreError::InvalidEncoding(
                        "ReconcileItem::Split entries cannot be empty".to_string(),
                    ));
                }
                if children.len() != entries.len() + 1 {
                    return Err(CoreError::InvalidEncoding(format!(
                        "ReconcileItem::Split children length {} != entries.len() + 1 ({})",
                        children.len(),
                        entries.len() + 1
                    )));
                }
                validate_strict_keys(entries, *interval, "Split entries")?;
                for child in children.iter().flatten() {
                    if child.count == 0 {
                        return Err(CoreError::InvalidEncoding(
                            "non-empty Split child summary cannot have count == 0".to_string(),
                        ));
                    }
                }
                Ok(())
            }
            Self::Keys { interval, keys } => {
                interval.validate()?;
                validate_strict_keys(keys, *interval, "Keys")
            }
            Self::NeedRange { interval } => interval.validate(),
        }
    }
}

fn validate_strict_keys(
    keys: &[MstKey],
    interval: KeyInterval,
    label: &str,
) -> Result<(), CoreError> {
    let mut prev: Option<MstKey> = None;
    for &key in keys {
        if !interval.contains(key) {
            return Err(CoreError::InvalidEncoding(format!(
                "{label} contains key outside declared KeyInterval"
            )));
        }
        if let Some(p) = prev
            && p >= key
        {
            return Err(CoreError::InvalidEncoding(format!(
                "{label} must be strictly ascending"
            )));
        }
        prev = Some(key);
    }
    Ok(())
}

/// Sans-I/O bidirectional RBSR synchronization protocol message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncMessage {
    /// Phase 1 initiator handshake carrying root summary and optional Level-1 root split.
    Hello {
        /// Initiator's full **MST** root summary.
        root: SubtreeSummary,
        /// Optional root split (prefetched Level-1 child ranges) when `root.count > 0`.
        root_split: Option<ReconcileItem>,
    },
    /// Phase 2/3 bidirectional reconciliation and topological chunked [`EventBlock`] transfer.
    Step {
        /// Divergent sub-ranges or truncated key lists to reconcile with the peer.
        reconcile: Vec<ReconcileItem>,
        /// Missing `(hlc_ts, cid)` keys requested from the peer.
        want_keys: Vec<MstKey>,
        /// [`EventBlock`] payloads streamed in ascending `(hlc_ts, cid)` order.
        blocks: Vec<EventBlock>,
        /// `true` when the sender still has queued [`EventBlock`] chunks left to stream.
        has_more_blocks: bool,
    },
    /// Terminal 1-RTT acknowledgement when both replicas already have identical root hashes.
    Done,
}

impl SyncMessage {
    /// Validates structural invariants and all embedded [`EventBlock`] CIDs.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::SyncMessage;
    ///
    /// assert!(SyncMessage::Done.validate().is_ok());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if any reconciliation item or embedded [`EventBlock`] is invalid.
    pub fn validate(&self) -> Result<(), CoreError> {
        match self {
            Self::Hello { root, root_split } => {
                validate_hello_cross_fields(*root, root_split.as_ref())?;
                if let Some(item) = root_split {
                    item.validate()?;
                }
                Ok(())
            }
            Self::Step {
                reconcile,
                want_keys,
                blocks,
                ..
            } => {
                if reconcile.len() > MAX_RECONCILE_ITEMS_PER_MSG {
                    return Err(CoreError::InvalidEncoding(format!(
                        "SyncMessage::Step reconcile count {} exceeds max {}",
                        reconcile.len(),
                        MAX_RECONCILE_ITEMS_PER_MSG
                    )));
                }
                if want_keys.len() > MAX_WANT_KEYS_PER_MSG {
                    return Err(CoreError::InvalidEncoding(format!(
                        "SyncMessage::Step want_keys count {} exceeds max {}",
                        want_keys.len(),
                        MAX_WANT_KEYS_PER_MSG
                    )));
                }
                for item in reconcile {
                    item.validate()?;
                }
                for block in blocks {
                    block.verify()?;
                }
                Ok(())
            }
            Self::Done => Ok(()),
        }
    }

    /// Encodes this message into canonical, versioned binary wire bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::SyncMessage;
    ///
    /// let bytes = SyncMessage::Done.to_bytes().unwrap();
    /// assert_eq!(SyncMessage::from_bytes(&bytes).unwrap(), SyncMessage::Done);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if validation fails or any payload length exceeds `u32::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        encode_sync_message(self)
    }

    /// Decodes and verifies a [`SyncMessage`] from canonical, versioned binary wire bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::SyncMessage;
    ///
    /// let bytes = SyncMessage::Done.to_bytes().unwrap();
    /// assert_eq!(SyncMessage::from_bytes(&bytes).unwrap(), SyncMessage::Done);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the version byte, framing, bounds, or block CIDs are invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        decode_sync_message(bytes)
    }
}

fn validate_hello_cross_fields(
    root: SubtreeSummary,
    root_split: Option<&ReconcileItem>,
) -> Result<(), CoreError> {
    if root.count == 0 && root.hash != EMPTY_ROOT_HASH {
        return Err(CoreError::InvalidEncoding(
            "Hello with root.count == 0 must have EMPTY_ROOT_HASH".to_string(),
        ));
    }
    if let Some(item) = root_split {
        if root.count == 0 {
            return Err(CoreError::InvalidEncoding(
                "Hello cannot include root_split when root.count == 0".to_string(),
            ));
        }
        match item {
            ReconcileItem::Keys { interval, keys } => {
                if *interval != KeyInterval::ALL {
                    return Err(CoreError::InvalidEncoding(
                        "Hello root_split must cover KeyInterval::ALL".to_string(),
                    ));
                }
                let count = u64::try_from(keys.len()).map_err(|_| {
                    CoreError::InvalidEncoding("Hello root_split keys overflow u64".to_string())
                })?;
                if count != root.count {
                    return Err(CoreError::InvalidEncoding(format!(
                        "Hello root_split Keys count {count} != root.count {}",
                        root.count
                    )));
                }
            }
            ReconcileItem::Split {
                interval,
                entries,
                children,
            } => {
                if *interval != KeyInterval::ALL {
                    return Err(CoreError::InvalidEncoding(
                        "Hello root_split must cover KeyInterval::ALL".to_string(),
                    ));
                }
                let mut total = u64::try_from(entries.len()).map_err(|_| {
                    CoreError::InvalidEncoding("Hello root_split entries overflow u64".to_string())
                })?;
                for child in children.iter().flatten() {
                    total = total.checked_add(child.count).ok_or_else(|| {
                        CoreError::InvalidEncoding(
                            "Hello root_split child counts overflow u64".to_string(),
                        )
                    })?;
                }
                if total != root.count {
                    return Err(CoreError::InvalidEncoding(format!(
                        "Hello root_split Split count {total} != root.count {}",
                        root.count
                    )));
                }
            }
            ReconcileItem::NeedRange { .. } => {
                return Err(CoreError::InvalidEncoding(
                    "Hello root_split cannot be NeedRange".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn encode_bound(buf: &mut Vec<u8>, bound: Option<MstKey>) {
    match bound {
        None => buf.push(0),
        Some(key) => {
            buf.push(1);
            buf.extend_from_slice(key.as_bytes());
        }
    }
}

fn decode_bound(reader: &mut BinaryReader<'_>) -> Result<Option<MstKey>, CoreError> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(MstKey::from_bytes(
            reader.read_array::<MST_KEY_LEN>()?,
        ))),
        other => Err(CoreError::InvalidEncoding(format!(
            "invalid KeyInterval bound tag {other}"
        ))),
    }
}

fn encode_interval(buf: &mut Vec<u8>, interval: KeyInterval) {
    encode_bound(buf, interval.lower);
    encode_bound(buf, interval.upper);
}

fn decode_interval(reader: &mut BinaryReader<'_>) -> Result<KeyInterval, CoreError> {
    let lower = decode_bound(reader)?;
    let upper = decode_bound(reader)?;
    let interval = KeyInterval { lower, upper };
    interval.validate()?;
    Ok(interval)
}

fn encode_summary(buf: &mut Vec<u8>, summary: SubtreeSummary) {
    buf.extend_from_slice(&summary.hash);
    put_u64(buf, summary.count);
}

fn decode_summary(reader: &mut BinaryReader<'_>) -> Result<SubtreeSummary, CoreError> {
    let hash = reader.read_array::<32>()?;
    let count = reader.read_u64()?;
    Ok(SubtreeSummary { hash, count })
}

fn encode_mst_key_vec(buf: &mut Vec<u8>, keys: &[MstKey]) -> Result<(), CoreError> {
    put_len(buf, keys.len())?;
    for key in keys {
        buf.extend_from_slice(key.as_bytes());
    }
    Ok(())
}

fn decode_mst_key_vec(reader: &mut BinaryReader<'_>) -> Result<Vec<MstKey>, CoreError> {
    let count = reader.read_u32()? as usize;
    if count
        .checked_mul(MST_KEY_LEN)
        .is_none_or(|needed| needed > reader.remaining())
    {
        return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(MstKey::from_bytes(reader.read_array::<MST_KEY_LEN>()?));
    }
    Ok(out)
}

fn encode_reconcile_item(buf: &mut Vec<u8>, item: &ReconcileItem) -> Result<(), CoreError> {
    match item {
        ReconcileItem::Split {
            interval,
            entries,
            children,
        } => {
            buf.push(RECONCILE_TAG_SPLIT);
            encode_interval(buf, *interval);
            encode_mst_key_vec(buf, entries)?;
            put_len(buf, children.len())?;
            for child in children {
                match child {
                    None => buf.push(0),
                    Some(summary) => {
                        buf.push(1);
                        encode_summary(buf, *summary);
                    }
                }
            }
        }
        ReconcileItem::Keys { interval, keys } => {
            buf.push(RECONCILE_TAG_KEYS);
            encode_interval(buf, *interval);
            encode_mst_key_vec(buf, keys)?;
        }
        ReconcileItem::NeedRange { interval } => {
            buf.push(RECONCILE_TAG_NEED_RANGE);
            encode_interval(buf, *interval);
        }
    }
    Ok(())
}

fn decode_reconcile_item(reader: &mut BinaryReader<'_>) -> Result<ReconcileItem, CoreError> {
    let item = match reader.read_u8()? {
        RECONCILE_TAG_SPLIT => {
            let interval = decode_interval(reader)?;
            let entries = decode_mst_key_vec(reader)?;
            if entries.is_empty() {
                return Err(CoreError::InvalidEncoding(
                    "ReconcileItem::Split entries cannot be empty".to_string(),
                ));
            }
            let child_count = reader.read_u32()? as usize;
            if child_count != entries.len() + 1 {
                return Err(CoreError::InvalidEncoding(format!(
                    "ReconcileItem::Split children length {child_count} != entries.len() + 1 ({})",
                    entries.len() + 1
                )));
            }
            if child_count > reader.remaining() {
                return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
            }
            let mut children = Vec::with_capacity(child_count);
            for _ in 0..child_count {
                match reader.read_u8()? {
                    0 => children.push(None),
                    1 => children.push(Some(decode_summary(reader)?)),
                    other => {
                        return Err(CoreError::InvalidEncoding(format!(
                            "invalid Split child tag {other}"
                        )));
                    }
                }
            }
            ReconcileItem::Split {
                interval,
                entries,
                children,
            }
        }
        RECONCILE_TAG_KEYS => {
            let interval = decode_interval(reader)?;
            let keys = decode_mst_key_vec(reader)?;
            ReconcileItem::Keys { interval, keys }
        }
        RECONCILE_TAG_NEED_RANGE => {
            let interval = decode_interval(reader)?;
            ReconcileItem::NeedRange { interval }
        }
        tag => {
            return Err(CoreError::InvalidEncoding(format!(
                "unknown ReconcileItem tag {tag}"
            )));
        }
    };
    item.validate()?;
    Ok(item)
}

/// Encodes a [`SyncMessage`] into canonical, versioned binary wire bytes.
///
/// # Examples
///
/// ```
/// use loam_core::{SyncMessage, decode_sync_message, encode_sync_message};
///
/// let bytes = encode_sync_message(&SyncMessage::Done).unwrap();
/// assert_eq!(decode_sync_message(&bytes).unwrap(), SyncMessage::Done);
/// ```
///
/// # Errors
///
/// Returns [`CoreError`] if the message fails structural or CID validation, or exceeds `u32::MAX`
/// counts.
pub fn encode_sync_message(msg: &SyncMessage) -> Result<Vec<u8>, CoreError> {
    msg.validate()?;
    let mut buf = Vec::new();
    buf.push(SYNC_MSG_WIRE_VERSION);
    match msg {
        SyncMessage::Hello { root, root_split } => {
            buf.push(SYNC_MSG_TAG_HELLO);
            encode_summary(&mut buf, *root);
            match root_split {
                None => buf.push(0),
                Some(item) => {
                    buf.push(1);
                    encode_reconcile_item(&mut buf, item)?;
                }
            }
        }
        SyncMessage::Step {
            reconcile,
            want_keys,
            blocks,
            has_more_blocks,
        } => {
            buf.push(SYNC_MSG_TAG_STEP);
            put_len(&mut buf, reconcile.len())?;
            for item in reconcile {
                encode_reconcile_item(&mut buf, item)?;
            }
            encode_mst_key_vec(&mut buf, want_keys)?;
            put_len(&mut buf, blocks.len())?;
            for block in blocks {
                encode_event_block_body(&mut buf, block)?;
            }
            buf.push(u8::from(*has_more_blocks));
        }
        SyncMessage::Done => {
            buf.push(SYNC_MSG_TAG_DONE);
        }
    }
    Ok(buf)
}

/// Decodes and verifies a [`SyncMessage`] from canonical, versioned binary wire bytes.
///
/// # Examples
///
/// ```
/// use loam_core::{SubtreeSummary, SyncMessage, decode_sync_message, encode_sync_message};
///
/// let msg = SyncMessage::Hello {
///     root: SubtreeSummary::EMPTY,
///     root_split: None,
/// };
/// let bytes = encode_sync_message(&msg).unwrap();
/// assert_eq!(decode_sync_message(&bytes).unwrap(), msg);
/// ```
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if the version byte, framing, bounds, or trailing bytes
/// are invalid, or [`CoreError::CidMismatch`] if an embedded [`EventBlock`] fails CID verification.
pub fn decode_sync_message(bytes: &[u8]) -> Result<SyncMessage, CoreError> {
    let mut reader = BinaryReader::new(bytes);
    let version = reader.read_u8()?;
    if version != SYNC_MSG_WIRE_VERSION {
        return Err(CoreError::InvalidEncoding(format!(
            "unsupported SyncMessage wire version {version}"
        )));
    }
    let msg = match reader.read_u8()? {
        SYNC_MSG_TAG_HELLO => {
            let root = decode_summary(&mut reader)?;
            let root_split = match reader.read_u8()? {
                0 => None,
                1 => Some(decode_reconcile_item(&mut reader)?),
                other => {
                    return Err(CoreError::InvalidEncoding(format!(
                        "invalid Hello root_split tag {other}"
                    )));
                }
            };
            validate_hello_cross_fields(root, root_split.as_ref())?;
            SyncMessage::Hello { root, root_split }
        }
        SYNC_MSG_TAG_STEP => {
            let reconcile_count = reader.read_u32()? as usize;
            if reconcile_count > MAX_RECONCILE_ITEMS_PER_MSG {
                return Err(CoreError::InvalidEncoding(format!(
                    "SyncMessage::Step reconcile count {reconcile_count} exceeds max {MAX_RECONCILE_ITEMS_PER_MSG}"
                )));
            }
            if reconcile_count
                .checked_mul(3)
                .is_none_or(|needed| needed > reader.remaining())
            {
                return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
            }
            let mut reconcile = Vec::with_capacity(reconcile_count);
            for _ in 0..reconcile_count {
                reconcile.push(decode_reconcile_item(&mut reader)?);
            }
            let want_keys = decode_mst_key_vec(&mut reader)?;
            if want_keys.len() > MAX_WANT_KEYS_PER_MSG {
                return Err(CoreError::InvalidEncoding(format!(
                    "SyncMessage::Step want_keys count {} exceeds max {MAX_WANT_KEYS_PER_MSG}",
                    want_keys.len()
                )));
            }
            let block_count = reader.read_u32()? as usize;
            if block_count
                .checked_mul(MIN_EVENT_BLOCK_BODY_BYTES)
                .is_none_or(|needed| needed > reader.remaining())
            {
                return Err(CoreError::InvalidEncoding("unexpected EOF".to_string()));
            }
            let mut blocks = Vec::with_capacity(block_count);
            for _ in 0..block_count {
                blocks.push(decode_event_block_body(&mut reader)?);
            }
            let has_more_blocks = match reader.read_u8()? {
                0 => false,
                1 => true,
                other => {
                    return Err(CoreError::InvalidEncoding(format!(
                        "invalid Step has_more_blocks byte {other}"
                    )));
                }
            };
            SyncMessage::Step {
                reconcile,
                want_keys,
                blocks,
                has_more_blocks,
            }
        }
        SYNC_MSG_TAG_DONE => SyncMessage::Done,
        tag => {
            return Err(CoreError::InvalidEncoding(format!(
                "unknown SyncMessage tag {tag}"
            )));
        }
    };
    if !reader.is_empty() {
        return Err(CoreError::InvalidEncoding(
            "trailing bytes in SyncMessage payload".to_string(),
        ));
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::{
        RECONCILE_TAG_KEYS, RECONCILE_TAG_SPLIT, SYNC_MSG_TAG_STEP, SYNC_MSG_WIRE_VERSION,
        decode_reconcile_item, decode_sync_message,
    };
    use crate::CoreError;
    use crate::codec::BinaryReader;

    #[test]
    fn decode_sync_message_and_reconcile_items_reject_oversized_counts_without_oom() {
        // Step with oversized reconcile_count.
        let mut step_reconcile_oom = vec![SYNC_MSG_WIRE_VERSION, SYNC_MSG_TAG_STEP];
        step_reconcile_oom.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_sync_message(&step_reconcile_oom),
            Err(CoreError::InvalidEncoding(_))
        ));

        // Step with 0 reconcile, oversized want_keys count.
        let mut step_wants_oom = vec![SYNC_MSG_WIRE_VERSION, SYNC_MSG_TAG_STEP];
        step_wants_oom.extend_from_slice(&0u32.to_be_bytes());
        step_wants_oom.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_sync_message(&step_wants_oom),
            Err(CoreError::InvalidEncoding(_))
        ));

        // Step with 0 reconcile, 0 want_keys, oversized block_count.
        let mut step_blocks_oom = vec![SYNC_MSG_WIRE_VERSION, SYNC_MSG_TAG_STEP];
        step_blocks_oom.extend_from_slice(&0u32.to_be_bytes());
        step_blocks_oom.extend_from_slice(&0u32.to_be_bytes());
        step_blocks_oom.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_sync_message(&step_blocks_oom),
            Err(CoreError::InvalidEncoding(_))
        ));

        // ReconcileItem::Keys with oversized key count.
        let mut keys_oom = vec![RECONCILE_TAG_KEYS, 0, 0];
        keys_oom.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_reconcile_item(&mut BinaryReader::new(&keys_oom)),
            Err(CoreError::InvalidEncoding(_))
        ));

        // ReconcileItem::Split with 0 entries and oversized child_count.
        let mut split_oom = vec![RECONCILE_TAG_SPLIT, 0, 0];
        split_oom.extend_from_slice(&0u32.to_be_bytes());
        split_oom.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_reconcile_item(&mut BinaryReader::new(&split_oom)),
            Err(CoreError::InvalidEncoding(_))
        ));
    }
}
