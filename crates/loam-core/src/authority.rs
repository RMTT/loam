//! Optional **Authority** wire records, strict hex/base64 helpers, and **Authority REST API v1**
//! JSON Data Transfer Objects (DTOs) matching `docs/authority-api.md`.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::clock::{Hlc, NodeId};
use crate::codec::{decode_event_block, encode_event_block};
use crate::error::CoreError;
use crate::model::{Cid, EventBlock};

mod filter;
mod partial;

pub use filter::{CollectionFilter, SyncFilter, SyncMode};
pub use partial::{
    BootstrapCursor, BootstrapDocChunk, BootstrapDocMeta, BootstrapRequest, BootstrapResponse,
    CompactedDocCheckpointRequest, EncryptedRelayBlock, EncryptedRelayPullResponse,
    EncryptedRelayPushRequest, EncryptedRelayPushResponse, RelayPullRequest, SlicedRelayBlock,
    compute_checkpoint_cid,
};

/// Wire protocol version for **Authority REST API v1**.
pub const AUTHORITY_PROTOCOL_VERSION: u32 = 1;

/// Reserved key prefix for Authority-managed system records in `_loam_authority`.
pub const AUTHORITY_SYSTEM_PREFIX: &str = "_loam/";

/// System record key storing the serialized [`HorizonState`].
pub const AUTHORITY_HORIZON_KEY: &str = "_loam/horizon";

/// System record key storing the serialized [`SnapshotMeta`].
pub const AUTHORITY_SNAPSHOT_KEY: &str = "_loam/snapshot";

fn decode_fixed_lowercase_hex<const N: usize>(s: &str, label: &str) -> Result<[u8; N], CoreError> {
    let expected_len = N * 2;
    if s.len() != expected_len {
        return Err(CoreError::InvalidEncoding(format!(
            "{label} hex must be {expected_len} lowercase characters, got {}",
            s.len()
        )));
    }
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CoreError::InvalidEncoding(format!(
            "{label} must contain only lowercase hex digits [0-9a-f]"
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out)
        .map_err(|e| CoreError::InvalidEncoding(format!("invalid {label} hex: {e}")))?;
    Ok(out)
}

/// Encodes a [`Cid`] as a 64-character lowercase hex string.
#[must_use]
pub fn encode_cid_hex(cid: Cid) -> String {
    hex::encode(cid.0)
}

/// Decodes a 64-character lowercase hex string into a [`Cid`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `s` is not exactly 64 lowercase hex characters.
pub fn decode_cid_hex(s: &str) -> Result<Cid, CoreError> {
    decode_fixed_lowercase_hex::<32>(s, "cid").map(Cid)
}

/// Encodes a [`NodeId`] as a 64-character lowercase hex string.
#[must_use]
pub fn encode_node_id_hex(node_id: NodeId) -> String {
    hex::encode(node_id.0)
}

/// Decodes a 64-character lowercase hex string into a [`NodeId`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `s` is not exactly 64 lowercase hex characters.
pub fn decode_node_id_hex(s: &str) -> Result<NodeId, CoreError> {
    decode_fixed_lowercase_hex::<32>(s, "node_id").map(NodeId)
}

/// Encodes an [`Hlc`] as a 20-character big-endian lowercase hex string (`physical_ms || counter`).
#[must_use]
pub fn encode_hlc_hex(hlc: Hlc) -> String {
    hex::encode(hlc.to_bytes())
}

/// Decodes a 20-character big-endian lowercase hex string into an [`Hlc`].
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `s` is not exactly 20 lowercase hex characters.
pub fn decode_hlc_hex(s: &str) -> Result<Hlc, CoreError> {
    decode_fixed_lowercase_hex::<10>(s, "hlc").map(Hlc::from_bytes)
}

/// Encodes a 32-byte SHA-256 digest as a 64-character lowercase hex string.
#[must_use]
pub fn encode_sha256_hex(digest: [u8; 32]) -> String {
    hex::encode(digest)
}

/// Decodes a 64-character lowercase hex string into a 32-byte SHA-256 digest.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `s` is not exactly 64 lowercase hex characters.
pub fn decode_sha256_hex(s: &str) -> Result<[u8; 32], CoreError> {
    decode_fixed_lowercase_hex::<32>(s, "sha256")
}

/// Encodes a 16-byte `block_nonce` as a 32-character lowercase hex string.
#[must_use]
pub fn encode_nonce_hex(nonce: [u8; 16]) -> String {
    hex::encode(nonce)
}

/// Decodes a 32-character lowercase hex string into a 16-byte `block_nonce`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `s` is not exactly 32 lowercase hex characters.
pub fn decode_nonce_hex(s: &str) -> Result<[u8; 16], CoreError> {
    decode_fixed_lowercase_hex::<16>(s, "block_nonce")
}

/// Encodes a truncated 16-byte keyed map hash as a 32-character lowercase hex string.
#[must_use]
pub fn encode_hash16_hex(hash: [u8; 16]) -> String {
    hex::encode(hash)
}

/// Decodes a 32-character lowercase hex string into a truncated 16-byte keyed map hash.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `s` is not exactly 32 lowercase hex characters.
pub fn decode_hash16_hex(s: &str) -> Result<[u8; 16], CoreError> {
    decode_fixed_lowercase_hex::<16>(s, "hash16")
}

/// Validates that `raw` is a well-formed UTF-8 JSON document string.
///
/// # Errors
///
/// Returns [`CoreError::InvalidEncoding`] if `raw` fails JSON parsing.
pub fn validate_json_value(raw: &str) -> Result<(), CoreError> {
    serde_json::from_str::<serde_json::Value>(raw)
        .map(|_| ())
        .map_err(|e| {
            CoreError::InvalidEncoding(format!("consensus KV value is not valid JSON: {e}"))
        })
}

fn deserialize_with_parser<'de, D, T>(
    deserializer: D,
    parse: impl FnOnce(&str) -> Result<T, CoreError>,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    parse(&s).map_err(serde::de::Error::custom)
}

fn deserialize_opt_with_parser<'de, D, T>(
    deserializer: D,
    parse: impl FnOnce(&str) -> Result<T, CoreError>,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    opt.map(|s| parse(&s).map_err(serde::de::Error::custom))
        .transpose()
}

mod hex_cid {
    use super::*;

    pub(super) fn serialize<S: Serializer>(cid: &Cid, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_cid_hex(*cid))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Cid, D::Error> {
        deserialize_with_parser(d, decode_cid_hex)
    }
}

mod hex_cid_vec_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        cids: &Option<Vec<Cid>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match cids {
            Some(list) => {
                let encoded: Vec<String> = list.iter().copied().map(encode_cid_hex).collect();
                Some(encoded).serialize(s)
            }
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Vec<Cid>>, D::Error> {
        let opt = Option::<Vec<String>>::deserialize(d)?;
        opt.map(|items| {
            items
                .into_iter()
                .map(|raw| decode_cid_hex(&raw).map_err(serde::de::Error::custom))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
    }
}

mod hex_node_id {
    use super::*;

    pub(super) fn serialize<S: Serializer>(node_id: &NodeId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_node_id_hex(*node_id))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<NodeId, D::Error> {
        deserialize_with_parser(d, decode_node_id_hex)
    }
}

mod hex_hlc {
    use super::*;

    pub(super) fn serialize<S: Serializer>(hlc: &Hlc, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_hlc_hex(*hlc))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Hlc, D::Error> {
        deserialize_with_parser(d, decode_hlc_hex)
    }
}

mod hex_hlc_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(hlc: &Option<Hlc>, s: S) -> Result<S::Ok, S::Error> {
        match hlc {
            Some(v) => s.serialize_some(&encode_hlc_hex(*v)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Hlc>, D::Error> {
        deserialize_opt_with_parser(d, decode_hlc_hex)
    }
}

mod hex_sha256 {
    use super::*;

    pub(super) fn serialize<S: Serializer>(digest: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode_sha256_hex(*digest))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        deserialize_with_parser(d, decode_sha256_hex)
    }
}

mod hex_sha256_opt {
    use super::*;

    pub(super) fn serialize<S: Serializer>(
        digest: &Option<[u8; 32]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match digest {
            Some(v) => s.serialize_some(&encode_sha256_hex(*v)),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        deserialize_opt_with_parser(d, decode_sha256_hex)
    }
}

mod base64_bytes {
    use super::*;

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&BASE64_STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let raw = String::deserialize(d)?;
        BASE64_STANDARD
            .decode(raw.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

mod json_text {
    use super::*;

    pub(super) fn serialize<S: Serializer>(raw: &str, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(raw)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let raw = String::deserialize(d)?;
        validate_json_value(&raw).map_err(serde::de::Error::custom)?;
        Ok(raw)
    }
}

#[derive(Deserialize)]
struct HorizonStateWire {
    #[serde(with = "hex_hlc")]
    horizon_hlc: Hlc,
    #[serde(with = "hex_hlc")]
    sealed_hlc: Hlc,
    sealed_seq: u64,
}

impl TryFrom<HorizonStateWire> for HorizonState {
    type Error = CoreError;

    fn try_from(wire: HorizonStateWire) -> Result<Self, Self::Error> {
        if wire.sealed_hlc < wire.horizon_hlc {
            return Err(CoreError::InvalidEncoding(format!(
                "HorizonState sealed_hlc ({:?}) cannot be less than horizon_hlc ({:?})",
                wire.sealed_hlc, wire.horizon_hlc
            )));
        }
        Ok(Self {
            horizon_hlc: wire.horizon_hlc,
            sealed_hlc: wire.sealed_hlc,
            sealed_seq: wire.sealed_seq,
        })
    }
}

/// Two-stage **Stability Horizon** state agreed by **Authority** consensus (`_loam/horizon`).
///
/// # Examples
///
/// ```
/// use loam_core::{Hlc, HorizonState};
///
/// let state = HorizonState {
///     horizon_hlc: Hlc::new(1_000, 0),
///     sealed_hlc: Hlc::new(2_000, 0),
///     sealed_seq: 5,
/// };
/// let json = serde_json::to_string(&state).unwrap();
/// assert_eq!(serde_json::from_str::<HorizonState>(&json).unwrap(), state);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "HorizonStateWire")]
pub struct HorizonState {
    /// Committed **Stability Horizon** timestamp (`hlc_ts <= horizon_hlc` is **Causally Stable**).
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
    /// Pending Stage-1 sealed timestamp waiting for active nodes to reach `pulled_seq >= sealed_seq`.
    #[serde(with = "hex_hlc")]
    pub sealed_hlc: Hlc,
    /// Relay sequence watermark captured when `sealed_hlc` was sealed.
    pub sealed_seq: u64,
}

/// Metadata identifying a verified replica-exported **SnapshotBlock** (`_loam/snapshot`).
///
/// # Examples
///
/// ```
/// use loam_core::{Hlc, SnapshotMeta};
///
/// let meta = SnapshotMeta {
///     horizon_hlc: Hlc::new(1_000, 0),
///     snapshot_sha256: [0xAB; 32],
/// };
/// let json = serde_json::to_string(&meta).unwrap();
/// assert_eq!(serde_json::from_str::<SnapshotMeta>(&json).unwrap(), meta);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    /// **Stability Horizon** timestamp captured by this snapshot.
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
    /// Canonical SHA-256 digest of the **SnapshotBlock** wire payload.
    #[serde(with = "hex_sha256")]
    pub snapshot_sha256: [u8; 32],
}

#[derive(Deserialize)]
struct AuthorityRecordWire {
    key: String,
    version: u64,
    deleted: bool,
    #[serde(default)]
    value: Option<String>,
}

/// Consensus record stored in `_loam_authority` (both `_loam/*` system records and CAS app KV).
///
/// # Examples
///
/// ```
/// use loam_core::AuthorityRecord;
///
/// let rec = AuthorityRecord::live("app/config", 1, r#"{"enabled":true}"#).unwrap();
/// assert!(!rec.deleted);
/// let tomb = AuthorityRecord::tombstone("app/config", 2).unwrap();
/// assert!(tomb.deleted);
/// assert!(tomb.value.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AuthorityRecordWire")]
pub struct AuthorityRecord {
    /// Record key (e.g. `_loam/horizon` or application-defined key).
    pub key: String,
    /// Global monotonic consensus `revision` at which this record was last written or deleted.
    pub version: u64,
    /// `true` if this record is a versioned deletion tombstone (`value == None`).
    pub deleted: bool,
    /// Validated UTF-8 JSON document string when `deleted == false`, or `None` when tombstoned.
    pub value: Option<String>,
}

impl AuthorityRecord {
    /// Constructs and validates a live [`AuthorityRecord`] containing UTF-8 JSON `value`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `key` is empty or `value` is not valid JSON.
    pub fn live(
        key: impl Into<String>,
        version: u64,
        value: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let record = Self {
            key: key.into(),
            version,
            deleted: false,
            value: Some(value.into()),
        };
        record.validate()?;
        Ok(record)
    }

    /// Constructs and validates a versioned deletion tombstone [`AuthorityRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `key` is empty.
    pub fn tombstone(key: impl Into<String>, version: u64) -> Result<Self, CoreError> {
        let record = Self {
            key: key.into(),
            version,
            deleted: true,
            value: None,
        };
        record.validate()?;
        Ok(record)
    }

    /// Validates structural and JSON invariants on this record.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `key` is empty, a tombstone carries a `value`,
    /// or a live record lacks valid UTF-8 JSON `value`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.key.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "AuthorityRecord key cannot be empty".to_string(),
            ));
        }
        if self.deleted {
            if self.value.is_some() {
                return Err(CoreError::InvalidEncoding(
                    "deleted AuthorityRecord must have value = null".to_string(),
                ));
            }
        } else {
            let Some(ref raw) = self.value else {
                return Err(CoreError::InvalidEncoding(
                    "live AuthorityRecord must have a JSON string value".to_string(),
                ));
            };
            validate_json_value(raw)?;
        }
        Ok(())
    }
}

impl TryFrom<AuthorityRecordWire> for AuthorityRecord {
    type Error = CoreError;

    fn try_from(wire: AuthorityRecordWire) -> Result<Self, Self::Error> {
        let record = Self {
            key: wire.key,
            version: wire.version,
            deleted: wire.deleted,
            value: wire.value,
        };
        record.validate()?;
        Ok(record)
    }
}

/// Response DTO for `GET /v1/authority/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityStatusResponse {
    /// Authority protocol version (`1`).
    pub protocol_version: u32,
    /// Immutable Authority instance identifier pinned by replicas in `_loam_meta`.
    pub authority_id: String,
    /// Current two-stage **Stability Horizon** state.
    pub horizon: HorizonState,
    /// Latest uploaded **SnapshotBlock** metadata, if any.
    pub latest_snapshot: Option<SnapshotMeta>,
    /// Highest assigned relay sequence number (`0` initially).
    pub latest_relay_seq: u64,
    /// Highest relay sequence number pruned behind a snapshot (`0` initially).
    pub max_pruned_seq: u64,
    /// Current global monotonic revision across `_loam_authority`.
    pub kv_revision: u64,
    /// Optional future wall-clock skew limit in milliseconds.
    pub max_clock_skew_ms: Option<u64>,
}

/// Opaque **EventBlock** envelope exchanged with the **Authority** blind relay.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use loam_core::{DocOp, EventBlock, Hlc, Id, NodeId, RelayBlockEnvelope, Value};
///
/// let mut mutations = BTreeMap::new();
/// mutations.insert(
///     Id::raw("notes", "n1"),
///     DocOp::Upsert(BTreeMap::from([("body".to_owned(), Value::Text("hi".to_owned()))])),
/// );
/// let block = EventBlock::new(vec![], mutations, Hlc::new(100, 0), NodeId([1u8; 32])).unwrap();
/// let env = RelayBlockEnvelope::from_event_block(&block).unwrap();
/// assert_eq!(env.decode_event_block().unwrap(), block);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayBlockEnvelope {
    /// Monotonic relay sequence assigned by the Authority (omitted on push requests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_seq: Option<u64>,
    /// SHA-256 content identifier of the encoded [`EventBlock`].
    #[serde(with = "hex_cid")]
    pub cid: Cid,
    /// Logical timestamp of the encoded [`EventBlock`].
    #[serde(with = "hex_hlc")]
    pub hlc_ts: Hlc,
    /// Standard RFC 4648 base64-encoded canonical [`encode_event_block`] wire bytes.
    #[serde(with = "base64_bytes")]
    pub payload: Vec<u8>,
}

impl RelayBlockEnvelope {
    /// Encodes an [`EventBlock`] into an opaque [`RelayBlockEnvelope`] for relay push.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if binary encoding fails.
    pub fn from_event_block(block: &EventBlock) -> Result<Self, CoreError> {
        Ok(Self {
            relay_seq: None,
            cid: block.cid,
            hlc_ts: block.hlc_ts,
            payload: encode_event_block(block)?,
        })
    }

    /// Decodes and verifies the inner [`EventBlock`] against `self.cid` and `self.hlc_ts`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the payload is malformed, fails CID verification, or mismatches
    /// envelope `cid` / `hlc_ts`.
    pub fn decode_event_block(&self) -> Result<EventBlock, CoreError> {
        let block = decode_event_block(&self.payload)?;
        if block.cid != self.cid {
            return Err(CoreError::CidMismatch);
        }
        if block.hlc_ts != self.hlc_ts {
            return Err(CoreError::InvalidEncoding(
                "RelayBlockEnvelope hlc_ts does not match decoded EventBlock".to_string(),
            ));
        }
        Ok(block)
    }
}

/// Request DTO for `POST /v1/authority/relay/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPushRequest {
    /// Pushing replica identifier.
    #[serde(with = "hex_node_id")]
    pub node_id: NodeId,
    /// Non-empty batch of opaque **EventBlock** envelopes.
    pub blocks: Vec<RelayBlockEnvelope>,
}

/// Response DTO for `POST /v1/authority/relay/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPushResponse {
    /// Number of newly stored blocks assigned a fresh `relay_seq`.
    pub accepted_count: u64,
    /// Number of blocks already present with identical `(hlc_ts, payload_sha256)`.
    pub duplicate_count: u64,
    /// Authority's latest `relay_seq` after this push.
    pub latest_relay_seq: u64,
    /// Current committed **Stability Horizon** timestamp.
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
}

/// Response DTO for `GET /v1/authority/relay/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPullResponse {
    /// Relayed **EventBlock** envelopes with `relay_seq > after_seq`, ordered by `relay_seq`.
    pub blocks: Vec<RelayBlockEnvelope>,
    /// Cursor to pass as `after_seq` on the next incremental pull.
    pub next_seq: u64,
    /// Highest assigned `relay_seq` on the Authority.
    pub latest_relay_seq: u64,
    /// Highest pruned `relay_seq` on the Authority.
    pub max_pruned_seq: u64,
    /// `true` if additional blocks exist beyond `next_seq`.
    pub has_more: bool,
}

/// Request DTO for `PUT /v1/authority/relay/snapshots/{horizon_hlc}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotUploadRequest {
    /// Standard RFC 4648 base64-encoded opaque `SnapshotBlock` bytes.
    #[serde(with = "base64_bytes")]
    pub snapshot: Vec<u8>,
}

/// Response DTO for `GET /v1/authority/relay/snapshots/latest` and `.../snapshots/{horizon_hlc}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotResponse {
    /// **Stability Horizon** timestamp of the snapshot.
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
    /// Canonical SHA-256 digest of `snapshot`.
    #[serde(with = "hex_sha256")]
    pub snapshot_sha256: [u8; 32],
    /// Standard RFC 4648 base64-encoded opaque `SnapshotBlock` bytes.
    #[serde(with = "base64_bytes")]
    pub snapshot: Vec<u8>,
}

/// Request DTO for `PUT /v1/authority/consensus/nodes/{node_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinNodeRequest {
    /// Client protocol version (must match [`AUTHORITY_PROTOCOL_VERSION`]).
    pub protocol_version: u32,
    /// Client's currently applied **Stability Horizon** timestamp.
    #[serde(with = "hex_hlc")]
    pub horizon_hlc: Hlc,
    /// SHA-256 digest of the latest snapshot applied by the client, if any.
    #[serde(default, with = "hex_sha256_opt")]
    pub snapshot_sha256: Option<[u8; 32]>,
    /// Highest HLC pushed or locally sealed by this replica.
    #[serde(with = "hex_hlc")]
    pub pushed_hlc: Hlc,
    /// Highest relay sequence number pulled and applied by this replica.
    pub pulled_seq: u64,
}

/// Response DTO for `PUT /v1/authority/consensus/nodes/{node_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinNodeResponse {
    /// Immutable Authority identifier.
    pub authority_id: String,
    /// Joined replica identifier.
    #[serde(with = "hex_node_id")]
    pub node_id: NodeId,
    /// Current two-stage **Stability Horizon** state.
    pub horizon: HorizonState,
    /// Latest uploaded snapshot metadata, if any.
    pub latest_snapshot: Option<SnapshotMeta>,
    /// Current global consensus KV revision.
    pub kv_revision: u64,
    /// Current latest relay sequence number.
    pub latest_relay_seq: u64,
    /// Current highest pruned relay sequence number.
    pub max_pruned_seq: u64,
}

/// Request DTO for `POST /v1/authority/consensus/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusAckRequest {
    /// Reporting replica identifier.
    #[serde(with = "hex_node_id")]
    pub node_id: NodeId,
    /// Replica's highest pushed/local HLC watermark.
    #[serde(with = "hex_hlc")]
    pub pushed_hlc: Hlc,
    /// Replica's highest pulled relay sequence number.
    pub pulled_seq: u64,
}

/// Response DTO for `POST /v1/authority/consensus/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusAckResponse {
    /// Current two-stage **Stability Horizon** state after processing this ack.
    pub horizon: HorizonState,
    /// Current global consensus KV revision (for skipping idle KV polls).
    pub kv_revision: u64,
    /// Non-null when `horizon.horizon_hlc > Hlc::ZERO` and no snapshot has been uploaded for it yet.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_hlc_opt")]
    pub needs_snapshot_hlc: Option<Hlc>,
}

/// Response DTO for `GET /v1/authority/consensus/kv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusKvListResponse {
    /// Current global monotonic consensus KV revision.
    pub kv_revision: u64,
    /// Matching records (including tombstones when `since_version` delta sync is active).
    pub records: Vec<AuthorityRecord>,
}

/// Request DTO for `PUT /v1/authority/consensus/kv/{key}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusKvPutRequest {
    /// Expected current record version (`0` to create a new key).
    pub expected_version: u64,
    /// Validated UTF-8 JSON document string.
    #[serde(with = "json_text")]
    pub value: String,
}

/// Structured error body nested under [`AuthorityApiError::error`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityErrorBody {
    /// Machine-readable error code (e.g. `stale_write_rejected`, `cid_conflict`).
    pub code: String,
    /// Human-readable error message.
    pub message: String,
    /// Current **Stability Horizon** timestamp when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_hlc_opt")]
    pub horizon_hlc: Option<Hlc>,
    /// Sorted list of stale **EventBlock** CIDs (`stale_write_rejected`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_cid_vec_opt"
    )]
    pub stale_cids: Option<Vec<Cid>>,
    /// Sorted list of conflicting **EventBlock** CIDs (`cid_conflict`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "hex_cid_vec_opt"
    )]
    pub conflicting_cids: Option<Vec<Cid>>,
    /// Current record version on CAS `version_conflict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<u64>,
    /// Authority's `max_pruned_seq` on `join_state_mismatch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pruned_seq: Option<u64>,
    /// Authority's latest snapshot metadata when relevant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_snapshot: Option<SnapshotMeta>,
    /// Configured `max_clock_skew_ms` on `clock_skew_too_large`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clock_skew_ms: Option<u64>,
    /// Authority server wall-clock time in ms on `clock_skew_too_large`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_time_ms: Option<u64>,
}

impl fmt::Display for AuthorityErrorBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// Normative JSON error envelope returned by **Authority REST API v1** endpoints.
///
/// # Examples
///
/// ```
/// use loam_core::{AuthorityApiError, Hlc};
///
/// let err = AuthorityApiError::stale_write_rejected(
///     "behind horizon",
///     Hlc::new(100, 0),
///     None,
/// );
/// assert_eq!(err.http_status(), 409);
/// assert_eq!(err.error.code, "stale_write_rejected");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{error}")]
pub struct AuthorityApiError {
    /// Structured error payload (boxed to keep `Result<_, AuthorityApiError>` small).
    pub error: Box<AuthorityErrorBody>,
}

impl AuthorityApiError {
    fn from_code(code: &str, message: impl Into<String>) -> Self {
        Self {
            error: Box::new(AuthorityErrorBody {
                code: code.to_string(),
                message: message.into(),
                horizon_hlc: None,
                stale_cids: None,
                conflicting_cids: None,
                current_version: None,
                max_pruned_seq: None,
                latest_snapshot: None,
                max_clock_skew_ms: None,
                server_time_ms: None,
            }),
        }
    }

    /// Maps `self.error.code` to its normative HTTP status code.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self.error.code.as_str() {
            "invalid_request" | "clock_skew_too_large" | "causal_violation" => 400,
            "node_not_registered" | "kv_not_found" | "snapshot_not_found" => 404,
            "node_evicted"
            | "stale_write_rejected"
            | "cid_conflict"
            | "version_conflict"
            | "join_state_mismatch"
            | "snapshot_conflict"
            | "scope_conflict"
            | "checkpoint_conflict" => 409,
            "payload_too_large" => 413,
            _ => 500,
        }
    }

    /// Constructs a `400 Bad Request` (`invalid_request`) error.
    #[must_use]
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::from_code("invalid_request", message)
    }

    /// Constructs a `400 Bad Request` (`clock_skew_too_large`) error.
    #[must_use]
    pub fn clock_skew_too_large(
        message: impl Into<String>,
        max_clock_skew_ms: u64,
        server_time_ms: u64,
    ) -> Self {
        let mut err = Self::from_code("clock_skew_too_large", message);
        err.error.max_clock_skew_ms = Some(max_clock_skew_ms);
        err.error.server_time_ms = Some(server_time_ms);
        err
    }

    /// Constructs a `404 Not Found` (`node_not_registered`) error.
    #[must_use]
    pub fn node_not_registered(message: impl Into<String>) -> Self {
        Self::from_code("node_not_registered", message)
    }

    /// Constructs a `404 Not Found` (`kv_not_found`) error.
    #[must_use]
    pub fn kv_not_found(message: impl Into<String>) -> Self {
        Self::from_code("kv_not_found", message)
    }

    /// Constructs a `404 Not Found` (`snapshot_not_found`) error.
    #[must_use]
    pub fn snapshot_not_found(message: impl Into<String>) -> Self {
        Self::from_code("snapshot_not_found", message)
    }

    /// Constructs a `409 Conflict` (`node_evicted`) error.
    #[must_use]
    pub fn node_evicted(
        message: impl Into<String>,
        horizon_hlc: Hlc,
        latest_snapshot: Option<SnapshotMeta>,
    ) -> Self {
        let mut err = Self::from_code("node_evicted", message);
        err.error.horizon_hlc = Some(horizon_hlc);
        err.error.latest_snapshot = latest_snapshot;
        err
    }

    /// Constructs a `409 Conflict` (`stale_write_rejected`) error.
    #[must_use]
    pub fn stale_write_rejected(
        message: impl Into<String>,
        horizon_hlc: Hlc,
        stale_cids: Option<Vec<Cid>>,
    ) -> Self {
        let mut err = Self::from_code("stale_write_rejected", message);
        err.error.horizon_hlc = Some(horizon_hlc);
        err.error.stale_cids = stale_cids;
        err
    }

    /// Constructs a `409 Conflict` (`cid_conflict`) error.
    #[must_use]
    pub fn cid_conflict(message: impl Into<String>, conflicting_cids: Vec<Cid>) -> Self {
        let mut err = Self::from_code("cid_conflict", message);
        err.error.conflicting_cids = Some(conflicting_cids);
        err
    }

    /// Constructs a `409 Conflict` (`version_conflict`) error.
    #[must_use]
    pub fn version_conflict(message: impl Into<String>, current_version: u64) -> Self {
        let mut err = Self::from_code("version_conflict", message);
        err.error.current_version = Some(current_version);
        err
    }

    /// Constructs a `409 Conflict` (`join_state_mismatch`) error.
    #[must_use]
    pub fn join_state_mismatch(
        message: impl Into<String>,
        horizon_hlc: Hlc,
        max_pruned_seq: u64,
        latest_snapshot: Option<SnapshotMeta>,
    ) -> Self {
        let mut err = Self::from_code("join_state_mismatch", message);
        err.error.horizon_hlc = Some(horizon_hlc);
        err.error.max_pruned_seq = Some(max_pruned_seq);
        err.error.latest_snapshot = latest_snapshot;
        err
    }

    /// Constructs a `409 Conflict` (`snapshot_conflict`) error.
    #[must_use]
    pub fn snapshot_conflict(
        message: impl Into<String>,
        latest_snapshot: Option<SnapshotMeta>,
    ) -> Self {
        let mut err = Self::from_code("snapshot_conflict", message);
        err.error.latest_snapshot = latest_snapshot;
        err
    }

    /// Constructs a `409 Conflict` (`scope_conflict`) error.
    #[must_use]
    pub fn scope_conflict(message: impl Into<String>) -> Self {
        Self::from_code("scope_conflict", message)
    }

    /// Constructs a `400 Bad Request` (`causal_violation`) error.
    #[must_use]
    pub fn causal_violation(message: impl Into<String>) -> Self {
        Self::from_code("causal_violation", message)
    }

    /// Constructs a `409 Conflict` (`checkpoint_conflict`) error.
    #[must_use]
    pub fn checkpoint_conflict(message: impl Into<String>) -> Self {
        Self::from_code("checkpoint_conflict", message)
    }

    /// Constructs a `413 Payload Too Large` (`payload_too_large`) error.
    #[must_use]
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::from_code("payload_too_large", message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_dtos_reject_malformed_hex_uppercase_hex_bad_base64_and_invalid_json() {
        // Malformed HLC hex lengths (19, 21) and uppercase hex must fail.
        for bad_hlc in [
            "0000019b1847f680000",
            "0000019b1847f68000000",
            "0000019B1847f6800000",
            "0000019g1847f6800000",
        ] {
            assert!(
                decode_hlc_hex(bad_hlc).is_err(),
                "must reject malformed HLC hex `{bad_hlc}`"
            );
            let json = format!(
                r#"{{"horizon_hlc":"{bad_hlc}","sealed_hlc":"00000000000000000000","sealed_seq":0}}"#
            );
            assert!(serde_json::from_str::<HorizonState>(&json).is_err());
        }

        // Malformed Cid / NodeId / snapshot_sha256 lengths (63, 65) and uppercase hex must fail.
        let valid_64 = "a".repeat(64);
        let upper_64 = "A".repeat(64);
        let short_63 = "a".repeat(63);
        let long_65 = "a".repeat(65);
        for bad_64 in [&upper_64, &short_63, &long_65] {
            assert!(decode_cid_hex(bad_64).is_err());
            assert!(decode_node_id_hex(bad_64).is_err());
            assert!(decode_sha256_hex(bad_64).is_err());

            let meta_json =
                format!(r#"{{"horizon_hlc":"00000000000000000000","snapshot_sha256":"{bad_64}"}}"#);
            assert!(serde_json::from_str::<SnapshotMeta>(&meta_json).is_err());
        }

        // Invalid base64 (non-base64 chars and missing `=` padding) must fail.
        for bad_b64 in ["***", "AQAAAAE", "AQ==!"] {
            let env_json = format!(
                r#"{{"cid":"{valid_64}","hlc_ts":"00000000000000000000","payload":"{bad_b64}"}}"#
            );
            assert!(
                serde_json::from_str::<RelayBlockEnvelope>(&env_json).is_err(),
                "must reject invalid base64 `{bad_b64}`"
            );
            let snap_json = format!(r#"{{"snapshot":"{bad_b64}"}}"#);
            assert!(serde_json::from_str::<SnapshotUploadRequest>(&snap_json).is_err());
        }

        // Invalid JSON text in ConsensusKvPutRequest and AuthorityRecord must fail.
        let bad_put = r#"{"expected_version":0,"value":"{not-json"}"#;
        assert!(serde_json::from_str::<ConsensusKvPutRequest>(bad_put).is_err());

        // Inconsistent AuthorityRecord states (deleted=true with value, deleted=false with null, invalid JSON, empty key) must fail.
        for bad_rec in [
            r#"{"key":"","version":1,"deleted":false,"value":"1"}"#,
            r#"{"key":"k","version":1,"deleted":true,"value":"1"}"#,
            r#"{"key":"k","version":1,"deleted":false,"value":null}"#,
            r#"{"key":"k","version":1,"deleted":false,"value":"{bad"}"#,
        ] {
            assert!(
                serde_json::from_str::<AuthorityRecord>(bad_rec).is_err(),
                "must reject invalid AuthorityRecord `{bad_rec}`"
            );
        }
    }
}
