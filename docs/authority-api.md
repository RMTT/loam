# Authority REST API v1

Normative HTTP and JSON contract for an external **Authority** backend serving embedded `LoamDb` replicas.

## 1. Overview

Loam runs as an embedded SQLite CRDT **Document** database inside client applications. An optional **Authority** exposes two independent, transport-agnostic capabilities over HTTP+JSON:

1. **Blind Store-and-Forward Relay:** accepts opaque **EventBlock** envelopes and replica-exported **SnapshotBlock** blobs without parsing CRDT mutation internals (`ops_bytes` or `collections_state`), and prunes relayed blocks strictly behind uploaded snapshots (`hlc_ts <= horizon_hlc`).
2. **Consensus & Membership:** coordinates active-replica membership, a two-stage race-free **Stability Horizon** (`sealed_hlc` -> `horizon_hlc`), and linearizable Compare-And-Swap (CAS) application consensus KV with a global monotonic `revision`.

Loam crates embed no HTTP client/server runtime and no built-in payload encryption or cryptographic signing:

- `loam-core` provides canonical binary wire codecs, SHA-256 `Cid` and `snapshot_sha256` digests, and `serde` JSON Data Transfer Objects (DTOs) matching this specification.
- `loam-authority` provides an optional, transport-agnostic Rust reference engine (`AuthorityService`) implementing all 13 endpoints for host applications that choose to wrap it.

When no **Authority** is configured or reachable, replicas continue reading, writing, and synchronizing peer-to-peer over **MST** and `SyncSession` as **Tentative Event**s (`is_stable = 0`) without interruption. Authority consensus state syncs exclusively through this REST API and is never relayed inside P2P `SyncSession` messages.

## 2. Conventions

### Base path and mounting

All 13 routes live under `/v1/authority`. Host applications may mount them under any application prefix, such as `/tenants/{tenant_id}/v1/authority`.

### Content type

All request and response bodies must use `Content-Type: application/json; charset=utf-8`.

### Authentication, tenancy, and `authority_id` pinning

Authentication, authorization, rate limiting, TLS/mTLS, and multi-tenant routing belong to the host application's HTTP layer (for example, Bearer tokens, JWTs, mTLS, or HTTP request signatures). Each logical **Authority** instance exposes an immutable string identifier `authority_id` returned by `GET /v1/authority/status` and `PUT /v1/authority/consensus/nodes/{node_id}`. Embedded replicas pin `authority_id` in `_loam_meta` and reject responses from a mismatched `authority_id` until `db.authority().leave()` clears the pin.

### Primitive JSON encodings

| Logical type | Binary size / format | JSON representation | Constraints |
| :--- | :--- | :--- | :--- |
| `Cid` | 32 bytes (SHA-256) | Lowercase hex string | `^[0-9a-f]{64}$` |
| `NodeId` | 32 bytes | Lowercase hex string | `^[0-9a-f]{64}$` |
| `snapshot_sha256` | 32 bytes (SHA-256) | Lowercase hex string | `^[0-9a-f]{64}$` |
| `Hlc` | 10-byte big-endian (`u64 physical_ms \|\| u16 counter`) | Lowercase hex string | `^[0-9a-f]{20}$` |
| Binary payload / snapshot | Canonical Loam wire frame | Standard RFC 4648 base64 with `=` padding | Exact padded base64 bytes |
| Consensus KV `value` | UTF-8 JSON document | JSON string (or `null` when `deleted = true`) | Validated UTF-8 JSON text when live |

`Hlc` uses 20-char lowercase hex rather than a JSON number to avoid 53-bit IEEE-754 integer precision loss across JSON parsers while preserving exact lexicographical ordering (`a < b` as strings if and only if `a < b` as `Hlc`). Uppercase hex digits (`A-F`) and non-canonical lengths are rejected.

### Error envelope

All `4xx` and `5xx` responses return JSON matching:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "request body is not valid JSON"
  }
}
```

| HTTP status | `error.code` | Extra fields on `error` | Cause |
| :--- | :--- | :--- | :--- |
| `400 Bad Request` | `invalid_request` | — | Malformed JSON, invalid hex/base64, empty batch, invalid KV key or non-JSON KV value, unsupported `protocol_version`, or out-of-range cursor/limit |
| `400 Bad Request` | `clock_skew_too_large` | `max_clock_skew_ms`, `server_time_ms` | Block or watermark `hlc_ts.physical_ms` (`pushed_hlc`) exceeds `server_time_ms + max_clock_skew_ms` |
| `404 Not Found` | `node_not_registered` | — | `ack` or `remove_node` targeted a `node_id` not active on the Authority |
| `404 Not Found` | `kv_not_found` | — | `GET` or `DELETE` targeted an absent (or already tombstoned on `DELETE`) KV key |
| `404 Not Found` | `snapshot_not_found` | — | No **SnapshotBlock** exists yet or none matches `{horizon_hlc}` |
| `409 Conflict` | `node_evicted` | `horizon_hlc`, `latest_snapshot` (opt) | Evicted `node_id` attempted relay push or consensus `ack`; client must fast-forward and re-join |
| `409 Conflict` | `stale_write_rejected` | `horizon_hlc`, `stale_cids` (opt) | Block `hlc_ts <= horizon_hlc` or `ack.pushed_hlc < horizon_hlc` |
| `409 Conflict` | `cid_conflict` | `conflicting_cids` | Same `cid` pushed with a different `hlc_ts` or `payload` SHA-256 |
| `409 Conflict` | `version_conflict` | `current_version` | CAS `expected_version` did not match current KV row version (`0` for absent) |
| `409 Conflict` | `join_state_mismatch` | `horizon_hlc`, `max_pruned_seq`, `latest_snapshot` (opt) | Join `horizon_hlc`, `snapshot_sha256`, `pushed_hlc`, or `pulled_seq` lags behind Authority state |
| `409 Conflict` | `snapshot_conflict` | `latest_snapshot` (opt) | Snapshot uploaded for `{horizon_hlc}` has a different `snapshot_sha256` than an existing snapshot at that horizon |
| `413 Payload Too Large` | `payload_too_large` | — | Relay batch exceeds configured block count or byte limit |

Example `409 Conflict` (`stale_write_rejected`):

```json
{
  "error": {
    "code": "stale_write_rejected",
    "message": "one or more EventBlocks are at or behind the Stability Horizon",
    "horizon_hlc": "0000019b1847f6800000",
    "stale_cids": [
      "5d14a8c3e9207b6f41c8e2a509d3f7b184c6a2e09f53d1b7c482e6a0f3915d24"
    ]
  }
}
```

## 3. Endpoints (13 routes)

### Discovery (1 endpoint)

#### 3.1. `GET /v1/authority/status`

Returns the Authority's immutable `authority_id`, `protocol_version`, current two-stage `horizon` state, latest `SnapshotMeta`, relay sequence bounds, global `kv_revision`, and optional `max_clock_skew_ms`.

##### Response `200 OK`

```json
{
  "protocol_version": 1,
  "authority_id": "auth-prod-us-east-1",
  "horizon": {
    "horizon_hlc": "0000019b1847f6800000",
    "sealed_hlc": "0000019b1847f6800000",
    "sealed_seq": 42
  },
  "latest_snapshot": {
    "horizon_hlc": "0000019b1847f6800000",
    "snapshot_sha256": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371"
  },
  "latest_relay_seq": 45,
  "max_pruned_seq": 40,
  "kv_revision": 12,
  "max_clock_skew_ms": 30000
}
```

- `protocol_version`: `1`.
- `authority_id`: immutable string identifying this logical Authority instance.
- `horizon`: `{ horizon_hlc, sealed_hlc, sealed_seq }` (all zeros initially).
- `latest_snapshot`: `null` before any **SnapshotBlock** is uploaded, or `{ horizon_hlc, snapshot_sha256 }`.
- `latest_relay_seq`: highest assigned monotonic `relay_seq` (`0` initially).
- `max_pruned_seq`: highest `relay_seq` pruned behind a verified snapshot (`0` initially).
- `kv_revision`: global monotonic revision across `_loam/horizon`, `_loam/snapshot`, and app consensus KV.
- `max_clock_skew_ms`: optional maximum allowed future physical clock skew in milliseconds (`null` when disabled).

---

### Blind Relay (5 endpoints)

#### 3.2. `POST /v1/authority/relay/blocks`

Accepts an atomic batch of opaque **EventBlock** envelopes (`{ cid, hlc_ts, payload }`) from a replica for store-and-forward distribution.

##### Request body (`RelayPushRequest`)

```json
{
  "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
  "blocks": [
    {
      "cid": "2c8a91e4f0b73d62a514c890e7f1b32d48a6c905e172f4b8d306a9e2c5174f80",
      "hlc_ts": "0000019b184800000000",
      "payload": "AQAAAAE="
    }
  ]
}
```

##### Atomic validation rules

Validation is all-or-nothing; no state mutates if any check fails:

1. Reject evicted `node_id` with `409 Conflict` (`node_evicted`).
2. Reject empty `blocks` (`400 invalid_request`) or batches exceeding block-count/byte caps (`413 payload_too_large`).
3. Reject empty `payload` (`400 invalid_request`).
4. If `max_clock_skew_ms` is configured, verify `hlc_ts.physical_ms <= server_time_ms + max_clock_skew_ms` (`400 clock_skew_too_large`).
5. Verify `hlc_ts > horizon.horizon_hlc`; exact equality `hlc_ts == horizon_hlc` is rejected (`409 stale_write_rejected`).
6. Deduplicate by `cid` against both existing relay entries and earlier blocks in the batch: if `(hlc_ts, SHA-256(payload))` matches, count as idempotent duplicate without assigning a new `relay_seq`; if either differs, reject (`409 cid_conflict`).

The blind relay never parses `EventBlock` mutations (`ops_bytes`).

##### Response `200 OK` (`RelayPushResponse`)

```json
{
  "accepted_count": 1,
  "duplicate_count": 0,
  "latest_relay_seq": 46,
  "horizon_hlc": "0000019b1847f6800000"
}
```

#### 3.3. `GET /v1/authority/relay/blocks?after_seq=<u64>&limit=<u32>`

Fetches opaque **EventBlock** envelopes with `relay_seq > after_seq` in ascending `relay_seq` order.

- `after_seq`: optional `u64` cursor (defaults to `0`; must not exceed `latest_relay_seq` or `400 invalid_request`).
- `limit`: optional `u32` page size (`>= 1`; defaults to `256`, capped at `1024`).

##### Response `200 OK` (`RelayPullResponse`)

```json
{
  "blocks": [
    {
      "relay_seq": 46,
      "cid": "2c8a91e4f0b73d62a514c890e7f1b32d48a6c905e172f4b8d306a9e2c5174f80",
      "hlc_ts": "0000019b184800000000",
      "payload": "AQAAAAE="
    }
  ],
  "next_seq": 46,
  "latest_relay_seq": 46,
  "max_pruned_seq": 40,
  "has_more": false
}
```

#### 3.4. `PUT /v1/authority/relay/snapshots/{horizon_hlc}`

Uploads an opaque replica-exported **SnapshotBlock** for `horizon_hlc`, computes `snapshot_sha256`, updates `_loam/snapshot`, and runs snapshot-gated relay pruning (`WHERE hlc_ts <= horizon_hlc`) while updating `max_pruned_seq`.

- Path parameter `{horizon_hlc}` must be 20-char lowercase hex (`> Hlc::ZERO`, and must match a committed Authority horizon milestone in `horizon_milestones` <= `current horizon.horizon_hlc`). Uploading an arbitrary non-milestone `horizon_hlc` returns `400 invalid_request`. Also enforces configurable snapshot size (`64 MiB` default) and retained snapshot count (`32` default) caps.

##### Request body (`SnapshotUploadRequest`)

```json
{
  "snapshot": "AQAAAAE="
}
```

##### Response `200 OK` (`SnapshotMeta`)

```json
{
  "horizon_hlc": "0000019b1847f6800000",
  "snapshot_sha256": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371"
}
```

Uploading the same bytes (`snapshot_sha256`) for an existing `horizon_hlc` is idempotent; uploading different bytes for the same `horizon_hlc` returns `409 Conflict` (`snapshot_conflict`).

#### 3.5. `GET /v1/authority/relay/snapshots/latest`

Fetches the latest stored **SnapshotBlock** (`SnapshotResponse`), or `404 snapshot_not_found` if none has been uploaded.

##### Response `200 OK` (`SnapshotResponse`)

```json
{
  "horizon_hlc": "0000019b1847f6800000",
  "snapshot_sha256": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371",
  "snapshot": "AQAAAAE="
}
```

#### 3.6. `GET /v1/authority/relay/snapshots/{horizon_hlc}`

Fetches an immutable historical **SnapshotBlock** by 20-char lowercase hex `horizon_hlc`, returning `SnapshotResponse` or `404 snapshot_not_found`.

---

### Consensus & Membership (7 endpoints)

#### 3.7. `PUT /v1/authority/consensus/nodes/{node_id}`

Registers or re-joins an active replica (`node_id` is 64-char lowercase hex) after verifying state readiness.

##### Request body (`JoinNodeRequest`)

```json
{
  "protocol_version": 1,
  "horizon_hlc": "0000019b1847f6800000",
  "snapshot_sha256": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371",
  "pushed_hlc": "0000019b184800000000",
  "pulled_seq": 45
}
```

##### Validation rules

1. `protocol_version == 1` (`400 invalid_request`).
2. If `max_clock_skew_ms` is configured, `pushed_hlc.physical_ms <= server_time_ms + max_clock_skew_ms` (`400 clock_skew_too_large`), and any pre-existing `sealed_hlc` rollback adjusts `sealed_seq` to `latest_relay_seq`.
3. `pulled_seq <= latest_relay_seq` (`400 invalid_request`).
4. `horizon_hlc == current_horizon.horizon_hlc`, `snapshot_sha256 == latest_snapshot.map(|s| s.snapshot_sha256)`, `pushed_hlc >= current_horizon.horizon_hlc`, and `pulled_seq >= max_pruned_seq` (`409 join_state_mismatch` otherwise).
5. Clears any prior eviction on `node_id` and records `(pushed_hlc, pulled_seq)` in the active quorum.

##### Response `200 OK` (`JoinNodeResponse`)

```json
{
  "authority_id": "auth-prod-us-east-1",
  "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
  "horizon": {
    "horizon_hlc": "0000019b1847f6800000",
    "sealed_hlc": "0000019b1847f6800000",
    "sealed_seq": 42
  },
  "latest_snapshot": {
    "horizon_hlc": "0000019b1847f6800000",
    "snapshot_sha256": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371"
  },
  "kv_revision": 12,
  "latest_relay_seq": 46,
  "max_pruned_seq": 40
}
```

#### 3.8. `DELETE /v1/authority/consensus/nodes/{node_id}`

Evicts or removes an active replica from the **Stability Horizon** quorum, immediately re-evaluating the two-stage barrier so a lagging or offline peer can no longer stall consensus. Returns `200 OK` with `HorizonState` (or `404 node_not_registered` if unknown).

#### 3.9. `POST /v1/authority/consensus/ack`

Reports a replica's `(pushed_hlc, pulled_seq)` watermark and advances the two-stage **Stability Horizon** barrier:

- **Rejection checks:** unknown node -> `404 node_not_registered`; evicted node -> `409 node_evicted`; `pushed_hlc < horizon.horizon_hlc` -> `409 stale_write_rejected`; `pushed_hlc.physical_ms > server_time_ms + max_clock_skew_ms` -> `400 clock_skew_too_large`; `pulled_seq > latest_relay_seq` -> `400 invalid_request`.
- **Retry clamping:** active node progress updates monotonically via `max(prev, incoming)`.
- **Two-stage barrier:**
  1. **Seal:** when `sealed_hlc == horizon_hlc` and `min(active.pushed_hlc) > horizon_hlc`, seal `sealed_hlc = min(active.pushed_hlc)` and `sealed_seq = latest_relay_seq`.
  2. **Advance:** when `sealed_hlc > horizon_hlc` and every active node satisfies `pulled_seq >= sealed_seq`, advance `horizon_hlc = sealed_hlc`, increment `kv_revision`, and update `_loam/horizon`.

##### Request body (`ConsensusAckRequest`)

```json
{
  "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
  "pushed_hlc": "0000019b184800000000",
  "pulled_seq": 46
}
```

##### Response `200 OK` (`ConsensusAckResponse`)

```json
{
  "horizon": {
    "horizon_hlc": "0000019b184800000000",
    "sealed_hlc": "0000019b184800000000",
    "sealed_seq": 46
  },
  "kv_revision": 13,
  "needs_snapshot_hlc": "0000019b184800000000"
}
```

`needs_snapshot_hlc` is non-null whenever `horizon.horizon_hlc > Hlc::ZERO` and no snapshot has yet been uploaded for `horizon.horizon_hlc`. Clients also observe `kv_revision` so idle KV polling can be skipped when `kv_revision` has not changed.

#### 3.10. `GET /v1/authority/consensus/kv?prefix=<str>&since_version=<u64>`

Lists `_loam_authority` consensus records matching optional `prefix` and optional `version > since_version` (including tombstones `deleted = true` so delta sync propagates deletions).

##### Response `200 OK` (`ConsensusKvListResponse`)

```json
{
  "kv_revision": 13,
  "records": [
    {
      "key": "_loam/horizon",
      "version": 13,
      "deleted": false,
      "value": "{\"horizon_hlc\":\"0000019b184800000000\",\"sealed_hlc\":\"0000019b184800000000\",\"sealed_seq\":46}"
    },
    {
      "key": "app/config/feature_x",
      "version": 11,
      "deleted": true,
      "value": null
    }
  ]
}
```

#### 3.11. `GET /v1/authority/consensus/kv/{key}`

Returns a single `AuthorityRecord` by key, or `404 kv_not_found` if absent.

#### 3.12. `PUT /v1/authority/consensus/kv/{key}`

Performs a linearizable Compare-And-Swap (CAS) write on an application KV key (rejecting `_loam/` keys with `400 invalid_request`).

##### Request body (`ConsensusKvPutRequest`)

```json
{
  "expected_version": 0,
  "value": "{\"enabled\":true}"
}
```

- `value` must be a valid UTF-8 JSON document string (`400 invalid_request` otherwise).
- `expected_version` must equal the current record's `version` (`0` if absent; `409 version_conflict` with `current_version` otherwise).
- On success, `kv_revision` increments monotonically by `1` and the returned `AuthorityRecord` carries `version = kv_revision`, `deleted = false`.

#### 3.13. `DELETE /v1/authority/consensus/kv/{key}?expected_version=<u64>`

Performs a linearizable CAS delete on an application KV key (rejecting `_loam/` keys with `400 invalid_request`, missing or already deleted keys with `404 kv_not_found`, and version mismatches with `409 version_conflict`). Increments `kv_revision` and persists a versioned tombstone (`deleted: true`, `value: null`).

## 4. Binary wire formats

All multi-byte integers in canonical binary payloads are big-endian.

### 4.1. `EventBlock` wire format (version `0x01`)

Matches [codec.rs](../crates/loam-core/src/codec.rs) and [model.rs](../crates/loam-core/src/model.rs):

```text
single_block_frame :=
  version      : u8  = 0x01
  block_body

block_body :=
  cid          : [u8; 32]
  hlc_ts       : [u8; 10]      // u64 physical_ms (BE) || u16 counter (BE)
  node_id      : [u8; 32]
  parents_blob : {
    parent_count : u32 (BE)
    parents      : [u8; 32][parent_count]   // strictly ascending, deduplicated
  }
  ops_len      : u32 (BE)
  ops_bytes    : [u8; ops_len]
```

#### `Cid` preimage

```text
cid == SHA-256(
  b"loam:event:v1:"
  || parents_blob     // exact 4 + parent_count * 32 bytes
  || ops_bytes        // exact ops_len bytes
  || hlc_ts           // 10 bytes
  || node_id          // 32 bytes
)
```

### 4.2. `SnapshotBlock` wire format (version `0x01`)

Replicas export **SnapshotBlock**s at an agreed `horizon_hlc` and upload them opaquely to `PUT /v1/authority/relay/snapshots/{horizon_hlc}`. The **Authority** records `snapshot_sha256 = SHA-256(snapshot_bytes)` in `_loam/snapshot`; cold-starting and fast-forwarding replicas verify `SHA-256(snapshot_bytes) == expected_snapshot_sha256`.

```text
snapshot_frame :=
  version           : u8  = 0x01
  horizon_hlc       : [u8; 10]     // > Hlc::ZERO
  frontier          : {
    count           : u32 (BE)
    cids            : [u8; 32][count]        // strictly ascending, deduplicated
  }
  boundary_anchors  : {
    count           : u32 (BE)
    cids            : [u8; 32][count]        // strictly ascending, deduplicated
  }
  collections_count : u32 (BE)
  collections       : snapshot_collection[collections_count]  // sorted strictly ascending by name

snapshot_collection :=
  name_len          : u32 (BE)
  name              : UTF-8 bytes[name_len]
  doc_count         : u32 (BE)
  documents         : snapshot_doc[doc_count]                 // sorted strictly ascending by doc_id

snapshot_doc :=
  doc_id_len        : u32 (BE)
  doc_id            : UTF-8 bytes[doc_id_len]
  field_count       : u32 (BE)
  fields            : snapshot_field[field_count]             // sorted strictly ascending by field name
  map_count         : u32 (BE)
  map_fields        : snapshot_map_field[map_count]         // sorted strictly ascending by field name
  has_tombstone     : u8 (0 | 1)
  tombstone         : snapshot_stamp?                       // present iff has_tombstone == 1

snapshot_field :=
  name_len          : u32 (BE)
  name              : UTF-8 bytes[name_len]
  stamp             : snapshot_stamp
  value             : canonical Value encoding

snapshot_map_field :=
  name_len          : u32 (BE)
  name              : UTF-8 bytes[name_len]
  entry             : snapshot_map_entry

snapshot_map_entry :=
  mask              : u8           // bit0=scalar, bit1=tombstone, bit2=map_stamp, bit3=entries
  scalar            : (snapshot_stamp || Value)?
  tombstone         : snapshot_stamp?
  map_stamp         : snapshot_stamp?
  entry_count       : u32 (BE)?    // present iff bit3 set
  entries           : (MapKey || snapshot_map_entry)[entry_count]

snapshot_stamp :=
  hlc_ts            : [u8; 10]
  node_id           : [u8; 32]
  is_stable         : u8 (0 | 1)
```

## 5. Client-authority flows

1. **Offline and P2P-only operation.** Replicas operate with or without an Authority. Local writes and peer-to-peer `SyncSession` exchanges run uninterrupted as **Tentative Event**s (`is_stable = 0`).
2. **Discovery, pinning, and join.** A replica fetches `GET /v1/authority/status`, pins `authority_id` in `_loam_meta`, and joins via `db.authority().prepare_join()` -> `PUT /v1/authority/consensus/nodes/{node_id}` -> `db.authority().apply_join(&resp)`.
3. **Blind relay push/pull & two-stage horizon consensus.** Replicas push materialized post-horizon blocks via `prepare_push()` (or bounded pagination via `prepare_push_batch(after_hlc, max_blocks, max_bytes)` paired with `record_pushed_hlc` / `last_pushed_hlc`) -> `POST /v1/authority/relay/blocks`, pull missed blocks via `GET /v1/authority/relay/blocks` -> `apply_relay_blocks(&resp)` (persisting `authority_last_pulled_seq`), and heartbeat `(pushed_hlc, pulled_seq)` via `prepare_ack()` -> `POST /v1/authority/consensus/ack` -> `apply_horizon(resp.horizon)`. Advancing `horizon_hlc` flips `_loam_history_log`, live inline `_loam_*` columns (including delta rows on hot documents touched post-horizon), and `_loam_dormant_state` entries up to `horizon_hlc` to `is_stable = 1`.
4. **Consensus KV delta sync.** Replicas poll `GET /v1/authority/consensus/kv?since_version=...` whenever `kv_revision` advances and commit records via `db.authority().apply_records(&records)` into the write-protected `_loam_authority` table (readable via `db.authority()`, `reader.authority()`, and read-only `sql_query` including `json_extract`).
5. **Leave.** Calling `DELETE /v1/authority/consensus/nodes/{node_id}` followed by `db.authority().leave()` clears `_loam_authority`, `authority_id`, `authority_last_pulled_seq`, and `authority_last_pushed_hlc` atomically while preserving local **Present Table**s.

## 6. Rust reference types

| REST endpoint / payload | `loam-core` DTO / type | `loam-authority` reference method |
| :--- | :--- | :--- |
| `GET /v1/authority/status` (`200`) | `AuthorityStatusResponse` | `AuthorityService::status(&self)` |
| `POST /v1/authority/relay/blocks` | `RelayPushRequest` / `RelayPushResponse` | `AuthorityService::push_blocks(&mut self, &RelayPushRequest)` |
| `GET /v1/authority/relay/blocks` (`200`) | `RelayPullResponse` | `AuthorityService::pull_blocks(&self, after_seq, limit)` |
| `PUT /v1/authority/relay/snapshots/{horizon_hlc}` | `SnapshotUploadRequest` / `SnapshotMeta` | `AuthorityService::upload_snapshot(&mut self, horizon_hlc, &SnapshotUploadRequest)` |
| `GET /v1/authority/relay/snapshots/...` | `SnapshotResponse` | `AuthorityService::latest_snapshot()` / `snapshot_by_hlc(horizon_hlc)` |
| `PUT /v1/authority/consensus/nodes/{node_id}` | `JoinNodeRequest` / `JoinNodeResponse` | `AuthorityService::join_node(&mut self, node_id, &JoinNodeRequest)` |
| `DELETE /v1/authority/consensus/nodes/{node_id}` | `HorizonState` | `AuthorityService::remove_node(&mut self, node_id)` |
| `POST /v1/authority/consensus/ack` | `ConsensusAckRequest` / `ConsensusAckResponse` | `AuthorityService::ack(&mut self, &ConsensusAckRequest)` |
| `GET /v1/authority/consensus/kv` | `ConsensusKvListResponse` | `AuthorityService::list_kv(&self, prefix, since_version)` |
| `GET /v1/authority/consensus/kv/{key}` | `AuthorityRecord` | `AuthorityService::get_kv(&self, key)` |
| `PUT /v1/authority/consensus/kv/{key}` | `ConsensusKvPutRequest` / `AuthorityRecord` | `AuthorityService::put_kv(&mut self, key, &ConsensusKvPutRequest)` |
| `DELETE /v1/authority/consensus/kv/{key}` | `AuthorityRecord` | `AuthorityService::delete_kv(&mut self, key, expected_version)` |
| `4xx` / `5xx` error envelope | `AuthorityApiError` / `AuthorityErrorBody` | Returned by `AuthorityService` methods |
