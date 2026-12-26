# Authority REST API v1

Normative HTTP and JSON contract for an external **Authority** backend serving embedded `LoamDb` replicas. The machine-readable OpenAPI 3.2 schema is authored in TypeSpec ([crates/loam-authority/typespec/](../crates/loam-authority/typespec/)) and compiled via `npm run build` to [crates/loam-authority/openapi.yaml](../crates/loam-authority/openapi.yaml) (embedded as `loam_authority::OPENAPI_SPEC_YAML`).

## 1. Overview

Loam runs as an embedded SQLite CRDT **Document** database inside client applications. An optional **Authority** exposes two independent, transport-agnostic capabilities over HTTP+JSON (`protocol_version = 1`):

1. **Metadata-Aware Causal Router & Blind CRDT Metadata Engine:** validates and sequences encrypted **EventBlock** batches strictly from plaintext metadata (`EventBlockMeta`), serves filtered (optionally sliced) pulls with `projected_parents` and compact Merkle multiproofs, tracks value-free per-**Document** LWW metadata for automatic blind horizon compaction and optional `CompactedDocCheckpoint` folding, and assembles on-demand paginated **Causal-Cut Bootstrap** baselines.
2. **Consensus & Membership:** coordinates active-replica membership, a two-stage race-free **Stability Horizon** (`sealed_hlc` -> `horizon_hlc`) over **Causal Sequence** (`causal_seq`), and linearizable Compare-And-Swap (CAS) application consensus KV with a global monotonic `revision`.

Document payload encryption is always mandatory on **Authority** transit via an application-supplied `PayloadCipher` trait seam. Loam crates embed no HTTP client/server runtime, no built-in encryption algorithm, and no key provider:

- `loam-core` provides canonical binary wire codecs, key-independent `docs_merkle_root` `Cid` hashing, `canonical_doc_aad`, `PayloadCipher`, and `serde` JSON Data Transfer Objects (DTOs) matching [crates/loam-authority/openapi.yaml](../crates/loam-authority/openapi.yaml) (using internally-tagged `{ "type": "..." }` enums for `SyncFilter`, `SyncMode`, `DocOpKindMeta`, and `FieldOpMeta`, and `snake_case` `MapKeyOpKind`).
- `loam-authority` defines only the client-to-**Authority** `Authority` trait covering all 13 endpoints and embeds `OPENAPI_SPEC_YAML` (re-exported by `loam`), compiled from TypeSpec in [crates/loam-authority/typespec/](../crates/loam-authority/typespec/). The `loam` crate hosts the opt-in in-memory `MemoryAuthority` / `AuthorityService` example engine (`authority-memory`) and the Axum reference HTTP server (`authority-server`: `loam::server::router`, live `/v1/authority/openapi.yaml` endpoint serving the TypeSpec-compiled spec, and the `loam-authority-server` binary).

When no **Authority** is configured or reachable, `SyncMode::Full` replicas continue reading, writing, and synchronizing peer-to-peer over **MST** and `SyncSession` as **Tentative Event**s (`is_stable = 0`) without interruption and without requiring a `PayloadCipher`. Authority consensus state syncs exclusively through this REST API and is never relayed inside P2P `SyncSession` messages.

## 2. Conventions

### Base path and mounting

All 13 routes live under `/v1/authority`. Host applications may mount them under any application prefix, such as `/tenants/{tenant_id}/v1/authority`.

### Content type

All request and response bodies must use `Content-Type: application/json; charset=utf-8`.

### Authentication, tenancy, and `authority_id` pinning

Authentication, authorization, rate limiting, TLS/mTLS, and multi-tenant routing belong to the host application's HTTP layer (for example, Bearer tokens, JWTs, mTLS, or HTTP request signatures). Each logical **Authority** instance exposes an immutable string identifier `authority_id` returned by `GET /v1/authority/status` and `PUT /v1/authority/consensus/nodes/{node_id}`. Embedded replicas pin `authority_id` in `_loam_meta` and reject responses from a mismatched `authority_id` until `db.authority().leave()` (in `SyncMode::Full`) or `db.authority().leave_and_reset_to_full()` clears the pin.

### Primitive JSON encodings

| Logical type | Binary size / format | JSON representation | Constraints |
| :--- | :--- | :--- | :--- |
| `Cid` | 32 bytes (SHA-256) | Lowercase hex string | `^[0-9a-f]{64}$` |
| `NodeId` | 32 bytes | Lowercase hex string | `^[0-9a-f]{64}$` |
| `expected_chunk_set_hash` / `payload_commitment` / Merkle hash | 32 bytes (SHA-256) | Lowercase hex string | `^[0-9a-f]{64}$` |
| `Hlc` | 10-byte big-endian (`u64 physical_ms \|\| u16 counter`) | Lowercase hex string | `^[0-9a-f]{20}$` |
| `block_nonce` / `key_hash` (`hash16`) | 16 bytes | Lowercase hex string | `^[0-9a-f]{32}$` |
| `ciphertext` / `ciphertexts` | AEAD ciphertext bytes | Standard RFC 4648 base64 with `=` padding | Exact padded base64 bytes |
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
| `400 Bad Request` | `invalid_request` | — | Malformed JSON, invalid hex/base64, empty batch, wrong ciphertext count, invalid `SyncFilter` (e.g. `scopes: Some(_)` on an unscoped **Collection**), invalid KV key or non-JSON KV value, unsupported `protocol_version`, or out-of-range cursor/limit |
| `400 Bad Request` | `clock_skew_too_large` | `max_clock_skew_ms`, `server_time_ms` | Block or watermark `hlc_ts.physical_ms` (`pushed_hlc`) exceeds `server_time_ms + max_clock_skew_ms` |
| `400 Bad Request` | `causal_violation` | — | Non-root `Hlc::ZERO`, self-parent, cycle, or `parent.hlc_ts >= child.hlc_ts` |
| `404 Not Found` | `node_not_registered` | — | `ack`, `remove_node`, or gated `push_blocks` targeted a `node_id` not active on the Authority |
| `404 Not Found` | `kv_not_found` | — | `GET` or `DELETE` targeted an absent (or already tombstoned on `DELETE`) KV key |
| `409 Conflict` | `node_evicted` | `horizon_hlc` | Evicted `node_id` attempted relay push or consensus `ack`; client must fast-forward via bootstrap and re-join |
| `409 Conflict` | `stale_write_rejected` | `horizon_hlc`, `stale_cids` (opt) | Block `hlc_ts <= horizon_hlc` or `ack.pushed_hlc < horizon_hlc` |
| `409 Conflict` | `cid_conflict` | `conflicting_cids` | Same `cid` pushed with differing metadata, nonce, or ciphertexts |
| `409 Conflict` | `scope_conflict` | — | Mixed scoped/unscoped **Collection** usage or immutable **Scope** mismatch |
| `409 Conflict` | `checkpoint_conflict` | — | Checkpoint `horizon_hlc > current_horizon` or mismatched/empty `expected_chunk_set_hash` |
| `409 Conflict` | `version_conflict` | `current_version` | CAS `expected_version` did not match current KV row version (`0` for absent) |
| `409 Conflict` | `join_state_mismatch` | `horizon_hlc`, `max_pruned_seq` | Join `horizon_hlc`, `pushed_hlc`, or `pulled_seq` lags behind Authority state, or bootstrap `cut_seq` has been compacted away |
| `413 Payload Too Large` | `payload_too_large` | — | Relay batch exceeds configured block-count/byte cap, total retained ciphertext cap, or KV value cap |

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

Returns the Authority's immutable `authority_id`, `protocol_version`, current two-stage `horizon` state (including `horizon_frontier`), causal sequence bounds, global `kv_revision`, and optional `max_clock_skew_ms`.

##### Response `200 OK` (`AuthorityStatusResponse`)

```json
{
  "protocol_version": 1,
  "authority_id": "auth-prod-us-east-1",
  "horizon": {
    "horizon_hlc": "0000019b1847f6800000",
    "sealed_hlc": "0000019b1847f6800000",
    "sealed_seq": 42,
    "horizon_frontier": [
      "2c8a91e4f0b73d62a514c890e7f1b32d48a6c905e172f4b8d306a9e2c5174f80"
    ]
  },
  "latest_causal_seq": 45,
  "max_pruned_seq": 40,
  "kv_revision": 12,
  "max_clock_skew_ms": 30000
}
```

- `protocol_version`: `1`.
- `authority_id`: immutable string identifying this logical Authority instance.
- `horizon`: `{ horizon_hlc, sealed_hlc, sealed_seq, horizon_frontier }` (zeros and empty array initially).
- `latest_causal_seq`: highest assigned monotonic **Causal Sequence** number (`0` initially).
- `max_pruned_seq`: highest **Causal Sequence** number pruned behind the **Stability Horizon** (`0` initially).
- `kv_revision`: global monotonic revision across `_loam/horizon` and app consensus KV.
- `max_clock_skew_ms`: optional maximum allowed future physical clock skew in milliseconds (`null` when disabled).

---

### Encrypted Causal Relay, Bootstrap, and Checkpoints (5 endpoints)

#### 3.2. `POST /v1/authority/relay/blocks`

Accepts an atomic batch of encrypted, unsliced **EventBlock** envelopes (`EncryptedRelayBlock`) for metadata-only causal validation, staging, and sequencing.

##### Request body (`RelayPushRequest`)

```json
{
  "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
  "blocks": [
    {
      "meta": {
        "cid": "2c8a91e4f0b73d62a514c890e7f1b32d48a6c905e172f4b8d306a9e2c5174f80",
        "hlc_ts": "0000019b184800000000",
        "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
        "parents": [],
        "doc_count": 1,
        "docs": [
          {
            "collection": "tasks",
            "doc_id": "task-1",
            "scope": "proj:A",
            "op_kind": { "type": "upsert", "fields": [{ "type": "scalar", "name": "title" }] },
            "payload_commitment": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371"
          }
        ]
      },
      "block_nonce": "00112233445566778899aabbccddeeff",
      "ciphertexts": [
        "<base64 per-Document ciphertext>"
      ]
    }
  ]
}
```

##### Atomic validation rules

Validation is all-or-nothing; no state mutates if any check fails:

1. Reject evicted `node_id` (`409 node_evicted`) and, when active-node gating is enabled, unregistered `node_id` (`404 node_not_registered`).
2. Reject empty `blocks` (`400 invalid_request`) or batches exceeding block-count, batch-byte, or total-retained-byte caps (`413 payload_too_large`).
3. Verify each `EventBlockMeta` (`cid`, `parents` ordering, `docs` ordering, scope non-emptiness) and check `ciphertexts.len()` equals the count of non-`DeleteDoc` entries in `meta.docs` with no empty ciphertext (`400 invalid_request`).
4. If `max_clock_skew_ms` is configured, verify `hlc_ts.physical_ms <= server_time_ms + max_clock_skew_ms` (`400 clock_skew_too_large`); reject reserved `u64::MAX` (`400 invalid_request`).
5. Verify `hlc_ts > horizon.horizon_hlc`; exact equality `hlc_ts == horizon_hlc` is rejected (`409 stale_write_rejected`).
6. Deduplicate by `cid` against sequenced, staged, and in-batch blocks: identical content hash counts as an idempotent duplicate; differing metadata, nonce, or ciphertexts reject with `409 cid_conflict`.
7. Enforce causal DAG monotonicity: reject non-root `Hlc::ZERO`, self-parents, cycles, and `parent.hlc_ts >= child.hlc_ts` including against staged waiters (`400 causal_violation`).
8. Enforce **Collection** scope presence consistency and immutable per-**Document** **Scope** (`409 scope_conflict`).

Blocks with missing causal parents are held in `staging`; causally ready blocks drain in ascending `(hlc_ts, cid)` order to receive monotonic `causal_seq` values and fold into `crdt_docs` / `doc_chunks`. If a pending Stage-1 seal exists (`sealed_hlc > horizon_hlc`) and any newly sequenced block has `hlc_ts <= sealed_hlc`, `sealed_seq` extends to cover `latest_causal_seq` and `_loam/horizon` KV updates.

##### Response `200 OK` (`RelayPushResponse`)

```json
{
  "accepted_count": 1,
  "duplicate_count": 0,
  "staged_count": 0,
  "latest_causal_seq": 46,
  "horizon_hlc": "0000019b1847f6800000"
}
```

#### 3.3. `POST /v1/authority/relay/pull`

Fetches up to `limit` matching (full or sliced) encrypted **EventBlock**s with `causal_seq > after_seq` in ascending `causal_seq` order for the requested `SyncFilter`.

##### Request body (`RelayPullRequest`)

```json
{
  "after_seq": 40,
  "limit": 256,
  "filter": {
    "type": "partial",
    "collections": [
      {
        "collection": "tasks",
        "scopes": ["proj:A"]
      }
    ]
  }
}
```

- `after_seq`: must not exceed `latest_causal_seq` (`400 invalid_request`).
- `limit`: `>= 1` (capped at `1024`).
- `filter`: `{"type":"full"}` or `{"type":"partial","collections":[...]}`. `CollectionFilter` with `scopes: Some(_)` targeting a known unscoped **Collection** is rejected (`400 invalid_request`).

##### Response `200 OK` (`RelayPullResponse`)

```json
{
  "blocks": [
    {
      "causal_seq": 46,
      "meta": {
        "cid": "2c8a91e4f0b73d62a514c890e7f1b32d48a6c905e172f4b8d306a9e2c5174f80",
        "hlc_ts": "0000019b184800000000",
        "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
        "parents": [],
        "doc_count": 2,
        "docs": [
          {
            "collection": "tasks",
            "doc_id": "task-1",
            "scope": "proj:A",
            "op_kind": { "type": "upsert", "fields": [{ "type": "scalar", "name": "title" }] },
            "payload_commitment": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371"
          }
        ]
      },
      "block_nonce": "00112233445566778899aabbccddeeff",
      "ciphertexts": ["<base64 ciphertext>"],
      "merkle_proof": {
        "leaf_indices": [0],
        "sibling_hashes": ["<64-char hex SHA-256>"]
      },
      "projected_parents": ["2c8a91e4f0b73d62a514c890e7f1b32d48a6c905e172f4b8d306a9e2c5174f80"],
      "compacted_anchors": []
    }
  ],
  "next_seq": 46,
  "latest_causal_seq": 46,
  "max_pruned_seq": 40,
  "has_more": false
}
```

- Even when `0` blocks match `filter` in the scanned window, `next_seq` advances to `latest_causal_seq` so partial nodes advance `pulled_seq` for **Stability Horizon** consensus.
- `merkle_proof` is omitted (`null`) when unsliced (including single-doc blocks and multi-doc blocks where every document matched `filter`).
- `projected_parents` contains sorted, deduplicated nearest in-scope ancestors or compacted boundary anchors without altering immutable `meta.parents` or `cid`. `compacted_anchors` lists the subset certified as pre-horizon compacted anchors.

#### 3.4. `POST /v1/authority/bootstrap`

Streams one paginated page of a **Causal-Cut Bootstrap** anchored to a single consistent `cut_seq`, returning live encrypted `doc_chunks`, surviving pre-horizon metadata watermarks (`tombstone`), `cut_hlc`, `horizon_hlc`, `horizon_frontier`, `frontier`, `boundary_anchors`, and `next_cursor`.

##### Request body (`BootstrapRequest`)

```json
{
  "filter": {
    "type": "partial",
    "collections": [
      {
        "collection": "tasks",
        "scopes": ["proj:A"]
      }
    ]
  },
  "cut_seq": null,
  "cursor": null,
  "limit": 256
}
```

- `limit`: `>= 1` (capped at `1024`).
- `cursor`: continuation `{ after_collection, after_doc_id }` requires pinned `cut_seq` (`400 invalid_request`).
- Requesting `cut_seq > latest_causal_seq` returns `400 invalid_request`; requesting `cut_seq < max_pruned_seq` (or an unpinned historical cut after compaction) returns `409 join_state_mismatch`.

##### Response `200 OK` (`BootstrapResponse`)

```json
{
  "cut_seq": 46,
  "cut_hlc": "0000019b184800000000",
  "horizon_hlc": "0000019b1847f6800000",
  "horizon_frontier": ["<64-char hex Cid>"],
  "frontier": ["<64-char hex Cid>"],
  "boundary_anchors": ["<64-char hex Cid>"],
  "chunks": [
    {
      "cid": "<64-char hex Cid>",
      "hlc_ts": "0000019b184800000000",
      "node_id": "<64-char hex NodeId>",
      "block_nonce": "00112233445566778899aabbccddeeff",
      "doc_index": 0,
      "domain_tag": 1,
      "doc_meta": {
        "collection": "tasks",
        "doc_id": "task-1",
        "scope": "proj:A",
        "op_kind": { "type": "upsert", "fields": [{ "type": "scalar", "name": "title" }] },
        "payload_commitment": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371"
      },
      "ciphertext": "<base64 ciphertext>"
    }
  ],
  "docs": [
    {
      "collection": "tasks",
      "doc_id": "task-1",
      "scope": "proj:A"
    }
  ]
}
```

- `tombstone` (on `BootstrapDocMeta`) and `next_cursor` (on `BootstrapResponse`) are omitted when absent (`None`).
- `meta`, `doc_meta`, and `merkle_proof` serialize as structured JSON objects (matching `EventBlockMeta`, `DocOpMeta`, and `DocsMerkleProof`); only `ciphertext` / `ciphertexts` are base64-encoded.
- `boundary_anchors` includes compacted anchors unioned with in-scope `seq <= cut_seq` **Cid**s still present in `causal_log` (with zero leakage of out-of-scope **Cid**s), enabling subsequent sliced pulls to materialize immediately without parking in `PendingPool`.
- An empty **Authority** returns `cut_seq: 0` with empty `chunks`, `docs`, and `frontier`, unlocking replicated writes on cold-starting partial nodes.

#### 3.5. `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`

Optional optimization endpoint that atomically replaces fragmented pre-horizon chunks (`hlc_ts <= horizon_hlc`) for a single **Document** with one re-encrypted `CompactedDocCheckpoint` chunk (`domain_tag = 2`) when `expected_chunk_set_hash` matches.

##### Request body (`CompactedDocCheckpointRequest`)

```json
{
  "checkpoint_cid": "<64-char hex Cid>",
  "horizon_hlc": "0000019b1847f6800000",
  "node_id": "<64-char hex NodeId>",
  "expected_chunk_set_hash": "<64-char hex SHA-256>",
  "block_nonce": "ffeeddccbbaa99887766554433221100",
  "doc_meta": {
    "collection": "tasks",
    "doc_id": "task-1",
    "scope": "proj:A",
    "op_kind": { "type": "upsert", "fields": [{ "type": "scalar", "name": "title" }] },
    "payload_commitment": "9f4c2b8e1a73d6045e82c1f9b03d4a76e51c8f2049ab37d6e0f1c2b8a4d95371"
  },
  "ciphertext": "<base64 ciphertext>"
}
```

- Validates `horizon_hlc > Hlc::ZERO`, non-empty `ciphertext`, non-`DeleteDoc` `doc_meta`, and computed `checkpoint_cid` (`400 invalid_request`).
- Rejects `horizon_hlc > current_horizon` or mismatched/empty `expected_chunk_set_hash` (`409 checkpoint_conflict`).
- Rejects mismatched **Collection** scopedness or immutable **Scope** (`409 scope_conflict`).
- Returns `CompactedDocCheckpointResponse` (`{ "replaced_chunks": <u64> }`).

#### 3.5a. `GET /v1/authority/relay/checkpoints/{horizon_hlc}/hash?collection=<str>&doc_id=<str>`

Returns `ChunkSetHashResponse` (`{ "expected_chunk_set_hash": "<64-char hex>" }`, or `{}` when no live pre-horizon chunks remain for `(collection, doc_id)`).

---

### Consensus & Membership (7 endpoints)

#### 3.6. `PUT /v1/authority/consensus/nodes/{node_id}`

Registers or re-joins an active replica (`node_id` is 64-char lowercase hex) after verifying state readiness.

##### Request body (`JoinNodeRequest`)

```json
{
  "protocol_version": 1,
  "horizon_hlc": "0000019b1847f6800000",
  "pushed_hlc": "0000019b184800000000",
  "pulled_seq": 45
}
```

##### Validation rules

1. `protocol_version == 1` (`400 invalid_request`).
2. `pulled_seq <= latest_causal_seq` (`400 invalid_request`).
3. If `max_clock_skew_ms` is configured, `pushed_hlc.physical_ms <= server_time_ms + max_clock_skew_ms` (`400 clock_skew_too_large`).
4. `horizon_hlc == current_horizon.horizon_hlc`, `pushed_hlc >= current_horizon.horizon_hlc`, and `pulled_seq >= max_pruned_seq` (`409 join_state_mismatch` otherwise).
5. Clears any prior eviction on `node_id` and records `(pushed_hlc, pulled_seq)` in the active quorum; if lowering an active pending seal, extends `sealed_seq` to `latest_causal_seq` and updates `_loam/horizon` KV.

##### Response `200 OK` (`JoinNodeResponse`)

```json
{
  "authority_id": "auth-prod-us-east-1",
  "node_id": "1111111111111111111111111111111111111111111111111111111111111111",
  "horizon": {
    "horizon_hlc": "0000019b1847f6800000",
    "sealed_hlc": "0000019b1847f6800000",
    "sealed_seq": 42,
    "horizon_frontier": ["<64-char hex Cid>"]
  },
  "kv_revision": 12,
  "latest_causal_seq": 46,
  "max_pruned_seq": 40
}
```

#### 3.7. `DELETE /v1/authority/consensus/nodes/{node_id}`

Evicts or removes an active replica from the **Stability Horizon** quorum and immediately re-evaluates the two-stage barrier so a lagging or offline peer can no longer stall consensus. Returns `200 OK` with `HorizonState` (or `404 node_not_registered` if unknown).

#### 3.8. `POST /v1/authority/consensus/ack`

Reports a replica's `(pushed_hlc, pulled_seq)` watermark and advances the two-stage **Stability Horizon** barrier over **Causal Sequence**:

- **Rejection checks:** unknown node -> `404 node_not_registered`; evicted node -> `409 node_evicted`; `pushed_hlc < horizon.horizon_hlc` -> `409 stale_write_rejected`; `pushed_hlc.physical_ms > server_time_ms + max_clock_skew_ms` -> `400 clock_skew_too_large`; `pulled_seq > latest_causal_seq` -> `400 invalid_request`.
- **Retry clamping:** active node progress updates monotonically via `max(prev, incoming)`.
- **Two-stage barrier:**
  1. **Seal:** when `sealed_hlc == horizon_hlc` and `min(active.pushed_hlc) > horizon_hlc`, seal `sealed_hlc = min(active.pushed_hlc)` and `sealed_seq = latest_causal_seq`.
  2. **Advance:** when `sealed_hlc > horizon_hlc` and every active node satisfies `pulled_seq >= sealed_seq`, advance `horizon_hlc = sealed_hlc`, automatically compact blind CRDT metadata (`crdt_docs` / `doc_chunks` / `causal_log`), publish `horizon_frontier`, increment `kv_revision`, and update `_loam/horizon`.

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
    "sealed_seq": 46,
    "horizon_frontier": ["<64-char hex Cid>"]
  },
  "kv_revision": 13
}
```

Clients observe `kv_revision` so idle KV polling can be skipped when `kv_revision` has not changed.

#### 3.9. `GET /v1/authority/consensus/kv?prefix=<str>&since_version=<u64>`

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
      "value": "{\"horizon_hlc\":\"0000019b184800000000\",\"sealed_hlc\":\"0000019b184800000000\",\"sealed_seq\":46,\"horizon_frontier\":[]}"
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

#### 3.10. `GET /v1/authority/consensus/kv/{key}`

Returns a single `AuthorityRecord` by key, or `404 kv_not_found` if absent.

#### 3.11. `PUT /v1/authority/consensus/kv/{key}`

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

#### 3.12. `DELETE /v1/authority/consensus/kv/{key}?expected_version=<u64>`

Performs a linearizable CAS delete on an application KV key (rejecting `_loam/` keys with `400 invalid_request`, missing or already deleted keys with `404 kv_not_found`, and version mismatches with `409 version_conflict`). Increments `kv_revision` and persists a versioned tombstone (`deleted: true`, `value: null`).

## 4. Cryptographic and canonical wire formats

All multi-byte integers in canonical binary payloads are big-endian. Format version bytes remain `0x01`.

### 4.1. Key-independent `EventBlock` `Cid` and `docs_merkle_root`

Matches [merkle.rs](../crates/loam-core/src/merkle.rs) and [codec.rs](../crates/loam-core/src/codec.rs):

```text
payload_commitment :=
  if DeleteDoc: [0u8; 32]
  else:         SHA-256(b"loam:doc:v1:" || payload_salt[16] || doc_op_bytes)

doc_leaf_i := SHA-256(
  b"loam:docleaf:v1:"
  || str(collection)
  || str(doc_id)
  || opt_str(scope)                    // u8(0) | u8(1) || str(scope)
  || u8(op_kind_tag)                   // 0=DeleteDoc, 1=Upsert, 2=Patch
  || u32 field_count (BE)
  || for each field (sorted by name):
       str(name) || u8(field_kind)     // 0=Scalar, 1=MapFull, 2=MapDelta
  || payload_commitment[32]
)

docs_merkle_root :=
  if doc_count == 0: SHA-256(b"loam:docempty:v1:")
  if doc_count == 1: doc_leaf_0
  else:              binary Merkle tree over doc_leaf_0 .. doc_leaf_{m-1}
                     internal node = SHA-256(b"loam:docnode:v1:" || left[32] || right[32])
                     (odd trailing node promoted without duplication)

cid := SHA-256(
  b"loam:event:v1:"
  || parents_blob                      // u32 parent_count (BE) || sorted [u8; 32] CIDs
  || hlc_ts[10]                        // u64 physical_ms (BE) || u16 counter (BE)
  || node_id[32]
  || u32 doc_count (BE)
  || docs_merkle_root[32]
)
```

`MapKeyOpMeta` (`key_hash`, `parent_hashes`, `kind`) travels outside `Cid` so `Cid` stays identical across plaintext P2P, encrypted **Authority** transit, and key rotation.

### 4.2. `EncryptionContext` and `canonical_doc_aad`

Matches [cipher.rs](../crates/loam-core/src/cipher.rs):

- Domain separation tags: `DOMAIN_TAG_DOC = 1`, `DOMAIN_TAG_CHECKPOINT = 2`.
- `EncryptionContext` supplies `(cid, hlc_ts, node_id, collection, doc_id, scope, block_nonce, doc_index, domain_tag)` to the application's `PayloadCipher`.
- Canonical AAD binds all plaintext metadata including `MapKeyOpMeta`:

```text
aad :=
  b"loam:aad:v1:"
  || cid[32]
  || hlc_ts[10]
  || node_id[32]
  || str(collection)
  || str(doc_id)
  || opt_str(scope)
  || u8(op_kind_tag)
  || encoded_field_op_metas            // includes MapKeyOpMeta key_hash/parent_hashes/kind
  || payload_commitment[32]
```

Wire payloads are not compressed before encryption (avoiding length-oracle leakage). Decryption requires `decrypt_doc` success, matching `payload_commitment`, and structural consistency between decoded `DocOp` and `DocOpMeta`.

### 4.3. `CompactedDocCheckpoint` identifier

```text
checkpoint_cid := SHA-256(
  b"loam:checkpoint:v1:"
  || horizon_hlc[10]
  || node_id[32]
  || expected_chunk_set_hash[32]
  || doc_leaf_hash[32]
)
```

## 5. Client-authority flows

Clients can bind any `Arc<dyn Authority>` implementation directly onto `LoamConfig` via `LoamConfig::with_authority(...)` and use the high-level methods on `db.authority()` (`status()`, `cold_start()`, `join()`, `push()`, `pull()`, `sync_kv()`, `put_kv()`, `delete_kv()`, `ack()`, `sync()`, `upload_doc_checkpoint()`, `expand_filter_from_authority()`, `fast_forward()`, and `leave_node()`). The underlying sans-I/O `prepare_*` / `apply_*` methods remain available for custom or async transports.

1. **Offline and P2P-only operation (`SyncMode::Full`).** Replicas operate with or without an **Authority** or `PayloadCipher`. Local writes and peer-to-peer `SyncSession` exchanges run uninterrupted as **Tentative Event**s (`is_stable = 0`).
2. **Initial bootstrap (`cold_start` / `cold_start_from_bootstrap`).** Clean **Full** or **Partial** replicas fetch paginated `POST /v1/authority/bootstrap` responses (including empty `cut_seq = 0`), decrypt and verify chunks, project live **Present Table** rows and dormant tombstones atomically, advance local `Hlc` to `max(local_hlc, cut_hlc, horizon_hlc)`, seed anchors, and set `partial_bootstrapped = true` in `SyncMode::Partial` (unlocking replicated writes; local-only `replicated = false` **Collection**s remain writable pre-bootstrap).
3. **Discovery, pinning, and join.** A replica fetches `GET /v1/authority/status`, pins `authority_id` in `_loam_meta`, and joins via `db.authority().join()` (or `prepare_join()` -> `PUT /v1/authority/consensus/nodes/{node_id}` -> `apply_join(&resp)`).
4. **Encrypted push/pull & two-stage horizon consensus.** Replicas push unpushed locally originated (`node_id == local_node_id AND hlc_ts > authority_last_pushed_hlc`) **EventBlock**s via `push()` (or `prepare_push()` / `prepare_push_batch(...)` -> `POST /v1/authority/relay/blocks` paired with `record_pushed_hlc`), pull filtered blocks via `pull()` (or `POST /v1/authority/relay/pull` -> `apply_relay_blocks(&resp)`), and heartbeat via `ack()` (or `prepare_ack()` -> `POST /v1/authority/consensus/ack` -> `apply_horizon(resp.horizon)`). `prepare_ack()` holds `pushed_hlc` at `horizon_hlc` while any unpushed local block exists. Advancing `horizon_hlc` projects `is_stable = 1`, retires superseded pre-horizon tips, and anchors `horizon_frontier`.
5. **Blind compaction & optional checkpoints.** On Stage-2 commit, the **Authority** automatically compacts blind CRDT state while clients run local `compact_to_horizon()` (skipping `_mst_nodes` in `SyncMode::Partial`). Any synced client holding a slice's key may optionally fold fragmented pre-horizon chunks via `upload_doc_checkpoint(&id)` (or `prepare_doc_checkpoint` -> `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`).
6. **Consensus KV delta sync.** Replicas call `sync_kv()` (or poll `GET /v1/authority/consensus/kv?since_version=...` and commit via `db.authority().apply_records(&records)`) into `_loam_authority`. Bound `put_kv` / `delete_kv` apply contiguous versions locally without an extra round-trip and fall back to `sync_kv()` when another peer interleaved a revision.
7. **Subscription changes & recovery.** Partial replicas call `expand_filter_from_authority(added)` (or `expand_filter(added, delta_bootstrap_pages, existing_slice_pulls)`) to overlay newly added slices and recover stripped multi-doc entries atomically while preserving unpushed local writes, `shrink_filter(removed)` to drop pushed slices offline without CRDT tombstones (blocked by `UnpushedLocalWrites` while unpushed local blocks touch removed slices), and `fast_forward()` (or `fast_forward_to_bootstrap`) to recover from eviction or permanent push rejections (e.g., `scope_conflict`), archiving evicted blocks into `_loam_rejected_log`.
8. **Leave.** `SyncMode::Full` replicas call `leave_node()` (or `DELETE /v1/authority/consensus/nodes/{node_id}`) followed by `db.authority().leave()`. `SyncMode::Partial` replicas must call `db.authority().leave_and_reset_to_full()`, clearing **Authority** metadata (including `partial_bootstrapped`) and resetting replicated tables while preserving local-only **Collection**s.

## 6. Rust reference types

| REST endpoint / payload | `loam-core` DTO / type | `loam-authority::Authority` method |
| :--- | :--- | :--- |
| `GET /v1/authority/status` (`200`) | `AuthorityStatusResponse` | `Authority::status(&self)` |
| `POST /v1/authority/relay/blocks` | `RelayPushRequest` / `RelayPushResponse` | `Authority::push_blocks(&self, &RelayPushRequest)` |
| `POST /v1/authority/relay/pull` | `RelayPullRequest` / `RelayPullResponse` | `Authority::pull_blocks(&self, &RelayPullRequest)` |
| `POST /v1/authority/bootstrap` | `BootstrapRequest` / `BootstrapResponse` | `Authority::bootstrap(&self, &BootstrapRequest)` |
| `PUT /v1/authority/relay/checkpoints/{horizon_hlc}` | `CompactedDocCheckpointRequest` / `CompactedDocCheckpointResponse` | `Authority::apply_checkpoint(&self, &CompactedDocCheckpointRequest)` |
| `GET /v1/authority/relay/checkpoints/{horizon_hlc}/hash` | `ChunkSetHashResponse` | `Authority::doc_pre_horizon_chunk_set_hash(&self, col, doc_id, horizon_hlc)` |
| `PUT /v1/authority/consensus/nodes/{node_id}` | `JoinNodeRequest` / `JoinNodeResponse` | `Authority::join_node(&self, node_id, &JoinNodeRequest)` |
| `DELETE /v1/authority/consensus/nodes/{node_id}` | `HorizonState` | `Authority::remove_node(&self, node_id)` |
| `POST /v1/authority/consensus/ack` | `ConsensusAckRequest` / `ConsensusAckResponse` | `Authority::ack(&self, &ConsensusAckRequest)` |
| `GET /v1/authority/consensus/kv` | `ConsensusKvListResponse` | `Authority::list_kv(&self, prefix, since_version)` |
| `GET /v1/authority/consensus/kv/{key}` | `AuthorityRecord` | `Authority::get_kv(&self, key)` |
| `PUT /v1/authority/consensus/kv/{key}` | `ConsensusKvPutRequest` / `AuthorityRecord` | `Authority::put_kv(&self, key, &ConsensusKvPutRequest)` |
| `DELETE /v1/authority/consensus/kv/{key}` | `AuthorityRecord` | `Authority::delete_kv(&self, key, expected_version)` |
| `4xx` / `5xx` error envelope | `AuthorityApiError` / `AuthorityErrorBody` | Returned by `Authority` methods |
