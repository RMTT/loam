# Authority Partial Sync and Encrypted Payloads Design

> **Status:** Implemented (v1)  
> **Related ADR:** [ADR 0008](adr/0008-authority-partial-sync-and-encrypted-payloads.md)  
> **Builds on:** [ADR 0001](adr/0001-transaction-scoped-immutable-event-blocks.md), [ADR 0002](adr/0002-per-column-lww-shadow-state-and-constraint-free-present-tables.md), [ADR 0003](adr/0003-snapshot-boundary-anchors-and-single-delta-mst.md), [ADR 0006](adr/0006-inline-present-table-crdt-metadata-and-compressed-history.md), [ADR 0007](adr/0007-recursive-loam-map-crdt-and-binary-projection.md)

---

## 1. Goals & Core Invariants

1. **No Authority → Full Sync Only:** Without an **Authority**, replicas operate purely peer-to-peer in `SyncMode::Full` over the global **EventBlock** DAG and **MST**/RBSR sync (`db.sync()`).
2. **With Authority → Partial or Full Sync:** When pinned to an **Authority**, a replica runs in either `SyncMode::Full` or `SyncMode::Partial(SyncFilter)` and receives **Causal+ consistency** across all subscribed **Collection**s and **Scope**s.
3. **All Metadata Shared, Payloads Encrypted via Application `PayloadCipher`:** The **Authority** receives plaintext causal, routing, schema-level, and CRDT metadata so it can act as both a **causal router** and a **Blind CRDT Metadata Engine**, while all **Document** field values and `LoamMap` key/value contents pass through an application-supplied `PayloadCipher` trait seam. Loam ships no built-in encryption algorithm, key provider, or new crypto crate dependencies.
4. **Local Writes on Partial Nodes:** Partial nodes may write offline or online inside their subscribed `SyncFilter` and push encrypted **EventBlock**s to the **Authority**. Writes to replicated **Collection**s or **Scope**s outside `SyncFilter` are rejected locally (`LoamError::OutsideSyncFilter`) to guarantee read-your-writes consistency.
5. **Minimal Storage Overhead:** Payload transformation is **per-Document-Op** (e.g., one AEAD tag per mutated **Document** with an app-supplied cipher, one `16B` random `block_nonce` per **EventBlock**), routing reuses an existing `NOT NULL TEXT` field as an immutable **Scope**, and partial clients omit `_mst_nodes` and unsubscribed metadata entirely.
6. **In-Place Version `1` Refactor:** Because Loam is under active development, `EVENT_BLOCK_WIRE_VERSION`, `SYNC_MSG_WIRE_VERSION`, `AUTHORITY_PROTOCOL_VERSION`, and `STORAGE_FORMAT_VERSION` all remain `1`. No backwards-compatibility shims or migration layers are kept.

---

## 2. Domain Language (`GLOSSARY.md`)

The following canonical terms and revisions are recorded in `GLOSSARY.md`:

- **Scope** *(new)*: An immutable, plaintext routing partition value carried by a designated `NOT NULL TEXT` field on a **Document** in a scoped **Collection**, enabling partial-table synchronization and optional per-**Scope** encryption keys without extra SQLite columns.
  _Avoid_: Shard key, bucket ID, owner ID, tenant column
- **SyncFilter** *(new)*: A replica's replication subscription specifying either full replication (`Full`) or a subset of replicated **Collection**s and optional **Scope** sets (`Partial`).
  _Avoid_: Shape query, SQL filter, WHERE clause
- **SyncMode** *(new)*: A replica's operating mode—`Full` (retains all replicated **Collection**s, full active history, and **MST** for P2P or **Authority** sync) or `Partial(SyncFilter)` (requires an **Authority**, omits **MST**, and syncs only subscribed data).
  _Avoid_: Light mode, thin client, sparse mode
- **Causal Sequence** (`causal_seq`) *(new)*: A monotonic integer assigned by the **Authority**'s metadata-only causal DAG gate strictly after all causal parents of an **EventBlock** are present, guaranteeing $E_a \to^* E_b \implies \text{causal\_seq}(E_a) < \text{causal\_seq}(E_b)$.
  _Avoid_: Arrival sequence, relay offset, LSN
- **Projected Parents** (`projected_parents`) *(new)*: The delivery-envelope parent **Cid** list computed by the **Authority** for a partial pull by walking across skipped out-of-scope ancestors to the nearest in-scope ancestors or compacted boundary anchors, leaving the underlying immutable `EventBlock.parents` and `Cid` unchanged.
  _Avoid_: Rewritten parents, synthetic edges, virtual ancestors
- **Blind CRDT Metadata Engine** *(new)*: The **Authority** subsystem that tracks plaintext per-**Document** LWW stamps, tombstones, and keyed `LoamMap` delta hashes without decrypting values, enabling automatic horizon compaction and on-demand partial or full bootstrap.
  _Avoid_: Server database, plaintext mirror, master state
- **PayloadCipher** *(new)*: A trait-only cryptographic seam (no built-in cipher shipped by Loam) implemented by host applications to transform per-**Document** payloads with metadata-bound Associated Data (AAD) and compute opaque 16-byte `LoamMap` delta key path digests before **Authority** transit.
  _Avoid_: Transport TLS, disk encryption
- **Authority** *(updated)*: An optional, transport-agnostic service acting as a metadata-aware causal router, **Blind CRDT Metadata Engine** (storing plaintext metadata and encrypted per-**Document** payloads), **Stability Horizon** consensus coordinator, and linearizable CAS app KV store—without impeding offline P2P full sync.
- **EventBlock** *(updated)*: An immutable, content-addressed causal unit split into plaintext metadata (`EventBlockMeta`: causal links, touched **Document**/**Scope**/field metadata, salted payload commitments) and per-**Document** payloads (plaintext locally/P2P, AEAD-encrypted for the **Authority**).
- **SnapshotBlock / Causal-Cut Bootstrap** *(updated)*: Replaces monolithic client-uploaded **SnapshotBlock**s with **Authority**-assembled **Causal-Cut Bootstrap** payloads containing the minimal live winning encrypted **Document** chunks, CRDT stamps, projected frontier, and **Compacted Boundary Anchor**s for any requested `SyncFilter` at a consistent `causal_seq`.

---

## 3. Schema & API: `Collection + Immutable Scope`

### 3.1. Macro Syntax (`loam-macros`)

```rust
#[collection("projects")] // unscoped: subscribe to all or none
#[derive(Debug, Clone, PartialEq)]
pub struct Project {
    pub name: String,
}

#[collection("tasks", scope = "project_id")] // scoped by existing field
#[derive(Debug, Clone, PartialEq)]
pub struct Task {
    pub project_id: Id<Project>, // plaintext routing Scope (immutable!)
    pub title: String,           // encrypted for Authority
    pub done: bool,              // encrypted for Authority
}
```

Compile-time validation rules for `scope = "<field>"`:
1. Collection must be replicated (`replicated = true`); `scope` with `replicated = false` is a compile error.
2. `<field>` must exist on the struct, must not be reserved (`_id`, `_loam_*`), and must not be `Option<T>`.
3. `<field>` must project to `FieldType::Text` (e.g. `String` or `Id<OtherCollection>`).

### 3.2. Runtime Schema Validation (`CollectionSchema`)

```rust
impl CollectionSchema {
    pub fn scope_field(mut self, field_name: impl Into<String>) -> Self { ... }
}
```

- `CollectionSchema::validate()` enforces the same rules as `#[collection(..., scope = "...")]` (`replicated == true`, field exists, `field_type == FieldType::Text`, `nullable == false`, not reserved).
- When `scope_field` is set, `CollectionSchema` automatically ensures a non-unique secondary B-tree index `idx_<collection>_scope_<field>` exists (unless the user already declared a single-column or leading-column index on `<field>`).
- `plan_additive_upgrade()` forbids adding, removing, or changing `scope_field` on an existing registered **Collection** (`LoamError::InvalidSchema`).
- Zero extra SQLite columns are added to **Present Table**s; `_id` and `_loam_*` offsets remain unchanged ([ADR 0006](adr/0006-inline-present-table-crdt-metadata-and-compressed-history.md)).

### 3.3. Runtime Scope Immutability (`hooks.rs` & Dormant Revival)

Because `sqlite3_preupdate_hook` observes every column on `INSERT`, `UPDATE`, and `DELETE`, enforcing **Scope** immutability requires zero extra `SELECT`s:

1. **Non-empty on insert:** Reject `INSERT` with `scope_value.is_empty()` (`LoamError::ImmutableScope`).
2. **Immutable on update / rename:** On `UPDATE` (including `put`, `update`, `patch`, `sql_exec`), if `old[scope_field] != new[scope_field]`, latch `LoamError::ImmutableScope` and discard the statement/transaction.
3. **Immutable across delete + re-insert in same transaction:** In `HookState::take_coalesced()`, if a pre-tx row is deleted and re-inserted with a different `scope_field`, reject with `LoamError::ImmutableScope`.
4. **Immutable across dormant revival:** In `seal_local_mutations()`, if inserting over a `_loam_dormant_state` tombstone whose persisted `scope` differs from the new row's `scope_field`, reject with `LoamError::ImmutableScope`.
5. **Materialization validation:** When materializing a remote **EventBlock** whose doc metadata carries `scope`, verify it matches any existing live or dormant `scope` for that `(collection, doc_id)` (rejecting mismatch as `LoamError::ImmutableScope` / `Authority` integrity error).

> **Note:** Read-free `tx.patch(&task_id, Fields::new().set("done", true))` works seamlessly on scoped **Collection**s because `sqlite3_preupdate_old` still supplies the row's existing `project_id` value for `EventBlockMeta` without issuing any extra `SELECT`.

### 3.4. `SyncFilter` & `SyncMode`

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionFilter {
    pub collection: String,
    /// `None` subscribes to the entire Collection; `Some(scopes)` restricts to matching Scopes.
    /// An empty `Some(BTreeSet::new())` matches zero Documents in that Collection.
    pub scopes: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncFilter {
    /// Full replication of all replicated Collections.
    Full,
    /// Partial replication of only the listed Collections (and optional Scopes).
    Partial(Vec<CollectionFilter>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncMode {
    /// Full node: works offline/P2P (MST enabled) or with an Authority.
    Full,
    /// Partial node: requires a pinned Authority (MST omitted, P2P sync disabled).
    Partial(SyncFilter), // invariant: filter is SyncFilter::Partial(_)
}
```

- `CollectionFilter` with `scopes: Some(_)` on an **unscoped** **Collection** is rejected (`LoamError::InvalidQuery` / `400 invalid_request`).
- An empty `SyncFilter::Partial(vec![])` is valid (all replicated writes fail with `OutsideSyncFilter`, local-only writes work, and `expand_filter` can subscribe later).
- Local-only **Collection**s (`replicated = false`) are exempt from `SyncFilter` and remain freely readable/writable in both modes, including before initial bootstrap.
- In `SyncMode::Partial`, `partial_bootstrapped` is persisted in `_loam_meta` (set atomically by `cold_start_from_bootstrap` / `fast_forward_to_bootstrap`, including against an empty `cut_seq = 0` **Authority**, surviving reopen, and cleared by `leave_and_reset_to_full`). Replicated writes fail eagerly with `LoamError::PartialBootstrapRequired` until set.
- `HookState` (`sqlite3_preupdate_hook`) performs eager per-statement validation for `PartialBootstrapRequired`, `OutsideSyncFilter`, and `ImmutableScope` so nested `tx.savepoint` calls roll back only rejected statements when caught, whereas uncaught errors abort the entire `db.tx` atomically (including local-only writes in the same transaction). `sql_exec` primary-key renames (`UPDATE ... SET _id = new_id`) validate as `Delete(old) + Insert(new)` against `SyncFilter` (requiring a non-empty new `scope` and recording `old_scope` on the `DeleteDoc` `DocOpMeta`).

---

## 4. EventBlock Split, Canonical CID, & Cryptography

### 4.1. Logical & Wire Layout

Each **EventBlock** separates plaintext metadata (`EventBlockMeta`) from per-**Document** payloads:

```text
EventBlock
├── meta: EventBlockMeta                 // Plaintext — shared with Authority
│   ├── cid: Cid                         // 32B SHA-256 over key-independent metadata
│   ├── hlc_ts: Hlc                      // 10B BE (physical_ms || counter)
│   ├── node_id: NodeId                  // 32B originating replica ID
│   ├── parents: Vec<Cid>                // Sorted, deduplicated global causal parents
│   └── docs: Vec<DocOpMeta>             // Sorted strictly by (collection, doc_id)
│       ├── collection: String
│       ├── doc_id: String
│       ├── scope: Option<String>        // Some(v) iff Collection declares scope_field
│       ├── op_kind: DocOpKindMeta       // DeleteDoc | Upsert(Vec<FieldOpMeta>) | Patch(Vec<FieldOpMeta>)
│       └── payload_commitment: [u8; 32] // All-zero for DeleteDoc; salted SHA-256 otherwise
│
└── payloads: Vec<DocPayload>            // 1 entry per non-DeleteDoc item in `meta.docs`, same order
    ├── Plaintext (local SQLite / P2P):
    │   ├── payload_salt: [u8; 16]       // CSPRNG random per mutated doc (prevents dictionary attacks)
    │   └── doc_op_bytes: Vec<u8>        // Canonical encoding of DocOp
    └── Encrypted (Authority wire / store):
        ├── block_nonce: [u8; 16]        // Once per EventBlock header (CSPRNG random)
        └── ciphertext: Vec<u8>          // AEAD_Seal(key, nonce(block_nonce, doc_idx),
                                         //           pt = payload_salt || doc_op_bytes,
                                         //           aad = canonical_doc_aad(meta, doc_idx))
```

### 4.2. Field & `LoamMap` Metadata (`FieldOpMeta`)

```rust
pub enum FieldOpMeta {
    /// Scalar field assignment (or `Value::Null` overwrite on any field including maps).
    Scalar { name: String },
    /// Full `LoamMap` replacement (value write covering the whole map).
    /// Zero per-key metadata — Authority tracks one `map_epoch` stamp for the whole field.
    MapFull { name: String },
    /// Incremental `LoamMap` delta (`DocOp::Patch`).
    /// Key paths are hidden behind keyed 16-byte hashes (`MapKeyHash`).
    MapDelta {
        name: String,
        ensure_map: bool,
        ops: Vec<MapKeyOpMeta>, // sorted strictly ascending by `key_hash`
    },
}

pub struct MapKeyOpMeta {
    /// Truncated 16-byte keyed PRF over canonical `(collection, doc_id, field_name, path_keys)`.
    pub key_hash: [u8; 16],
    /// Direct ancestor `key_hash`es from root down to this key's parent (empty for top-level keys).
    /// Allows the Authority to apply ADR 0007 nested-map dominance rules without reading keys.
    pub parent_hashes: Vec<[u8; 16]>,
    pub kind: MapKeyOpKind, // SetScalar | SetMap | Remove
}
```

Key privacy properties:
- **Zero plaintext values:** Scalar values, `LoamMap` values, and `MapDelta` values exist strictly inside `ciphertext`.
- **Zero plaintext `LoamMap` keys:** Only opaque 16-byte keyed hashes produced by `PayloadCipher::hash_map_path` (e.g., truncated `HMAC-SHA256`) are exposed when a `MapDelta` touches specific keys. Full map inserts (`MapFull`) expose zero key hashes.
- **No low-entropy dictionary attacks:** `payload_commitment` commits to `payload_salt || doc_op_bytes` where `payload_salt` is a random 16-byte secret kept inside the AEAD ciphertext, so booleans, small integers, and common strings cannot be guessed from `payload_commitment`.

> **Design Note (P2P without Authority):** When creating a block with no `PayloadCipher` configured (pure P2P full sync), `MapKeyOpMeta.key_hash` cannot use a secret key. Instead, unkeyed `MapKeyOpMeta` uses a deterministic local hash (or `key_hash` is re-keyed only when preparing an **Authority** push—see §4.3 below). Keeping `key_hash` inside the **Authority** `MapKeyOpMeta` envelope rather than the `Cid` preimage guarantees that `EventBlock::cid` stays completely key-independent across P2P, **Authority**, and key rotation!

### 4.3. Key-Independent Canonical `Cid` Preimage (`docs_merkle_root`)

```text
payload_commitment :=
  if DeleteDoc: [0u8; 32]
  else:         SHA-256(b"loam:doc:v1:" || payload_salt[16] || doc_op_bytes)

doc_leaf_i := SHA-256(
  b"loam:docleaf:v1:"
  || str(collection)
  || str(doc_id)
  || opt_str(scope)                    // u8(0) | u8(1) || str(scope)
  || op_kind_tag                       // 0=DeleteDoc, 1=Upsert, 2=Patch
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
                     (odd last node promoted without duplication)

cid := SHA-256(
  b"loam:event:v1:"
  || parents_blob                      // u32 count || sorted [u8; 32] CIDs
  || hlc_ts[10]                        // u64 physical_ms (BE) || u16 counter (BE)
  || node_id[32]
  || u32 doc_count (BE)
  || docs_merkle_root[32]
)
```

Notice what this achieves:
- **Multi-doc transactions stay intact ([ADR 0001](adr/0001-transaction-scoped-immutable-event-blocks.md)):** A single `db.tx(...)` touching multiple **Document**s, **Collection**s, and **Scope**s still produces **one `EventBlock`** (and applications may encrypt each entry under its own `(collection, scope)` key inside `PayloadCipher`).
- **Zero-leakage sliced verification:** Full and P2P nodes compute `docs_merkle_root` directly from all `docs` (`0` proof overhead). On partial pulls, the **Authority** strips unsubscribed **Document**s and sends only matching `docs`, their original leaf indices, and the compact $O(\log m)$ Merkle sibling multiproof (`0` hashes for single-doc or fully-matched multi-doc blocks; `32B` for a 2-doc tx with 1 matched doc). Partial clients recompute `docs_merkle_root` and verify the exact global `Cid` without even seeing unsubscribed `collection` or `doc_id` metadata.
- **Exact same `Cid` across P2P and Authority:** Plaintext P2P **EventBlock**s and encrypted **Authority** envelopes share the exact same `Cid`.
- **Key-rotation invariant:** Re-encrypting a block under a rotated key (or re-hashing `MapKeyOpMeta` with a new `meta_key`) never mutates `EventBlock::cid` or invalidates causal parent pointers.
- **Map delta key hashes are outside `Cid` but inside AAD:** `MapKeyOpMeta` travels in the **Authority** push/pull envelope and is authenticated by AEAD AAD so the **Authority** cannot tamper with `key_hash`, `parent_hashes`, or `kind`.

### 4.4. Trait-Only `PayloadCipher` Seam

In `loam-core` (zero built-in encryption implementations and zero new crypto crate dependencies):

```rust
pub const DOMAIN_TAG_DOC: u32 = 1;
pub const DOMAIN_TAG_CHECKPOINT: u32 = 2;

pub struct EncryptionContext<'a> {
    pub cid: Cid,
    pub hlc_ts: Hlc,
    pub node_id: NodeId,
    pub collection: &'a str,
    pub doc_id: &'a str,
    pub scope: Option<&'a str>,
    pub block_nonce: [u8; 16],
    pub doc_index: u32,
    pub domain_tag: u32,
}

pub trait PayloadCipher: Send + Sync {
    /// Encrypts `plaintext` (`payload_salt || doc_op_bytes`) binding `aad` (e.g., via AEAD).
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError>;

    /// Decrypts and authenticates `ciphertext` against `aad`.
    fn decrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError>;

    /// Computes a deterministic 16-byte keyed hash for a `LoamMap` key path within `(collection, scope)`.
    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError>;
}
```

Contract responsibilities:
- **Host application owns encryption & key management:** Applications choose their cipher (e.g., an AEAD scheme), derive subkeys if desired, construct nonces from `(ctx.block_nonce, ctx.doc_index, ctx.domain_tag)`, and resolve keys per workspace or per `(collection, scope)` (because **Scope** is immutable, keys never need to migrate across scopes).
- **Loam supplies `EncryptionContext` and canonical AAD:**
  - Fresh 16-byte CSPRNG `block_nonce` once per **EventBlock** plus unique `doc_index` and `domain_tag` (`DOMAIN_TAG_DOC = 1`, `DOMAIN_TAG_CHECKPOINT = 2`) so applications avoid per-doc nonce transmission.
  - **Canonical AEAD AAD (`canonical_doc_aad`):**
    `b"loam:aad:v1:" || cid || hlc_ts || node_id || str(collection) || str(doc_id) || opt_str(scope) || op_kind_tag || encoded_field_op_metas || payload_commitment`
    Prevents the **Authority** from swapping ciphertexts across documents, rewriting `hlc_ts`/`node_id`/`scope`, flipping `op_kind`, or forging `MapKeyOpMeta` entries.
  - **Compression policy:** Wire payloads sent through `PayloadCipher` are **not** compressed before encryption by default to avoid CRIME/BREACH-style length-oracle leakage. Local SQLite `_loam_history_log` continues using size-guarded zstd ([ADR 0006](adr/0006-inline-present-table-crdt-metadata-and-compressed-history.md)) on plaintext `doc_op_bytes`.
  - **Verification on decrypt:** After `decrypt_doc`, client checks `SHA-256("loam:doc:v1:" || payload_salt || doc_op_bytes) == payload_commitment` and `doc_op` matches `DocOpMeta` (same `op_kind` and field names).
  - **Testing:** Test suites supply test-only mock/fixture `PayloadCipher` implementations; no production cipher is shipped inside Loam crates.

---

## 5. Authority: Metadata-Aware Causal Router & Blind CRDT Metadata Engine

### 5.1. Metadata-Only Causal DAG Gate (`causal_seq`)

Previously, `AuthorityService` assigned `relay_seq` in arrival order. Under partial sync, arrival order can violate causal order across skipped blocks. Now the **Authority** runs a metadata-only DAG gate (mirroring `loam-db`'s `ReactorState`, zero decryption):

1. **Incoming push (`POST /v1/authority/relay/blocks`):**
   - Validates `evicted_nodes`, batch limits, `max_clock_skew_ms`, `hlc_ts > horizon.horizon_hlc`, `cid` integrity (from plaintext `EventBlockMeta`), strict `parent.hlc_ts < child.hlc_ts` for known parents, `scope` presence/absence matching **Collection** schema metadata, and **immutable `scope`** against `crdt_docs`.
   - Deduplicates by `cid` (rejecting differing header or chunk hashes with `409 cid_conflict`).
   - Stores incoming blocks in `staging_events` if any parent is not yet causally ready on the **Authority** (and not a compacted boundary anchor).
   - Once all parents are ready (including ancestors arriving in the same batch), pops ready blocks in ascending `(hlc_ts, cid)` order, assigns monotonic `causal_seq`, indexes them into `causal_log` + `crdt_docs`, and cascades waiting dependents.
2. **Causal Invariant:**
   $$E_a \to^* E_b \implies \text{causal\_seq}(E_a) < \text{causal\_seq}(E_b)$$
3. **Fast Slice Indexes (`by_collection` & `by_slice`):** Alongside `causal_log` and `by_cid`, the **Authority** maintains `by_collection: HashMap<CollectionId, BTreeSet<u64>>` and `by_slice: HashMap<(CollectionId, Option<ScopeId>), BTreeSet<u64>>`. Filtered pulls perform a k-way merge over only the subscribed `BTreeSet<u64>::range((Excluded(after_seq), Unbounded))` iterators in $O(k \log N)$ without scanning unrelated global events.
4. **No-Stall Horizon Interaction:** Stage-2 horizon advancement checks `pulled_seq >= sealed_seq` where `sealed_seq` covers the **Causal Sequence** watermark. Blocks stuck in `staging_events` due to missing parents are NOT yet visible to partial pulls or `causal_seq`; when their missing ancestors arrive (or `sealed_hlc` waits for all pushed blocks to become causally ready), they receive consecutive `causal_seq` values. *(A push response reports both `staged_count` and `latest_causal_seq` so clients know immediately if an ancestor is missing.)*

### 5.2. `projected_parents` on Filtered Pulls

When a partial node pulls `after_seq` with `SyncFilter`, the **Authority** keeps `EventBlockMeta.parents` and `Cid` 100% immutable and adds a delivery-envelope field `projected_parents: Vec<Cid>`:

```text
Global DAG (on Authority & Full Nodes):
  E1 [scope A]  ──▶  E2 [scope B]  ──▶  E3 [scope A]  ──▶  E4 [written by Partial Node R]
                                        parents = [E2]     parents = [E3]

What Partial Node R (subscribed to scope A) receives:
  1. E1  (causal_seq=1, projected_parents=[])       ─▶ local frontier = {E1}
  2. (E2 skipped — zero bytes sent to R)
  3. E3  (causal_seq=3, projected_parents=[E1])     ─▶ waits for E1, retires E1 ─▶ frontier = {E3}
  4. R writes E4 locally with E4.parents = [E3]     ─▶ pushed to Authority ─▶ valid global edge E3 -> E4!
```

Algorithm for `projected_parents(block, filter)`:
- For each `p` in `block.meta.parents`:
  - If `p` matches `filter` (at least one doc in `p` matched `filter`) OR `p` is a compacted boundary anchor: emit `p`.
  - Otherwise, BFS/DFS backward through out-of-scope ancestors (**memoized across the pull page** so each out-of-scope ancestor is visited at most once, and bounded by the current compaction frontier `horizon_hlc`), emitting the first encountered in-scope ancestor(s) or compacted boundary anchor(s).
- Sort and deduplicate the result.

Post-compaction anchor invariant:
- Because Stage-2 **Stability Horizon** consensus advances `horizon_hlc` only after every active node (including partial node $R$) reaches `pulled_seq >= sealed_seq`, $R$ is guaranteed to have already materialized all in-scope blocks `<= horizon_hlc`.
- Therefore, when the walk stops at a pre-horizon compacted anchor `A` (`<= horizon_hlc`), the pull response flags `A` in `compacted_anchors`. $R$'s `ReactorState` treats any **Authority**-certified compacted anchor `<= R.horizon_hlc` as satisfied and retires pre-horizon tips from its local frontier when the child materializes.
- Lagging nodes that missed pre-compaction blocks are evicted from the quorum and recover via **Causal-Cut Bootstrap**.

Resulting guarantees:
- **No deadlocks:** Partial node `ReactorState` tracks dependencies on `projected_parents` (never stalling on skipped `E2`).
- **Transitive causality preserved:** `E3` still waits for `E1` (or both `{E1, E5}` if `E2` merged two concurrent in-scope branches).
- **Compact frontier:** `E1` retires when `E3` materializes, keeping partial write `E4.parents` small ($O(1)$ tips).
- **Zero unsubscribed metadata on partial clients:** Partial nodes store only matching **EventBlock**s (sliced to matching `docs` + their ciphertexts).

### 5.3. Blind CRDT Metadata Engine (`crdt_docs`)

For every replicated `(collection_id, doc_id)`, the **Authority** stores value-free CRDT state:

```text
crdt_docs (keyed by (collection_id, doc_id)):
├── scope_id: Option<u32>                    // Interned immutable Scope string
├── tombstone: Option<LwwStamp>              // Latest DeleteDoc stamp
├── fields: Map<field_name, (LwwStamp, ChunkRef)>
│     // ChunkRef = EventCid(cid) | Checkpoint(checkpoint_id)
└── maps: Map<field_name, MapFieldMeta>
      ├── scalar_stamp: Option<(LwwStamp, ChunkRef)>   // Null / non-map overwrite
      ├── full_map: Option<(LwwStamp, ChunkRef)>       // Latest MapFull replacement
      ├── delta_chunks: Map<ChunkRef, LwwStamp>        // Live MapDelta chunks
      └── keys: Map<key_hash_16B, MapKeyMeta>
            ├── parent_hashes: Vec<[u8; 16]>
            ├── scalar_stamp: Option<(LwwStamp, ChunkRef)>
            ├── map_stamp: Option<(LwwStamp, ChunkRef)>
            └── tombstone: Option<(LwwStamp, ChunkRef)>

doc_chunks (keyed by (cid_or_checkpoint, collection_id, doc_id)):
├── hlc_ts: Hlc
├── block_nonce: [u8; 16]
├── doc_index: u32
├── op_meta: DocOpMeta (incl. MapKeyOpMeta)
├── ciphertext: Vec<u8>
└── ref_count: u32                           // Count of live winning slots in crdt_docs
```

### 5.4. Automatic Blind Compaction at `horizon_hlc`

When the two-stage **Stability Horizon** advances `horizon_hlc`, the **Authority** compacts automatically without decrypting any payload:

1. **Scalar field superseding:** If a scalar field has a newer winner with `stamp <= horizon_hlc`, decrement `ref_count` on the old `ChunkRef` immediately.
2. **Tombstone flattening:** If `tombstone` has `hlc_ts <= horizon_hlc` and strictly beats every field/map stamp on the document, delete the `crdt_docs` row and decrement `ref_count` on all chunks referenced by that document.
3. **`MapFull` + `MapDelta` tombstone retention invariant (critical!):**
   - A `MapDelta` `Remove` tombstone at `key_hash` with `stamp <= horizon_hlc` **cannot** be dropped while any older `MapFull` chunk (with `full_stamp < remove_stamp`) is still live in `crdt_docs`, because replaying that `MapFull` during bootstrap without the `Remove` tombstone would resurrect the deleted key!
   - Dropping a `MapDelta` chunk is safe only when (a) a newer `MapFull` / `scalar_stamp` / doc `tombstone` completely dominates all its keys (`<= horizon_hlc`), or (b) every entry it touched has been strictly overwritten by newer winning chunks (`<= horizon_hlc`), or (c) a **CompactedDocCheckpoint** replaces it.
4. **Chunk reclamation:** Any `doc_chunks` row with `hlc_ts <= horizon_hlc` and `ref_count == 0` is deleted.
5. **History pruning & boundary anchors:** `causal_log` headers with `hlc_ts <= horizon_hlc` are pruned after updating `max_pruned_seq` and persisting **Compacted Boundary Anchor**s computed directly from the **Authority**'s metadata DAG.

#### Optional Anti-Fragmentation: `CompactedDocCheckpoint`

If a single hot **Document** accumulates many live winning chunks (e.g., `> 8` separate `MapDelta` or scalar patch chunks referencing old `EventBlock`s), any synced client holding the key for `(collection, scope)` may optionally upload a **single re-encrypted checkpoint chunk** (`1` AEAD tag, `DOMAIN_TAG_CHECKPOINT`) representing the compacted doc state as of `horizon_hlc` via `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`:
- The **Authority** verifies the checkpoint's `horizon_hlc <= current_horizon`, matching `(collection, doc_id, scope)`, and that it covers the exact current set of live pre-horizon `ChunkRef`s (optimistic CAS token / `expected_chunk_set_hash`), then atomically replaces those scattered chunks with the single checkpoint chunk.
- This is strictly an **optimization**—correctness never depends on clients uploading checkpoints.

### 5.5. On-Demand Causal-Cut Bootstrap (Replaces Monolithic `SnapshotBlock`)

A cold-starting, fast-forwarding, or subscription-expanding client calls `POST /v1/authority/bootstrap` with its `SyncFilter`:

1. The **Authority** captures the current consistent causal cut `(cut_seq = latest_causal_seq, horizon_hlc, boundary_anchors)`.
2. It scans `crdt_docs` matching `SyncFilter` (using the `(collection_id, scope_id, doc_id)` index).
3. For each matching **Document**, it streams the minimal deduplicated set of live `doc_chunks` referenced by `crdt_docs` (ordered by `(hlc_ts, cid_or_checkpoint)`), plus the **Document**'s surviving pre-horizon metadata stamps/tombstones (including any compacted doc tombstone watermarks if post-horizon edits exist).
4. **Pagination:** Large bootstraps paginate cleanly by `(cut_seq, after_collection, after_doc_id)` so responses stay bounded in memory while anchored to the **exact same `cut_seq`** (post-cut events wait in incremental pull `after_seq = cut_seq`).
5. **Cut HLC & boundary anchors:** `BootstrapResponse` returns `cut_hlc` (`>= max(hlc)` of all frontier blocks at `cut_seq`), `horizon_frontier` (global maximal **Cid**s at `horizon_hlc`), and `boundary_anchors` (compacted anchors unioned with in-scope `seq <= cut_seq` **Cid**s still in `causal_log` so subsequent sliced pulls materialize without parking in `PendingPool` and without leaking out-of-scope **Cid**s).
6. **Client application:** On the client, chunks are decrypted, verified against `payload_commitment` and `aad`, replayed deterministically in `(hlc_ts, cid)` order into `DocState` / **Present Table**s / `_loam_dormant_state`, local `Hlc` advances to `max(local_hlc, cut_hlc, horizon_hlc)`, `partial_bootstrapped` is set to `true` in `SyncMode::Partial`, and `authority_last_pulled_seq` is set to `cut_seq`.

### 5.6. Two-Stage Stability Horizon Consensus (Updated for `causal_seq`)

The existing two-stage barrier (`sealed_hlc` → `horizon_hlc`) stays intact, now driven by `causal_seq`:
1. When a partial node pulls `POST /v1/authority/relay/pull` with its `SyncFilter`, even if every scanned block is filtered out, `next_seq` advances to the last scanned `causal_seq` (up to `latest_causal_seq`).
2. Therefore partial nodes advance `pulled_seq` monotonically right alongside full nodes and **never stall Stability Horizon consensus**.
3. On Stage-2 commit, the **Authority** automatically compacts blind CRDT state to `horizon_hlc` and publishes `horizon_frontier` in `_loam/horizon` (`HorizonState`). While any unpushed locally originated block exists (`node_id == local_node_id AND hlc_ts > authority_last_pushed_hlc`), `prepare_ack()` holds `pushed_hlc` at the committed `horizon_hlc` so no parent referenced by an unpushed local block is compacted.

---

## 6. Authority REST API v1 Refactor Summary

All routes keep base prefix `/v1/authority` and `protocol_version = 1` (see [crates/loam-authority/openapi.yaml](../crates/loam-authority/openapi.yaml) and [docs/authority-api.md](authority-api.md); enums use internally-tagged `{ "type": "..." }` JSON for OpenAPI compatibility):

| Route | Purpose | Key Changes from Current v1 |
| :--- | :--- | :--- |
| `GET /v1/authority/status` | Discovery & watermarks | Returns `horizon`, `latest_causal_seq`, `max_pruned_seq`, `kv_revision`, `max_clock_skew_ms` (Authority document payloads always use `PayloadCipher`). |
| `POST /v1/authority/relay/blocks` | Push metadata + encrypted doc chunks | Accepts `EncryptedRelayBlock` (`EventBlockMeta`, `block_nonce`, `MapKeyOpMeta`s, per-doc ciphertexts); runs metadata DAG gate; returns `accepted_count`, `duplicate_count`, `staged_count`, `latest_causal_seq`, `horizon_hlc`. |
| `POST /v1/authority/relay/pull` *(replaces GET query)* | Filtered causal pull | Accepts `{ after_seq, limit, filter: SyncFilter }`; returns sliced blocks with `projected_parents`, `next_seq`, `latest_causal_seq`, `max_pruned_seq`, `has_more`. |
| `POST /v1/authority/bootstrap` *(replaces snapshot GETs)* | On-demand Causal-Cut Bootstrap | Accepts `{ filter, cut_seq?, cursor?, limit }`; returns live encrypted doc chunks, stamps, `cut_seq`, `cut_hlc`, `horizon_hlc`, `horizon_frontier`, `frontier`, `boundary_anchors`, `next_cursor`. |
| `PUT /v1/authority/relay/checkpoints/{horizon_hlc}` *(optional)* | Upload compacted doc checkpoint | Accepts single re-encrypted doc checkpoint replacing fragmented pre-horizon chunks at `horizon_hlc`. |
| `PUT /v1/authority/consensus/nodes/{node_id}` | Join / re-join replica | Verifies `horizon_hlc`, `pushed_hlc`, `pulled_seq` (no `snapshot_sha256` required). |
| `DELETE /v1/authority/consensus/nodes/{node_id}` | Evict / remove replica | Unchanged semantics. |
| `POST /v1/authority/consensus/ack` | Two-stage horizon heartbeat | Uses `causal_seq` for `pulled_seq` / `sealed_seq`; removes `needs_snapshot_hlc`. |
| `GET /v1/authority/consensus/kv` | List CAS KV records | Unchanged. |
| `GET /v1/authority/consensus/kv/{key}` | Get CAS KV record | Unchanged. |
| `PUT /v1/authority/consensus/kv/{key}` | CAS write app KV | Unchanged. |
| `DELETE /v1/authority/consensus/kv/{key}` | CAS delete app KV | Unchanged. |

New error codes in `AuthorityApiError`:
- `scope_conflict` (`409 Conflict`) — pushed **EventBlock** attempts to change an immutable **Scope** or omits/adds `scope` inconsistently with the **Collection** definition.
- `causal_violation` (`400 Bad Request`) — parent-child HLC monotonicity violated or invalid `EventBlockMeta` ordering.
- `checkpoint_conflict` (`409 Conflict`) — uploaded `CompactedDocCheckpoint` chunk-set hash does not match current live chunks.

---

## 7. Client (`LoamDb`) Storage, Reactor, & Lifecycle Changes

### 7.1. `_loam_meta` & Storage Changes

- Add `_loam_meta` keys:
  - `sync_mode` (`"full"` or `"partial"`)
  - `sync_filter` (serialized `SyncFilter`)
  - `partial_bootstrapped` (`"1"` once `cold_start_from_bootstrap` or `fast_forward_to_bootstrap` completes; cleared by `leave_and_reset_to_full`)
  - `last_cut_hlc` (upper-bound bootstrap `cut_hlc` for retaining post-horizon bootstrap anchors during compaction until `horizon_hlc >= last_cut_hlc`)
- **In `SyncMode::Partial`:**
  - `_mst_nodes` is **not maintained** and `mst_meta` stays empty (`0` B-tree pages).
  - Calling `db.sync()` P2P RBSR methods (`initiate`, `initiate_with_config`, `responder`, `step`) returns `LoamError::PartialSyncRequiresAuthority`.
  - `_loam_history_log` stores only subscribed blocks (with sliced `docs` + compact Merkle multiproofs when sliced), plus a lightweight `projected_parents_blob` column (nullable; only used when `projected_parents != parents`).
  - Unpushed locally originated blocks are tracked solely via `node_id == local_node_id AND hlc_ts > authority_last_pushed_hlc` (no extra `_loam_history_log` column), driving `prepare_push*`, `shrink_filter`, and `prepare_ack`.
  - `prepare_push()` / `prepare_push_batch()` only emit **locally originated** (`node_id == local_node_id`) **EventBlock**s; because partial local writes are restricted to `SyncFilter`, pushed blocks are always complete (unsliced), and partial nodes never re-push sliced remote blocks.
  - Permanent push rejections (e.g., cross-scope `scope_conflict` from `put()`) surface the **Authority** error directly without silently discarding local state; callers recover via `fast_forward_to_bootstrap`, which archives conflicting/evicted local blocks into `_loam_rejected_log` and returns them in `FastForwardReport`.
- **In `SyncMode::Full`:**
  - `_mst_nodes` and `db.sync()` work identically to today.
  - `db.sync().load_blocks()` / RBSR exchange plaintext `EventBlock`s (no cipher required).
  - Pushing/pulling through an **Authority** uses `PayloadCipher` to encrypt/decrypt per-doc payloads.

### 7.2. Reactor Changes (`reactor/dag.rs`)

- For locally created or P2P-ingested blocks, `ReactorState` checks dependencies on `block.meta.parents`.
- For **Authority**-pulled partial blocks, `ReactorState` checks dependencies on `envelope.projected_parents` (leaving `block.meta.parents` and `block.cid` untouched).
- `MaterializedFrontier` retires `projected_parents` when a sliced block materializes, so subsequent local writes on the partial node carry compact `parents` pointing to real global `Cid`s.

### 7.3. `LoamConfig` & Lifecycle Transitions

- `LoamConfig` gains:
  - `sync_mode: SyncMode` (defaults to `SyncMode::Full`)
  - `cipher: Option<Arc<dyn PayloadCipher>>` (required when talking to an encrypted **Authority**; `None` allowed for offline/P2P full sync)
- Opening an existing DB validates `sync_mode` matches persisted `_loam_meta['sync_mode']` (explicit transition APIs prevent accidental mode confusion).
- **Explicit transitions:**
  - `db.authority().expand_filter(added, delta_bootstrap_pages, existing_slice_pulls)` — overlays a Causal-Cut Bootstrap pinned to `cut_seq` for only the newly added `(collection, scope)` slices (automatically recovering any previously stripped **Document**s from earlier multi-doc **EventBlock**s) together with incremental pulls for existing slices up to `cut_seq` in one atomic SQLite transaction as a non-destructive CRDT/LWW overlay, preserving unpushed local writes, combining the `cut_seq` frontier with unpushed local tips, and updating persisted `sync_filter` and `last_pulled_seq = cut_seq`.
  - `db.authority().shrink_filter(removed: SyncFilter)` — fails fast with `LoamError::UnpushedLocalWrites` if any unpushed locally originated **EventBlock** touches a removed slice (including multi-doc blocks spanning kept and removed slices); otherwise deletes local rows and unreferenced history for the removed slices (no CRDT `DeleteDoc` emitted!), updates `sync_filter` (empty resulting filter is valid), and runs cleanly offline.
  - `db.authority().leave()` — succeeds in `SyncMode::Full`; in `SyncMode::Partial`, returns `LoamError::PartialSyncRequiresAuthority` unless the caller invokes `db.authority().leave_and_reset_to_full()`, which clears Authority state (including `partial_bootstrapped`) and resets local replicated tables cleanly (preserving `replicated = false` **Collection**s) to avoid pretending a partial slice is a full P2P replica.

---

## 8. Storage Overhead Analysis

| Layer | Overhead | Notes |
| :--- | :--- | :--- |
| **Partial Client SQLite** | **0** unsubscribed rows, **0** unsubscribed history headers, **0** `_mst_nodes` pages, **0** extra Present Table columns | Reuses existing `scope_field` (`NOT NULL TEXT`) + standard auto-index. |
| **Full Client SQLite** | Unchanged from [ADR 0006](adr/0006-inline-present-table-crdt-metadata-and-compressed-history.md) (~1.36× with history, ~1.09× compacted) | Plaintext local `ops_blob` stays zstd-compressed. |
| **Encrypted Wire `EventBlock`** | **16B** `block_nonce` once per tx + **16B** AEAD tag + **16B** `payload_salt` + **32B** `payload_commitment` per mutated doc | Beats field-level encryption by `5×–15×` on typical docs; zero per-doc nonce overhead. |
| **`docs_merkle_root` Multiproof** | **0B** for single-doc or full-slice blocks; $O(\log m) \times 32\text{B}$ sibling hashes only when a multi-doc tx is sliced across filters | Enables cryptographic global `Cid` verification with zero unsubscribed metadata leakage. |
| **Encrypted `MapFull` vs `MapDelta`** | `MapFull`: **0B** per-key metadata. `MapDelta`: **16B** `key_hash` per touched key (plus parent hash chain) | Hides both map key names and values. |
| **Authority Server** | Interned `(collection_id, scope_id)` (~4B/doc routing) + `crdt_docs` LWW metadata + live `doc_chunks` | Superseded chunks and pre-horizon tombstones are garbage-collected automatically; optional `CompactedDocCheckpoint` caps hot-doc chunk count. |

---

## 9. Crate-by-Crate Refactor & Test Plan

| Phase | Crate(s) | Changes | Verification (`docs/testing.md`) |
| :--- | :--- | :--- | :--- |
| **1** | `loam-core` | Add `cipher.rs` (trait-only `PayloadCipher`, `EncryptionContext`, `DOMAIN_TAG_DOC`, `DOMAIN_TAG_CHECKPOINT`, canonical AAD helper; zero new crypto dependencies); split `EventBlock` into `EventBlockMeta` + per-doc `DocPayload` with key-independent `docs_merkle_root` `Cid`; add `SyncFilter`, `CollectionFilter`, `SyncMode`, `MapKeyOpMeta`, `EncryptedRelayBlock`, and Causal-Cut Bootstrap DTOs in `authority.rs` & `codec.rs`. | Unit tests (using test-only mock/fixture `PayloadCipher`) for nonce/AAD binding, tamper rejection, `payload_commitment` salt hiding, and CID invariance across P2P vs encrypted envelopes; spec tests in `crates/loam-core/tests/`. |
| **2** | `loam-macros` | Support `#[collection("...", scope = "field")]` with compile-time checks (replicated, non-null, `Text` / `Id<T>`, non-reserved). | Compile-fail doctests in `crates/loam-macros/src/lib.rs` for invalid `scope` declarations. |
| **3** | `loam-authority` | Refactor `AuthorityService` into metadata-only causal DAG gate (`causal_seq` + `staging_events`), `projected_parents` computation, `Blind CRDT Metadata Engine` (`crdt_docs` + `doc_chunks` ref-counted GC with `MapFull`/`MapDelta` tombstone retention), optional `CompactedDocCheckpoint`, Causal-Cut Bootstrap endpoint, and `causal_seq`-based two-stage horizon barrier. | Module spec tests in `crates/loam-authority/tests/` covering `causal_seq` ordering, `projected_parents`, blind GC (incl. `MapFull`+`MapDelta` tombstone safety), bootstrap pagination, and horizon consensus with partial nodes. |
| **4** | `loam-db` | Add `scope_field` + auto-index + immutability checks in `schema.rs`, `hooks.rs`, and revival; add `SyncMode`/`SyncFilter` persistence, partial write guard (`OutsideSyncFilter`), skip `_mst_nodes` in `Partial`, partial `ReactorState` accepting `projected_parents`, `LoamAuthority` encrypt/decrypt + bootstrap + `expand_filter`/`shrink_filter`/`leave_and_reset_to_full`. | Unit tests for zero-`SELECT` live writes & scope checks; spec tests in `crates/loam-db/tests/` for immutable scopes, partial write guards, partial reactor, bootstrap, and mode transitions. |
| **5** | `loam` & docs | Update public re-exports in `crates/loam/src/lib.rs`; update `GLOSSARY.md`, `ARCHITECTURE.md`, `docs/authority-api.md`, and mark ADR 0008 accepted; add end-to-end integration tests in `crates/loam/tests/` (offline P2P full sync + Authority partial/full sync + ciphertext opacity check + cross-collection causal `JOIN` + partial offline writes + blind compaction + bootstrap). | Full check inside `nix develop`: `cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --workspace`. |
