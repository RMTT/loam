# Architecture overview

Loam is a local-first CRDT Document database and relational projection engine built on Rust and SQLite. Applications declare typed Collections with `#[collection(...)]` or register dynamic schemas with `CollectionSchema`. Applications read and write Documents through key-addressed operations on `LoamDb`, `LoamTx`, and `LoamReader`, and query live state with SQL over Present Tables. SQLite's C preupdate hook captures replicated writes so Present Table rows, inline CRDT metadata, content-addressed EventBlocks, and persistent Merkle Search Tree (MST) nodes commit together in one Write-Ahead Logging (WAL) transaction.

[GLOSSARY.md](GLOSSARY.md) defines the domain terminology. [docs/adr/](docs/adr/) records the architecture decisions. [docs/testing.md](docs/testing.md) defines the three-tier testing regulation.

## 1. Project structure

```text
loam/
├── crates/
│   ├── loam/                # Public facade crate for all public APIs, rusqlite, and example Authority server
│   │   ├── src/             # Public crate exports, example in-memory Authority (`authority-memory`), and server bin (`authority-server`)
│   │   └── tests/           # Global integration tests and example Authority/server spec tests
│   ├── loam-macros/         # Procedural macro crate for #[collection(...)]
│   │   └── src/             # Document code generation and compile-time schema validation
│   ├── loam-core/           # Pure CRDT, causal, MST, cipher/merkle, and Authority DTO types (no SQLite)
│   │   ├── src/             # Clocks, Document/EventBlock models, LoamMap, MST, RBSR sync, PayloadCipher seam, Merkle multiproofs, Authority v1 DTOs, and codecs
│   │   └── tests/           # Module spec tests for cipher/merkle, codec, LoamMap, MST, and partial Authority DTOs
│   ├── loam-db/             # Embedded SQLite runtime, C hooks, CRDT state, causal reactor, sync, and Authority client
│   │   ├── src/             # Engine, transactions, WAL reader, hooks, CRDT state, causal reactor, MST store, sync, Authority/bootstrap/compaction client, and SQL guard
│   │   └── tests/           # Module spec tests for authority, authority_partial, compaction, loam_map, mst, partial_reactor, partial_writes, query_sql, reactor, schema, storage, sync, and transactions
│   └── loam-authority/      # Client-to-Authority trait contract + TypeSpec-compiled OpenAPI 3.2 spec
│       ├── typespec/        # TypeSpec source (`main.tsp`, `models.tsp`, `tspconfig.yaml`) compiling OpenAPI 3.2
│       ├── openapi.yaml     # OpenAPI 3.2 YAML spec compiled from TypeSpec (`npm run build` in `typespec/`)
│       └── src/             # Authority trait & OPENAPI_SPEC_YAML
├── docs/
│   ├── adr/                 # Architecture decision records 0001 through 0008
│   ├── authority-api.md     # Authority REST API v1 semantics and cryptographic formats
│   ├── partial-sync-design.md # Authority partial sync and encrypted payloads design
│   └── testing.md           # Three-tier testing regulation for unit, module spec, and global integration tests
├── Cargo.toml               # Cargo workspace manifest for Rust Edition 2024
├── flake.nix                # Nix development shell with Rust, Clippy, Rustfmt, and SQLite
├── AGENTS.md                # Agent commands and documentation references
├── GLOSSARY.md              # Canonical domain language
├── LICENSE                  # MIT license text
├── README.md                # Project overview and quick start guide
└── ARCHITECTURE.md          # This document
```

## 2. High-level system diagram

```text
+----------------------------------------------------------------------+
|                         Host Rust application                        |
|   #[collection(...)] structs  |  key-addressed API  |  Query and SQL |
+---------------+-------------------------------------+----------------+
                | compile-time codegen                | runtime API
                v                                     v
      +-------------------+            +------------------------+
      |    loam-macros    |            |          loam          |
      |  Document derive  |            |     public facade      |
      +-------------------+            +-----------+------------+
                                                   |
                   +-------------------------------+-------------------------------+
                   | writes and transactions                                       | concurrent reads
                   v                                                               v
        +---------------------+                                         +---------------------+
        |   LoamDb and LoamTx |                                         |     LoamReader      |
        |  (BEGIN IMMEDIATE)  |                                         |  (query_only = ON)  |
        +----+-----------+----+                                         +----------+----------+
             |           |                                                         |
  SQL writes |           | 1. disable hook, coalesce row changes                   | WAL snapshot
  (staged)   |           | 2. build EventBlock and update MST in loam-core         | reads
             v           | 3. write inline _loam_*, _loam_dormant_state,           |
    +----------------+   |    _loam_history_log, _loam_meta, and _mst_nodes       |
    | SQLite C hooks |   v                                                         v
    | preupdate_hook +-->+---------------------------------------------------------+
    | rollback_hook  |   |                 Embedded SQLite (WAL)                   |
    +----------------+   |  Present Tables | <col>_meta | _loam_* | _mst_nodes     |
                         +---------------------------------------------------------+
```

### Write transaction data flow

Every mutation method (`create`, `create_raw`, `put`, `update`, `patch`, `delete`, `sql_exec`, and `db.tx`) runs inside a single SQLite write transaction so Present Table rows and CRDT metadata commit or roll back in one WAL frame.

#### How mutations are captured and recorded

The diagram below traces a local write transaction from `sqlite3_preupdate_hook` row capture through coalescing and sealing into `_loam_history_log`:

```text
db.tx(|tx| ...)
 │
 ├─ 1. BEGIN IMMEDIATE;
 │     hook_state.reset_tx()
 │     hook_state.capture_enabled = true
 │
 ├─ 2. User write (tx.create / put / patch / delete / sql_exec)
 │     └─ [sql_exec only] validate_exec_sql + SqlExecAuthorizerGuard + SAVEPOINT "_loam_exec_stmt"
 │     └─ LoamTx::run_captured_stmts
 │          ├─ hook_state.begin_stmt()          // clears stmt_ops & stmt_error
 │          ├─ SQLite executes INSERT/UPDATE/DELETE on Present Table
 │          │    └─ C sqlite3_preupdate_hook fires per row:
 │          │         • ignores non-"main", internal tables, capture_enabled=false, replicated=false
 │          │         • validates partial_bootstrapped, SyncFilter, and immutable scope_field eagerly
 │          │         • extracts old/new values + scope + inline _loam_* metadata
 │          │         • pushes StepOp into hook_state.stmt_ops (or latches stmt_error)
 │          └─ if SQLite Ok  ─▶ hook_state.commit_stmt()  // folds stmt_ops into hook_state.docs
 │             if SQLite Err ─▶ hook_state.discard_stmt() // drops uncommitted stmt_ops
 │
 ├─ 3. User closure finishes
 │     └─ TxAbortGuard::disarm_capture()        // capture_enabled = false
 │
 ├─ 4. Coalesce transaction mutations
 │     └─ hook_state.take_coalesced()           // diffs pre-tx vs final state per Id
 │          • Insert           ─▶ DocOp::Upsert
 │          • Update (changed) ─▶ DocOp::Upsert / DocOp::Patch (minimal scalar + LoamMap deltas)
 │          • Delete           ─▶ DocOp::DeleteDoc (+ pre-delete baseline for dormant tombstone)
 │          • Net no-op        ─▶ elided (or restores inline _loam_* if deleted & identically re-inserted)
 │
 ├─ 5. Seal & persist (still inside the same SQLite transaction, capture_enabled = false)
 │     └─ LoamDb::seal_local_mutations
 │          ├─ Rewrite revival ops if inserting over a _loam_dormant_state tombstone
 │          ├─ Tick HLC & build EventBlock::new(parents=frontier, mutations, hlc, node_id) → SHA-256 cid
 │          ├─ Update inline _loam_* columns on Present Tables (or upsert _loam_dormant_state on DeleteDoc)
 │          ├─ insert_history_block(...)        // raw/zstd ops_blob → _loam_history_log (is_stable=0, is_materialized=1)
 │          ├─ insert_mst_key_in_tx(...)        // [Full mode only] inserts (hlc_ts, cid) into _mst_nodes & _loam_meta['mst_meta']
 │          └─ save_frontier(...)               // sets _loam_meta['materialized_frontier'] = { block.cid }
 │
 └─ 6. COMMIT;                                  // Present Table + metadata + history log + MST + frontier commit atomically
       Update in-memory frontier & ReactorState::register_local_materialized
```

- **Capture & coalescing:** `LoamDb::open` installs SQLite's `sqlite3_preupdate_hook` and `sqlite3_rollback_hook` backed by a shared `Arc<Mutex<HookState>>`. The preupdate hook skips non-`"main"`, internal `_`-prefixed tables, and local-only Collections where `replicated` is `false`. For replicated Collections it eagerly validates `partial_bootstrapped` (`LoamError::PartialBootstrapRequired`), `SyncFilter` membership (`LoamError::OutsideSyncFilter`), and immutable `scope_field` (`LoamError::ImmutableScope`) with zero extra `SELECT`s (including read-free `patch` and `sql_exec` PK renames carrying `old_scope`). `HookState::take_coalesced` diffs final row states against per-Document transaction baselines: repeated updates emit only changed fields, insert-then-delete pairs cancel to a net no-op, `_id` renames decompose into a delete and an upsert, and `LoamMap::diff` produces minimal `MapDelta` operations across nested maps.
- **Rollback scopes:** (1) Statement failures discard `stmt_ops` inside `LoamTx::run_captured_stmts` (`sql_exec` also rolls back `SAVEPOINT "_loam_exec_stmt"`). (2) Nested `tx.savepoint` calls restore an `O(delta)` undo frame on `HookState` via `SavepointGuard`. (3) Outer transaction errors or panics trigger `TxAbortGuard` to roll back SQLite (firing `rollback_hook` to reset `HookState` and disable capture), while `recover_after_rollback` reloads `RollbackCache<Mst>` and `RollbackCache<DocMetaStore>` best-effort on error returns.
- **Sealing & commit:** After disarming capture, no-op and local-only transactions commit without creating an EventBlock. Otherwise `seal_local_mutations` ticks the Hybrid Logical Clock (HLC), builds one EventBlock linked to the Materialized Frontier, updates inline `_loam_*` columns from pre-transaction stamps captured by `preupdate_hook` with zero live-row `SELECT`s (and updates `_loam_dormant_state` on deletes or revivals), writes the raw/zstd-framed EventBlock to `_loam_history_log` (`is_stable = 0`, `is_materialized = 1`), flushes dirty base-16 MST nodes to `_mst_nodes` (skipped in `SyncMode::Partial`), updates `_loam_meta` (`mst_meta` in `Full`, and `materialized_frontier`), and runs `COMMIT`. In-memory `frontier` and `ReactorState` (`register_local_materialized`) update only after `COMMIT` succeeds.

## 3. Core components

### 3.1. Public facade (`loam`)

The `loam` crate is the single entry point for applications. It re-exports core CRDT, sync, `PayloadCipher`, Merkle multiproof, `SyncFilter`/`SyncMode`, and Authority v1 DTO types from `loam-core`, SQLite engine types from `loam-db`, the client-to-Authority `Authority` trait and `OPENAPI_SPEC_YAML` from `loam-authority`, the `#[collection]` macro from `loam-macros`, and the `rusqlite` parameter macros `params!` and `named_params!`. Behind opt-in features, `authority-memory` exposes the example in-memory `MemoryAuthority` / `AuthorityService` / `BlindCrdtEngine` / `CausalRouter` engine (`crates/loam/src/example-implementation/`), and `authority-server` exposes the Axum reference server (`crates/loam/src/example-implementation/server/`) and enables the `loam-authority-server` binary. The crate uses Rust Edition 2024 and holds re-exports, the example Authority implementation, and global integration tests.

### 3.2. Schema macro (`loam-macros`)

The `loam-macros` crate implements the `#[collection(...)]` procedural macro with `syn`, `quote`, `proc-macro2`, and `proc-macro-crate`. It generates `CollectionName` and `Document` trait implementations, inherent `T::id(...)` constructors, `CollectionSchema` descriptors, and SQLite row encoders and decoders. It enforces ADR 0002 and ADR 0008 rules at compile time by rejecting secondary `UNIQUE` constraints, `FOREIGN KEY` constraints, `_id` fields, `_loam_*` field names, and invalid `scope = "..."` attributes (non-replicated, missing, nullable, non-`Text`, or reserved fields). This crate runs only at compile time and must match `CollectionSchema::validate()` in `loam-db`.

### 3.3. Pure CRDT and causal core (`loam-core`)

The `loam-core` crate implements database-independent CRDT, causal history, synchronization, cryptographic seam, and Authority wire types with Rust, `sha2`, `hex`, `base64`, `rand`, `serde`, `serde_json`, and `thiserror`. It has zero SQLite dependencies and zero crypto crate dependencies (no built-in cipher or key provider).

It defines the 32-byte `NodeId`, the 10-byte big-endian `Hlc` whose byte order matches `(physical_ms, counter)`, `LwwStamp`, SHA-256 `Cid`, `CollectionName`, typed `Id<T = Fields>`, and dynamic `Fields`. It provides the recursive `LoamMap<K = MapKey, V = Value>`, `MapKey`, `MapDelta`, and `MapOp` types together with standard `From` / `TryFrom` conversions and canonical binary encoding. It also defines `DocOp`, metadata-split `EventBlock` values with key-independent `docs_merkle_root` CIDs and compact Merkle multiproofs (`merkle.rs`), the trait-only `PayloadCipher` seam with `EncryptionContext` and `canonical_doc_aad` (`cipher.rs`), the base-16 `Mst` (including RBSR interval summaries and splits), Sans-I/O `SyncMessage` protocol types, `SyncFilter`/`CollectionFilter`/`SyncMode` (`authority/filter.rs`), Authority wire records and REST API v1 JSON DTOs (`authority.rs`, `authority/partial.rs`), and deterministic binary codecs.

### 3.4. Embedded SQLite engine (`loam-db`)

The `loam-db` crate implements the stateful replica engine with Rust, `rusqlite` with bundled SQLite, `zstd`, `uuid`, `serde`, `serde_json`, and `thiserror`. It connects SQLite `STRICT` Present Tables to CRDT metadata, C change-capture hooks, compressed history storage, persistent MST tables, causal synchronization, Authority/snapshot lifecycle management, and SQL queries.

Its internal modules divide into eight areas:

- `engine.rs`, `tx.rs`, `reader.rs`, `sync.rs`, `ops.rs`, and `error.rs` implement `LoamDb`, `LoamTx`, concurrent read-only `LoamReader`, the transport-agnostic `LoamSync` / Sans-I/O RBSR `SyncSession` handle (`db.sync()`), key-addressed read and write methods, the sealed `Reader` and `Writer` traits, and `LoamError`.
- `schema.rs` and `document.rs` create `STRICT` Present Tables, non-unique B-tree indexes, and `<collection>_meta` views, and apply additive `ALTER TABLE ADD COLUMN` and `CREATE INDEX` changes when `register()` runs.
- `hooks.rs` connects SQLite's C preupdate and rollback callbacks to Rust without holding mutex guards across SQLite calls.
- `doc_state.rs`, `map_state.rs`, `bitpack.rs`, and `storage.rs` manage inline `DocStamps`, value-free `MapStampNode` trees under `FLAG_HAS_MAP_META`, dormant `DocState` records for tombstones and incomplete `NOT NULL` Documents, `PeerCache` interning, and size-guarded zstd history framing.
- `reactor/mod.rs`, `reactor/dag.rs`, and `reactor/materialize.rs` implement the Pipelined Causal Reactor. They handle `ingest_blocks`, `materialize_step`, `flush_reactor`, startup `PendingPool` rehydration, automatic re-admission of quarantined post-horizon blocks once missing parents arrive, per-column and recursive `LoamMap` LWW materialization, `NOT NULL`-safe delete and revival, and partial-root withholding so applications can schedule micro-batched materialization on their own writer loop.
- `mst_store.rs` stores base-16 MST nodes in normal SQLite tables with a 512-node LRU cache, pinned right-spine ancestors, and linear startup verification and rebuild.
- `authority/mod.rs`, `authority/client.rs`, `authority/bootstrap.rs`, and `authority/compaction.rs` implement `LoamAuthority` and `LoamAuthorityReader` (`db.authority()`, `reader.authority()`): optional bound `Arc<dyn Authority>` orchestration via `LoamConfig::with_authority(...)` (`status`, `cold_start`, `join`, `push`, `pull`, `sync_kv`, `put_kv`, `delete_kv`, `ack`, `sync`, `upload_doc_checkpoint`, `expand_filter_from_authority`, `fast_forward`, `leave_node`) alongside the underlying sans-I/O methods (`authority_id` pinning, encrypted relay `prepare_push*`/`apply_relay_blocks` strictly filtering local-origin blocks and verifying Merkle/AAD/`payload_commitment`, two-stage Stability Horizon acks holding `pushed_hlc` at `horizon_hlc` while unpushed local blocks exist, `horizon_frontier` retirement, CAS consensus KV sync, `compact_to_horizon`, `cold_start_from_bootstrap`, `fast_forward_to_bootstrap`, `prepare_doc_checkpoint`, `expand_filter`, `shrink_filter`, `leave`, and `leave_and_reset_to_full`).
- `query.rs` and `sql.rs` provide the typed and raw `Query` builder, a re-entrant `PRAGMA query_only = ON` guard, and defense-in-depth SQL protection combining a single-pass SQL tokenizer, a per-statement SQLite `authorizer` allowlist, and statement savepoint rollback to block mutations to `_loam_*` columns, internal tables, DDL/connection-state SQL, `OR ROLLBACK`/`OR FAIL`, and transaction-control statements.

#### Operations to storage mapping

| Operation | Hook capture | Tables and views touched |
| :--- | :--- | :--- |
| `open` / `open_with_config` | Off | Checks `_loam_meta` (`storage_format_version`, `local_node_id`) before enabling WAL; initializes internal tables, heals/rehydrates `_mst_nodes`, and loads `CollectionCatalog`, `DocMetaStore`, and `ReactorState`. |
| `register::<T>()` and `register_collection()` | Off | `<collection>`, indexes, `<collection>_meta`, and `_loam_collections`. |
| Replicated writes: `create`, `put`, `update`, `patch`, `delete`, `sql_exec` | On via `preupdate_hook` | `<collection>` inline `_loam_*` columns, `_loam_peers`, `_loam_dormant_state` on delete or revive, `_loam_history_log`, `_mst_nodes`, and `_loam_meta`. |
| Local-only writes where `replicated` is `false` | Ignored | `<collection>` only, with no `_loam_*` columns and no EventBlock. |
| `get`, `query`, `query_raw` | Off with `query_only = ON` | `<collection>`. |
| `sql_query`, `sql_query_one` | Off with `query_only = ON` | Read-only `SELECT`s across `<collection>`, `<collection>_meta`, internal `_loam_*` tables, and `pragma_*` virtual tables. |
| `meta(&id)` | Off | `<collection>` left-joined with `_loam_peers`, unioned with `_loam_dormant_state` joined with `_loam_collections` and `_loam_peers`. |
| `sync_root_hash`, `mst_range`, and `rebuild_mst` | Off | `_loam_meta` (`mst_meta`) and `_mst_nodes`, plus `_loam_history_log` during rebuild. |
| `db.sync().frontier()` | Off | Reads in-memory frontier (persisted in `_loam_meta['materialized_frontier']`). |
| `db.sync().export_since`, `export_cids` | Off | `_loam_history_log` joined with `_loam_peers`, ordered by `(hlc_ts, cid)`. |
| `db.sync().load_blocks` | Off | `_loam_peers`, `_loam_history_log`, `_mst_nodes`, `<collection>`, `_loam_dormant_state`, `_loam_rejected_log`, and `_loam_meta` via the causal reactor. |
| `db.sync().initiate()`, `responder()`, `step()` | Off | `_loam_meta` (`mst_meta`), `_mst_nodes`, `_loam_history_log`, and full causal reactor materialization per chunk (enforcing phase order, round/request limits, and optional `max_clock_drift_ms`). |
| `ingest_blocks` | Off | `_loam_peers`, `_loam_history_log` with `is_materialized = 0`, `_mst_nodes`, `_loam_rejected_log`, and `_loam_meta`. |
| `materialize_step`, `flush_reactor` | Off | `<collection>` inline `_loam_*` and domain columns, `_loam_peers`, `_loam_dormant_state`, `_loam_history_log` with `is_materialized = 1`, and `_loam_meta`. |
| `db.authority().apply_records`, `apply_horizon`, `apply_relay_blocks`, `leave` | Off | `_loam_authority`, `_loam_meta`, `<collection>` inline `_loam_flags`, `_loam_dormant_state`, `_loam_history_log`, `_loam_rejected_log`, and `_mst_nodes`. |
| `compact_to_horizon`, `cold_start_from_bootstrap`, `fast_forward_to_bootstrap`, `prepare_doc_checkpoint`, `expand_filter`, `shrink_filter`, `leave_and_reset_to_full` | Off | `_loam_history_log`, `_mst_nodes` (`Full` only), `<collection>`, `_loam_dormant_state`, `_loam_rejected_log`, `_loam_authority`, and `_loam_meta`. |

### 3.5. Authority trait contract (`loam-authority`)

The `loam-authority` crate provides only the pure client-to-Authority API trait (`Authority: Send + Sync`) and embedded OpenAPI 3.2 specification (`OPENAPI_SPEC_YAML`, compiled from TypeSpec in [crates/loam-authority/typespec/](crates/loam-authority/typespec/) into `openapi.yaml`) matching the 13 routes documented in [docs/authority-api.md](docs/authority-api.md), with zero optional features, so applications supply their own HTTP/RPC client and durable server backend. The example in-memory engine (`MemoryAuthority` wrapping `AuthorityService` in `crates/loam/src/example-implementation/memory.rs`, `CausalRouter` in `causal_router.rs`, and `BlindCrdtEngine` in `blind_crdt.rs`) lives in `loam` behind `authority-memory`. The Axum reference HTTP server (`server::router`, `server::openapi_yaml`, and live `/v1/authority/openapi.yaml` endpoint in `crates/loam/src/example-implementation/server/`) and `loam-authority-server` binary live in `loam` behind `authority-server`.

## 4. Data stores

### 4.1. Embedded SQLite database

Each replica stores all durable state in an embedded SQLite 3 database bundled through `rusqlite`. On `open` / `open_with_config`, Loam validates `storage_format_version` and `local_node_id` (if `_loam_meta` already exists) before enabling WAL mode so incompatible formats (`LoamError::IncompatibleStorageFormat`) or mismatched replica IDs (`LoamError::NodeIdMismatch`) fail fast without creating a `-wal` file. File-backed databases run in WAL mode with `busy_timeout = 5000`, `synchronous` defaulting to `NORMAL`, `wal_autocheckpoint` defaulting to 4000 pages, and optional bounded remote clock drift (`max_clock_drift_ms`) through `LoamConfig`. Tests and ephemeral replicas can also open in-memory databases.

The database contains ten table and view structures:

- `<collection>` is a `STRICT` Present Table. Column 0 is `_id TEXT PRIMARY KEY NOT NULL CHECK(length("_id") > 0)`. Replicated Collections place `_loam_hlc`, `_loam_peer`, `_loam_flags`, and `_loam_deltas` at columns 1 through 4, followed by declared domain fields starting at column 5 (`LoamMap` fields store canonical binary `BLOB`s). Scoped Collections automatically add a non-unique B-tree index `idx_<collection>_scope_<field>` (unless already covered). Local-only Collections omit the four `_loam_*` columns.
  - During `apply_horizon`, stability projection scans uncommitted delta rows (`(_loam_flags & 1) = 0`) and uncommitted dormant rows (`is_stable = 0`) so hot documents flatten pre-horizon tombstones cleanly.
- `<collection>_meta` is a SQL view created for replicated Collections. It joins `<collection>` with `_loam_peers` to expose `_id`, `updated_hlc`, `updated_by`, and `is_stable` without SQLite user-defined functions.
- `_loam_peers` is a `STRICT` table that maps each 32-byte `node_id` to an integer `peer_id`.
- `_loam_dormant_state` is a `STRICT, WITHOUT ROWID` table keyed by `(collection_id, doc_id)`. It holds full `DocState` blobs only for tombstoned Documents and incomplete `NOT NULL` Documents. Live Documents have no rows in this table.
- `_loam_history_log` is a `STRICT` table keyed by 32-byte `cid`. It stores `parents_blob`, nullable `projected_parents_blob` (stored only when `projected_parents != parents` on partial pulls), size-guarded `ops_blob` tagged with `0x00` for raw bytes or `0x01` for zstd, 10-byte `hlc_ts`, interned `peer_id`, `is_stable`, and `is_materialized`. It defines a covering index on `(hlc_ts, cid)` and a partial index on `hlc_ts` where `is_materialized = 0`.
- `_loam_collections` is a `STRICT` table that assigns a stable integer `collection_id` and stores the serialized `CollectionSchema` for each Collection.
- `_loam_meta` is a `STRICT` key-value table that stores `storage_format_version`, `local_node_id`, `materialized_frontier`, packed `mst_meta` (`root_id`, `root_hash`, `entry_count`, `next_id`, and `max_hlc`), `sync_mode`, `sync_filter`, `partial_bootstrapped`, Authority state (`authority_id`, `authority_last_pulled_seq`, `authority_last_pushed_hlc`), and compaction/bootstrap state (`last_compacted_hlc`, `last_cut_hlc`, `compacted_frontier`, `compacted_anchors`).
- `_loam_authority` is a `STRICT, WITHOUT ROWID` table keyed by `key` that caches synced Authority system records (`_loam/horizon`) and linearizable CAS consensus KV records (`version`, `deleted`, `value`).
- `_loam_rejected_log` is a `STRICT` table keyed by `cid` that quarantines stale-branch, unanchored, or fast-forward-evicted `EventBlock`s (`hlc_ts`, `block_blob`, `reason`) outside `_loam_history_log`.
- `_mst_nodes` is a `STRICT` SQLite table keyed by `id`. Each row stores `level`, `hash`, and packed base-16 node `data` kept under 4096 bytes. In `SyncMode::Partial`, `_mst_nodes` is not maintained (`0` rows).

### 4.2. In-memory runtime state and caches

`LoamDb` maintains process-local runtime state and caches to avoid extra SQLite reads on the write path. After any rolled-back transaction, `RollbackCache` reloads `Mst` and `DocMetaStore` best-effort (retrying lazily on the next access if immediate reload fails).

- `HookState` holds staged per-statement `stmt_ops`, per-Document transaction baselines and deltas, pre-transaction inline stamps, and savepoint undo frames.
- `CollectionCatalog` caches registered `CollectionSchema`s, `collection_id`s, precomputed per-Collection inline-metadata and live-doc SQL statements, and field-index lookup maps.
- `ReplicaCache` groups `DocMetaStore` (wrapped in `RollbackCache`, caching interned peers in `PeerCache` and the `has_dormant` flag), the materialized `frontier`, and the local `hlc` ceiling.
- `Mst` (wrapped in `RollbackCache`) maintains the bounded 512-node LRU cache and pinned right-spine ancestors in `loam-core`, loading clean pages on demand through `SqliteMstStore` (implementing `MstStore`).
- `ReactorState` tracks the `materialized`, `anchored`, and `rejected_cids` sets, `pending_pool`, `reverse_listeners`, `(hlc_ts, cid)` `ready_queue`, and unanchored-rejected waiters rehydrated from SQLite on open.
- Each SQLite connection caches up to 128 prepared statements through `rusqlite` (`STMT_CACHE_CAPACITY`), and `LoamDb` reuses a single `zstd::bulk::Compressor`.
