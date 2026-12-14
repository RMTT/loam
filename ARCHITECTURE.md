# Architecture overview

Loam is a local-first CRDT Document database and relational projection engine built on Rust and SQLite. Applications declare typed Collections with `#[collection(...)]` or register dynamic schemas with `CollectionSchema`. Applications read and write Documents through key-addressed operations on `LoamDb`, `LoamTx`, and `LoamReader`, and query live state with SQL over Present Tables. SQLite's C preupdate hook captures replicated writes so Present Table rows, inline CRDT metadata, content-addressed EventBlocks, and persistent Merkle Search Tree (MST) nodes commit together in one Write-Ahead Logging (WAL) transaction.

[GLOSSARY.md](GLOSSARY.md) defines the domain terminology. [docs/adr/](docs/adr/) records the architecture decisions. [docs/testing.md](docs/testing.md) defines the three-tier testing regulation.

## 1. Project structure

```text
loam/
├── crates/
│   ├── loam/                # Public facade crate for all public APIs and rusqlite
│   │   ├── src/             # Public crate exports
│   │   ├── examples/        # Runnable end-to-end usage examples
│   │   └── tests/           # Global integration tests via the public loam API
│   ├── loam-macros/         # Procedural macro crate for #[collection(...)]
│   │   └── src/             # Document code generation and compile-time schema validation
│   ├── loam-core/           # Pure CRDT and causal types with no SQLite dependency
│   │   ├── src/             # Clocks, Document and EventBlock models, LoamMap, MST, and binary codecs
│   │   └── tests/           # Module spec tests for MST and LoamMap
│   └── loam-db/             # Embedded SQLite runtime, C hooks, CRDT state, causal reactor, and SQL queries
│       ├── src/             # Engine, transactions, WAL reader, hooks, CRDT state, causal reactor, MST store, and SQL guard
│       └── tests/           # Module spec tests for transactions, schema, query_sql, mst, storage, loam_map, and reactor
├── docs/
│   ├── adr/                 # Architecture decision records 0001 through 0007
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

1. `LoamDb::open` binds SQLite's `sqlite3_preupdate_hook` and `sqlite3_rollback_hook` to a shared `Arc<Mutex<HookState>>`. The preupdate hook skips internal tables prefixed with `_` and local-only Collections where `replicated` is `false`.
2. `LoamTx::run_statement` calls `begin_stmt()` before executing each SQL statement. On success it calls `commit_stmt()`. On SQLite error it calls `discard_stmt()` so failed statements leave no uncommitted changes in memory.
3. `HookState::take_coalesced` tracks a starting baseline for each modified Document across the transaction. Repeated updates emit only fields whose final value differs from the baseline. Insert-then-delete pairs cancel to zero net effect. Renaming `_id` decomposes into a delete and an upsert. `LoamMap::diff` computes minimal `MapDelta` operations across nested maps.
4. Rollback protection handles three failure scopes. Statement errors discard `stmt_ops`. Nested `tx.savepoint` calls restore an `O(delta)` undo frame on `HookState`. Outer transaction errors or panics trigger `TxAbortGuard` and `rollback_hook` to roll back SQLite and reload the in-memory `Mst`, `PeerCache`, and `has_dormant` flag.
5. After the user closure returns `Ok`, Loam disables hook capture. If no replicated mutations occurred, SQLite commits without writing an EventBlock. Otherwise, `seal_local_mutations` ticks the Hybrid Logical Clock (HLC) and builds one EventBlock linked to the Materialized Frontier. It updates inline `_loam_*` columns from pre-transaction stamps captured by `preupdate_hook` with zero live-row `SELECT` queries. It updates `_loam_dormant_state` on deletes or revivals. It writes the zstd-framed EventBlock to `_loam_history_log`, flushes dirty base-16 MST nodes to `_mst_nodes`, updates `_loam_meta` (`mst_meta` and `materialized_frontier`), and runs `COMMIT`. Loam updates the in-memory `frontier` only after `COMMIT` succeeds.

## 3. Core components

### 3.1. Public facade (`loam`)

The `loam` crate is the single entry point for applications. It re-exports core CRDT types from `loam-core`, SQLite engine types from `loam-db`, the `#[collection]` macro from `loam-macros`, and the `rusqlite` parameter macros `params!` and `named_params!`. The crate uses Rust Edition 2024 and holds only re-exports and global integration tests.

### 3.2. Schema macro (`loam-macros`)

The `loam-macros` crate implements the `#[collection(...)]` procedural macro with `syn`, `quote`, `proc-macro2`, and `proc-macro-crate`. It generates `CollectionName` and `Document` trait implementations, inherent `T::id(...)` constructors, `CollectionSchema` descriptors, and SQLite row encoders and decoders. It enforces ADR 0002 rules at compile time by rejecting secondary `UNIQUE` constraints, `FOREIGN KEY` constraints, `_id` fields, and `_loam_*` field names. This crate runs only at compile time and must match `CollectionSchema::validate()` in `loam-db`.

### 3.3. Pure CRDT and causal core (`loam-core`)

The `loam-core` crate implements database-independent CRDT, causal history, and synchronization types with Rust, `sha2`, `hex`, `serde`, and `thiserror`. It has zero SQLite dependencies because all persistence logic lives in `loam-db`.

It defines the 32-byte `NodeId`, the 10-byte big-endian `Hlc` whose byte order matches `(physical_ms, counter)`, `LwwStamp`, SHA-256 `Cid`, `CollectionName`, typed `Id<T = Fields>`, and dynamic `Fields`. It provides the recursive `LoamMap<K = MapKey, V = Value>`, `MapKey`, `MapDelta`, and `MapOp` types together with standard `From` / `TryFrom` conversions and canonical binary encoding. It also defines `DocOp`, content-addressed `EventBlock` values that exclude mutable lifecycle flags from the CID preimage, the base-16 `Mst` (including RBSR interval summaries and splits), Sans-I/O `SyncMessage` protocol types, and deterministic binary codecs.

### 3.4. Embedded SQLite engine (`loam-db`)

The `loam-db` crate implements the stateful replica engine with Rust, `rusqlite` with bundled SQLite, `zstd`, `uuid`, and `thiserror`. It connects SQLite `STRICT` Present Tables to CRDT metadata, C change-capture hooks, compressed history storage, persistent MST tables, and SQL queries.

Its internal modules divide into seven areas:

- `engine.rs`, `tx.rs`, `reader.rs`, `sync.rs`, and `ops.rs` implement `LoamDb`, `LoamTx`, concurrent read-only `LoamReader`, and the transport-agnostic `LoamSync` / Sans-I/O RBSR `SyncSession` handle (`db.sync()`) with key-addressed read and write methods plus the sealed `Reader` and `Writer` traits.
- `schema.rs` and `document.rs` create `STRICT` Present Tables, non-unique B-tree indexes, and `<collection>_meta` views, and apply additive `ALTER TABLE ADD COLUMN` and `CREATE INDEX` changes when `register()` runs.
- `hooks.rs` connects SQLite's C preupdate and rollback callbacks to Rust without holding mutex guards across SQLite calls.
- `doc_state.rs`, `map_state.rs`, `bitpack.rs`, and `storage.rs` manage inline `DocStamps`, value-free `MapStampNode` trees under `FLAG_HAS_MAP_META`, dormant `DocState` records for tombstones and incomplete `NOT NULL` Documents, `PeerCache` interning, and size-guarded zstd history framing.
- `reactor/mod.rs`, `reactor/dag.rs`, and `reactor/materialize.rs` implement the Pipelined Causal Reactor. They handle `ingest_blocks`, `materialize_step`, `flush_reactor`, startup `PendingPool` rehydration, automatic re-admission of quarantined post-horizon blocks once missing parents arrive, per-column and recursive `LoamMap` LWW materialization, `NOT NULL`-safe delete and revival, partial-root withholding, and the optional `std::thread` background WAL worker with 50-block and 25ms micro-batching.
- `mst_store.rs` stores base-16 MST nodes in normal SQLite tables with a 512-node LRU cache, pinned right-spine ancestors, and linear startup verification and rebuild.
- `query.rs` and `sql.rs` provide the typed and raw `Query` builder, a re-entrant `PRAGMA query_only = ON` guard, and defense-in-depth SQL protection combining a single-pass SQL tokenizer, a per-statement SQLite `authorizer` allowlist, and statement savepoint rollback to block mutations to `_loam_*` columns, internal tables, DDL/connection-state SQL, `OR ROLLBACK`/`OR FAIL`, and transaction-control statements.

#### Operations to storage mapping

| Operation | Hook capture | Tables and views touched |
| :--- | :--- | :--- |
| `register::<T>()` and `register_collection()` | Off | `<collection>`, indexes, `<collection>_meta`, and `_loam_collections`. |
| Replicated writes: `create`, `put`, `update`, `patch`, `delete`, `sql_exec` | On via `preupdate_hook` | `<collection>` inline `_loam_*` columns, `_loam_peers`, `_loam_dormant_state` on delete or revive, `_loam_history_log`, `_mst_nodes`, and `_loam_meta`. |
| Local-only writes where `replicated` is `false` | Ignored | `<collection>` only, with no `_loam_*` columns and no EventBlock. |
| `get`, `query`, `query_raw`, `sql_query`, and `sql_query_one` | Off with `query_only = ON` | `<collection>` and `<collection>_meta`. |
| `meta(&id)` | Off | `<collection>` joined with `_loam_peers`, or `_loam_dormant_state` when the Document is dormant. |
| `sync_root_hash`, `mst_range`, and `rebuild_mst` | Off | `_loam_meta` (`mst_meta`) and `_mst_nodes`, plus `_loam_history_log` during rebuild. |
| `db.sync().frontier()`, `export_since`, `export_cids` | Off | `_loam_meta` (`materialized_frontier`) and `_loam_history_log` ordered by `(hlc_ts, cid)`. |
| `db.sync().load_blocks` | Off | `_loam_peers`, `_loam_history_log`, `_mst_nodes`, `<collection>`, `_loam_dormant_state`, and `_loam_meta` via the causal reactor. |
| `db.sync().initiate()`, `responder()`, `step()` | Off | `_loam_meta` (`mst_meta`), `_mst_nodes`, `_loam_history_log`, and full causal reactor materialization per chunk (enforcing phase order, round/request limits, and optional `max_clock_drift_ms`). |
| `ingest_blocks` | Off | `_loam_peers`, `_loam_history_log` with `is_materialized = 0`, `_mst_nodes`, and `_loam_meta`. |
| `materialize_step`, `flush_reactor`, and background WAL worker | Off | `<collection>` inline `_loam_*` and domain columns, `_loam_peers`, `_loam_dormant_state`, `_loam_history_log` with `is_materialized = 1`, and `_loam_meta`. |

## 4. Data stores

### 4.1. Embedded SQLite database

Each replica stores all durable state in an embedded SQLite 3 database bundled through `rusqlite`. File-backed databases run in WAL mode with `busy_timeout = 5000`, `synchronous` defaulting to `NORMAL`, `wal_autocheckpoint` defaulting to 4000 pages, and optional bounded remote clock drift (`max_clock_drift_ms`) through `LoamConfig`. Tests and ephemeral replicas can also open in-memory databases.

The database contains eight table and view structures:

- `<collection>` is a `STRICT` Present Table. Column 0 is `_id TEXT PRIMARY KEY NOT NULL CHECK(length("_id") > 0)`. Replicated Collections place `_loam_hlc`, `_loam_peer`, `_loam_flags`, and `_loam_deltas` at columns 1 through 4, followed by declared domain fields starting at column 5. `LoamMap` fields store canonical binary `BLOB`s. Local-only Collections omit the four `_loam_*` columns. During `apply_horizon`, stability projection scans all uncommitted (`(_loam_flags & 1) = 0`) delta rows and uncommitted dormant rows (`is_stable = 0`) so hot documents flatten pre-horizon tombstones cleanly; `export_snapshot` rejects unmaterialized blocks at or below `horizon_hlc`.
- `<collection>_meta` is a SQL view created for replicated Collections. It joins `<collection>` with `_loam_peers` to expose `_id`, `updated_hlc`, `updated_by`, and `is_stable` without SQLite user-defined functions.
- `_loam_peers` is a `STRICT` table that maps each 32-byte `node_id` to an integer `peer_id`.
- `_loam_dormant_state` is a `STRICT, WITHOUT ROWID` table keyed by `(collection_id, doc_id)`. It holds full `DocState` blobs only for tombstoned Documents and incomplete `NOT NULL` Documents. Live Documents have no rows in this table.
- `_loam_history_log` is a `STRICT` table keyed by 32-byte `cid`. It stores `parents_blob`, size-guarded `ops_blob` tagged with `0x00` for raw bytes or `0x01` for zstd, 10-byte `hlc_ts`, interned `peer_id`, `is_stable`, and `is_materialized`. It defines a covering index on `(hlc_ts, cid)` and a partial index on `hlc_ts` where `is_materialized = 0`.
- `_loam_collections` is a `STRICT` table that assigns a stable integer `collection_id` and stores the serialized `CollectionSchema` for each Collection.
- `_loam_meta` is a `STRICT` key-value table that stores `storage_format_version`, `materialized_frontier`, and packed `mst_meta` (`root_id`, `root_hash`, `entry_count`, `next_id`, and `max_hlc`).
- `_mst_nodes` is a normal SQLite table keyed by `id`. Each row stores `level`, `hash`, and packed base-16 node `data` kept under 4096 bytes.

### 4.2. In-memory runtime caches

`LoamDb` keeps four process-local caches to avoid extra SQLite reads on the write path. After any transaction rollback, `LoamDb` reloads persistent-state caches from SQLite.

- `HookState` holds staged per-statement mutations, per-Document baselines, pre-transaction inline stamps, and savepoint undo frames.
- `DocMetaStore` caches interned peers in `PeerCache`, precomputed per-Collection SQL and field-index metadata, and the `has_dormant` flag.
- `MstStore` maintains a 512-node LRU cache of MST pages and pins right-spine ancestors in memory.
- Each SQLite connection caches up to 128 prepared statements through `rusqlite`.
