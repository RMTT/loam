# Loam Architecture

Loam is a local-first, causal-consistent key-value CRDT **Document** database built on Rust and SQLite. Applications declare typed **Collection**s with `#[collection(...)]`, operate on **Document**s directly via universal `Id<T = Fields>` addresses across `LoamDb`, `LoamTx`, and `LoamReader` (with optional sealed `Reader` / `Writer` traits for generic helpers), and query live state with native SQL over **Present Table**s.

For domain terminology, see [`GLOSSARY.md`](GLOSSARY.md). For design rationale, see [`docs/adr/`](docs/adr/).

---

## 1. Workspace Layout

| Crate | Responsibility | Key Modules |
| :--- | :--- | :--- |
| `loam` | Public façade re-exporting core types, DB runtime, `#[collection]`, and `rusqlite` | `crates/loam/src/lib.rs` |
| `loam-macros` | `#[collection(...)]` proc-macro generating `Document` impls and enforcing ADR 0002 rules at compile time | `crates/loam-macros/src/lib.rs` |
| `loam-core` | Pure CRDT & causal primitives (zero SQLite dependency): 32-byte `NodeId`, 10-byte big-endian `Hlc`, `LwwStamp`, `Cid`, `Id<T = Fields>`, `Fields`, `DocOp`, `EventBlock`, base-16 `Mst` & packed binary `MstNode` codec, deterministic binary codecs | `clock.rs`, `model.rs`, `mst.rs`, `codec.rs`, `error.rs` |
| `loam-db` | Embedded SQLite engine, `STRICT` Present Table DDL, C preupdate/rollback hooks, normal-table MST persistence & startup self-healing, compact inline CRDT stamps & dormant `DocState`, internal SQLite storage/zstd framing, key-addressed ops + optional `Reader`/`Writer` traits, fluent `Query` builder & Loam-owned SQL escape hatch (`sql_query` / `sql_query_one` / `sql_exec`), `db.tx` / savepoints, and concurrent WAL readers | `ops.rs`, `query.rs`, `sql.rs`, `engine.rs`, `storage.rs`, `tx.rs`, `reader.rs`, `hooks.rs`, `mst_store.rs`, `doc_state.rs`, `bitpack.rs`, `document.rs`, `schema.rs` |

---

## 2. End-to-End Operation Workflow

```mermaid
flowchart TD
    subgraph App["1. Loam Operation Primitives"]
        REG["db.register::&lt;T&gt;() / register_collection()"]
        WRITE["create / create_raw / put / update / patch / delete / sql_exec\nor db.tx(|tx| ...) -&gt; R"]
        READ["get(&amp;id) / query / query_raw / sql_query / sql_query_one"]
        META["meta(&amp;id) / SQL &lt;col&gt;_meta"]
        EXP["db.export_blocks()"]
    end

    subgraph SchemaPath["2. Schema Registration (capture_enabled = false)"]
        VAL["CollectionSchema::validate()"]
        DDL["Execute STRICT DDL + indexes\n+ CREATE VIEW &lt;col&gt;_meta"]
        REG --> VAL --> DDL
    end

    subgraph TxPath["3. Write Transaction (BEGIN IMMEDIATE; capture_enabled = true)"]
        TX_OPEN["LoamDb::tx()\nreset_tx() + TxAbortGuard"]
        TX_OPS["LoamTx key-addressed ops\ncreate / create_raw / put / update / patch / delete / sql_exec"]
        SP["tx.savepoint(|sp| ...)\nSAVEPOINT + snapshot HookState.docs"]
        RUN["LoamTx::run_statement()\n1. begin_stmt()\n2. conn.execute()\n3. Ok -&gt; commit_stmt() | Err -&gt; discard_stmt()"]

        WRITE --> TX_OPEN --> TX_OPS --> RUN
        TX_OPS -. nested .-> SP -.-> TX_OPS
    end

    subgraph Hooks["4. SQLite C Hooks (synchronous, same thread)"]
        PRE["sqlite3_preupdate_hook\nskip _*\nand replicated = false"]
        RB["sqlite3_rollback_hook\nreset_tx() + capture_enabled = false"]
        STMT["HookState.stmt_ops\n(per-statement staging)"]
        DOCS["HookState.docs\n(baseline vs. current per Id)"]

        PRE --> STMT
        RUN -- "Ok: commit_stmt()" --> DOCS
        RUN -- "Err: discard_stmt()" --> STMT
    end

    subgraph Seal["5. Coalesce &amp; Seal (same SQLite tx, capture_enabled = false)"]
        DISARM["disarm_capture() + keep_open()"]
        COAL["HookState::take_coalesced()\ndiff baseline vs. current -&gt; CoalescedTx"]
        EMPTY{"mutations.is_empty()?\n(no-op or local-only)"}
        SEAL["seal_local_mutations()\n1. hlc.tick()\n2. EventBlock::new(frontier, mutations, hlc, node_id)\n3. Inline _loam_* update / _loam_dormant_state"]
        COMMIT["SQLite COMMIT;\nupdate self.frontier"]
        ABORT["ROLLBACK;\n(TxAbortGuard / error / panic)"]

        TX_OPEN -- "f(&amp;tx) Ok" --> DISARM --> COAL --> EMPTY
        DOCS --> COAL
        EMPTY -- "Yes" --> COMMIT
        EMPTY -- "No" --> SEAL --> COMMIT
        TX_OPEN -- "Err / panic" --> ABORT -. triggers .-> RB
        SEAL -- "Err" --> ABORT
    end

    subgraph SQLite["6. SQLite Tables &amp; Views"]
        PT[("&lt;collection&gt;\nPresent Table (STRICT)\n_id + _loam_* (replicated) + domain fields")]
        COL_TBL[("_loam_collections\ncollection_id, collection, schema_blob")]
        PEERS[("_loam_peers\npeer_id, node_id (32B)")]
        DORMANT[("_loam_dormant_state\nWITHOUT ROWID\ntombstones &amp; incomplete NOT NULL docs")]
        VIEW[("&lt;collection&gt;_meta VIEW\n&lt;collection&gt; JOIN _loam_peers")]
        HLOG[("_loam_history_log\ncid, parents_blob, zstd ops_blob,\nhlc_ts (10B), peer_id")]
        MST_NODES[("_mst_nodes\nnode_id, level, hash, packed data")]
        MST_META[("_mst_meta\nroot_id, root_hash, entry_count,\nmax_hlc, next_node_id")]
        LMETA[("_loam_meta\nstorage_format_version,\nmaterialized_frontier")]

        PT --> VIEW
        PEERS --> VIEW
    end

    DDL --> PT
    DDL --> COL_TBL
    DDL -. updates Arc schemas .-> PRE
    RUN -- "INSERT / UPDATE / DELETE" --> PT
    PT -- "fires before row write" --> PRE

    SEAL -- "update inline _loam_* (0 SELECTs)" --> PT
    SEAL -- "upsert deleted / delete revived" --> DORMANT
    SEAL -- "intern NodeId" --> PEERS
    SEAL -- "insert EventBlock (zstd ops_blob)" --> HLOG
    SEAL -- "flush dirty base-16 pages" --> MST_NODES
    SEAL -- "update MST header" --> MST_META
    SEAL -- "save [block.cid]" --> LMETA

    READ -- "Doc&lt;T&gt; { id, data }" --> PT
    META -- "DocMetaSummary (live or dormant)" --> PT
    META -. fallback .-> DORMANT
    META -. raw SQL .-> VIEW
    EXP -- "Vec&lt;EventBlock&gt;" --> HLOG
```

---

## 3. SQLite Storage Layout

File-backed databases run in WAL mode (`journal_mode = WAL`, configurable `synchronous` defaulting to `NORMAL`, configurable `wal_autocheckpoint` defaulting to `4000` pages via `LoamConfig`, `busy_timeout = 5000`).

| Table / View | Scope | Schema & Purpose |
| :--- | :--- | :--- |
| `<collection>` | User Present Table (`STRICT`) | Column `0` is `_id TEXT PRIMARY KEY NOT NULL` (`DOC_ID_COLUMN`). Replicated **Collection**s inline four compact Loam-managed CRDT metadata columns at indices `1..=4` (`_loam_hlc`, `_loam_peer`, `_loam_flags`, `_loam_deltas`) followed by declared domain fields (`5..`) and non-unique B-tree indexes; `replicated = false` collections omit `_loam_*` (domain fields at `1..`). Secondary `UNIQUE`, `FOREIGN KEY`, `_id`, and `_loam_*` domain fields are forbidden (ADR 0002 & ADR 0006). |
| `<collection>_meta` | SQL View (replicated only) | Projects `(_id, _loam_hlc AS updated_hlc, p.node_id AS updated_by, (_loam_flags & 1) AS is_stable)` directly from `<collection>` joined to `_loam_peers` (zero UDFs, $O(\log n)$ PK lookup on `WHERE _id = ?`). |
| `_loam_peers` | Internal peer intern table (`STRICT`) | Keyed by `peer_id INTEGER PRIMARY KEY` with `node_id BLOB NOT NULL UNIQUE` (32B). Cached in memory on `LoamDb` with rollback-safe reload. |
| `_loam_dormant_state` | Internal dormant CRDT table (`STRICT, WITHOUT ROWID`) | Keyed by `(collection_id, doc_id)`. Stores retained `DocState` blobs and summary stamps exclusively for tombstoned or incomplete `NOT NULL` **Document**s (zero rows/bytes for live rows). |
| `_loam_history_log` | Internal event log (`STRICT`) | Keyed by 32-byte SHA-256 `cid`. Stores `parents_blob`, size-guarded tagged `ops_blob` (`0x00` raw / `0x01` zstd), 10-byte big-endian `hlc_ts`, interned `peer_id`, `is_stable`, and `is_materialized`. Indexed on `(hlc_ts, cid)` for covering scans and a partial `idx_loam_history_pending(hlc_ts) WHERE is_materialized = 0`. |
| `_loam_collections` | Internal catalog (`STRICT`) | Assigns stable integer `collection_id INTEGER PRIMARY KEY` alongside unique `collection` name and serialized `CollectionSchema` (`schema_blob`), preserved across additive schema upgrades. |
| `_loam_meta` | Internal KV metadata (`STRICT`) | Stores replica metadata including `storage_format_version` (fail-fast legacy format guard) and `'materialized_frontier'`. |
| `_mst_nodes` | Internal MST table | Normal SQLite table keyed by `node_id`. Stores `(level, hash, data)` where `data` packs `entry_count`, `flags`, `subtree_count`, 42-byte keys, and `0`-sentinel / `(node_id, hash, subtree_count)` child descriptors under 4096 bytes per node, backed in `LoamDb` by a 512-node LRU cache and pinned right-spine ancestors. |
| `_mst_meta` | Internal MST metadata | Normal single-row (`id = 1`) table holding `(root_id, root_hash, entry_count, max_hlc, next_node_id)`. Flushed atomically alongside `_loam_history_log` inside `LoamDb` write transactions and verified against `_loam_history_log` on `LoamDb::open` to auto-heal any drift via $O(n)$ right-spine reconstruction. |

---

## 4. Write Pipeline, Hooks, and Atomicity

All application writes (`create`, `create_raw`, `put`, `update`, `patch`, `delete`, and `db.tx`) execute through a single SQLite write transaction so **Present Table mutations and internal CRDT table updates always commit or roll back atomically in one WAL frame**:

1. **Hook registration (`install_hooks`)**: On `LoamDb::open`, SQLite's C `sqlite3_preupdate_hook` and `sqlite3_rollback_hook` are bound to a shared `Arc<Mutex<HookState>>` (`Arc<Mutex<_>>` satisfies `rusqlite`'s `Send + 'static` closure bound; guards are always dropped before calling into SQLite to prevent self-deadlock).
2. **Per-statement staging (`LoamTx::run_statement`)**:
   - Calls `hook_state.begin_stmt()`, runs the SQL statement against SQLite, and synchronously captures row diffs into `stmt_ops` via `preupdate_hook` (skipping internal tables and `replicated = false` collections).
   - If SQLite returns `Ok`, `commit_stmt()` folds `stmt_ops` into `HookState.docs`. If SQLite returns `Err` (e.g., constraint violation mid-statement), `discard_stmt()` drops `stmt_ops` so SQLite's statement-journal rollback never leaves phantom mutations in memory.
3. **Intra-transaction coalescing (`HookState::take_coalesced`)**:
   - Tracks `Inserted`, `UpdatedInPlace` (only columns that actually changed), or `Full` (pre-delete baseline + optional re-insert) per `Id` (`(collection, _id)`).
   - Repeated updates to one document preserve the starting `baseline` and emit only fields whose final value differs from `baseline` (no-op `put`s emit nothing).
   - Insert-then-delete within the same transaction cancels to zero net effect.
   - Changing `_id` via SQL `UPDATE` decomposes into `DeleteDoc(old_id)` + `Upsert(new_id)` (and elides to zero net effect if renamed back to the original `_id` unmodified).
4. **Three-layer rollback protection**:
   - **Statement failure**: `run_statement` discards `stmt_ops`.
   - **Nested `LoamTx::savepoint`**: `SavepointGuard` runs `SAVEPOINT` and records an $O(\Delta)$ per-savepoint undo frame on `HookState`, restoring both SQLite and `HookState` on `Err` or panic (raw `BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE` SQL in `sql_exec` is rejected).
   - **Outer transaction error or panic**: `TxAbortGuard::drop` and `rollback_hook` disarm capture, clear `HookState`, and run `ROLLBACK;`.
5. **Sealing (`seal_local_mutations`)**:
   - After the user closure returns `Ok`, `disarm_capture()` turns `capture_enabled = false` and `keep_open()` keeps the SQLite transaction open.
   - If `mutations` is empty (no-op or local-only `replicated = false` writes), SQLite commits immediately without emitting an `EventBlock`.
   - Otherwise, `seal_local_mutations` ticks `self.hlc`, constructs one `EventBlock` anchored to `self.frontier`, updates inline `_loam_*` columns on affected **Present Table** rows (using pre-tx stamps captured by `preupdate_hook` with zero live-row `SELECT`s) and `_loam_dormant_state` on deletes/revivals, inserts into `_loam_history_log` with interned `peer_id` and size-guarded zstd `ops_blob`, flushes dirty base-16 **MST** nodes into `_mst_nodes` and `_mst_meta`, saves `[block.cid]` to `_loam_meta`, and commits SQLite—updating `self.frontier` in memory only after `COMMIT;` succeeds (and reloading in-memory `Mst`, peer cache, and `has_dormant` on any rollback).

---

## 5. Identity, Clocks, and CRDT Merge Rules

- **`NodeId` (`[u8; 32]`)**: 32-byte replica identity sized to hold an Ed25519 public key directly; breaks ties deterministically in `LwwStamp`.
- **`Hlc { physical_ms: u64, counter: u16 }`**: Encodes as a 10-byte big-endian `BLOB` (`physical_ms || counter`) whose unsigned byte order matches `(physical_ms, counter)` identically in SQLite `MAX()`, `ORDER BY`, indexes, and future MST keys.
- **`EventBlock`**: Content-addressed by SHA-256 `Cid` over `(sorted parents, canonical mutations, 10-byte Hlc, 32-byte NodeId)`. Lifecycle flags (`is_stable`, `is_materialized`) are excluded from the CID preimage (ADR 0001).
- **Inline `DocStamps` & Dormant `DocState`**:
  - Live **Document**s store no duplicate domain values: `_loam_hlc`, `_loam_peer`, `_loam_flags` (`(base_field_count << 1) | is_stable`), and nullable stamp-grouped `_loam_deltas` (`NULL` on fresh/whole writes; columns `>= base_field_count` added later remain unstamped `None`; optional `unstamped` mask and revived-tombstone watermark supported).
  - Off-table tombstoned and incomplete `NOT NULL` **Document**s retain full `DocState` (`FieldWinner { stamp, value, is_stable }` + `TombstoneWinner { stamp, is_stable }`) in `_loam_dormant_state`, preserving deterministic revival and `is_stable` semantics.

---

## 6. Primitives → Tables Reference

| Primitive | Hook Capture | Tables / Views Touched |
| :--- | :--- | :--- |
| `register::<T>()` / `register_collection()` | Off | Creates `<col>`, indexes, `<col>_meta` (or applies additive `ALTER TABLE ADD COLUMN` / `CREATE INDEX`); upserts `_loam_collections` |
| `create` / `create_raw` / `put` / `update` / `patch` / `delete` / `sql_exec` (replicated) | On (`preupdate_hook`) | `<col>` (inline `_loam_*`), `_loam_peers`, `_loam_dormant_state` (delete/revive only), `_loam_history_log`, `_mst_nodes`, `_mst_meta`, `_loam_meta` (atomic single tx) |
| Same writes on `replicated = false` | Ignored | `<col>` only (no `_loam_*` columns, no `EventBlock` emitted) |
| `db.tx(...)` / `tx.savepoint(...)` | On / Snapshotted | Returns `R` directly; rolls back SQLite + `HookState.docs` on `Err`/panic (reloads `Mst`, peer cache, and `has_dormant` on rollback) |
| `get(&id)` / `query::<T>()` / `query_raw(name)` | Read-only (`query_only = ON`) | Reads explicit domain columns from `<col>` → returns `Doc<T>` / `Vec<Doc<T>>` / `usize` (or dynamic `Doc` = `Doc<Fields>`) |
| `sql_query` / `sql_query_one` | Read-only (`query_only = ON`) | Cross-collection `JOIN`s, aggregations, and `<col>_meta` views on `LoamDb`, `LoamTx`, and `LoamReader` |
| `meta(&id)` | Read-only | Reads `<col>` ⋈ `_loam_peers` (`is_live = true`), falling back to `_loam_dormant_state` (`is_live = false`) → returns `DocMetaSummary` |
| `sync_root_hash` / `mst_range` / `rebuild_mst` | Read-only / Rebuild | Reads `_mst_meta` & `_mst_nodes` (on `LoamDb` and `LoamReader`) or rebuilds in $O(n)$ from `_loam_history_log` |
| `export_blocks` | Read-only | Reads `_loam_history_log` ordered by `(hlc_ts, cid)` |
| `wal_checkpoint` / `vacuum` | Off | Checkpoints WAL frames (`PASSIVE`/`FULL`/`RESTART`/`TRUNCATE`) or compacts free pages via `VACUUM` on open `LoamDb` |
| `open_reader` (`LoamReader`) | Read-only (`query_only = ON`) | Concurrent WAL snapshot reads (`get`, `meta`, `query`, `query_raw`, `sql_query`, `sql_query_one`, `mst_range`, `sync_root_hash`) without exposing `rusqlite::Connection` |

---

## 7. Architecture Decision Records

- [ADR 0001 — Transaction-Scoped Immutable EventBlocks](docs/adr/0001-transaction-scoped-immutable-event-blocks.md)
- [ADR 0002 — Per-Field LWW Metadata and Constraint-Free Present Tables](docs/adr/0002-per-column-lww-shadow-state-and-constraint-free-present-tables.md)
- [ADR 0003 — Snapshot Boundary Anchors and Single Active Delta MST](docs/adr/0003-snapshot-boundary-anchors-and-single-delta-mst.md)
- [ADR 0004 — Typed CRDT Documents in Collections Projected to SQL Present Tables](docs/adr/0004-typed-crdt-documents-projected-to-present-tables.md)
- [ADR 0005 — Key-Addressed Id<T = Fields> Primitives, Fields Builder, and Direct db.tx](docs/adr/0005-key-addressed-id-primitives-fields-and-direct-tx.md)
- [ADR 0006 — Inline CRDT Metadata on Present Tables and Compressed History Log](docs/adr/0006-inline-present-table-crdt-metadata-and-compressed-history.md)
