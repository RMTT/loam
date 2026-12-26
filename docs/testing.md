# Testing regulation

Every test in the workspace belongs to one of three tiers.

## 1. Unit tests

Place unit tests in inline `#[cfg(test)]` modules inside `crates/<crate>/src/`, and place compile-fail doctests on `#[collection]` in `crates/loam-macros/src/lib.rs`.

Write unit tests only for edge cases of critical internal invariants that external tests cannot isolate directly. Current examples include:

- The zero-`SELECT` live-write check in `loam-db`.
- Bounded zstd decompression-bomb caps and oversized wire-format length checks in `loam-core` and `loam-db`.
- `DocState` wire compatibility, bitpacking, and `Mst` cache or right-spine pinning invariants.

Leave normal module behavior and happy paths to module spec tests.

## 2. Module spec tests

Place module spec tests in each implementation crate's own `tests/` directory:

- `crates/loam-core/tests/` tests pure CRDT types, clocks, `EventBlock`, `LoamMap`, binary codecs, `PayloadCipher`/Merkle multiproofs, Authority v1 DTOs, and the MST.
- `crates/loam/tests/` also tests the example `AuthorityService` causal router endpoints, blind CRDT compaction/bootstrap, two-stage consensus barrier, consensus KV CAS, and Axum HTTP/OpenAPI server contract alongside the end-to-end integration tests.
- `crates/loam-db/tests/` tests transactions, schema evolution, queries and SQL guards, MST persistence, compact storage and WAL, `LoamMap` state, causal reactor, partial writes/reactor, compaction, and the Authority client (including bootstrap and filter lifecycle).

Write several focused tests per module to cover the main contract and primary error paths. Avoid duplicating cases across files or testing redundant micro-variants.

## 3. Global integration tests

Place global integration tests in `crates/loam/tests/`. Import only the public `loam` crate.

Keep this suite to a small set of end-to-end workflows that combine multiple modules as an application does. Examples include:

- A typed `#[collection]` application mixing replicated and local-only Collections, atomic transactions, typed and dynamic CRUD, queries and SQL joins, concurrent `LoamReader` snapshots, and disk reopen.
- Additive schema evolution across restarts, savepoint and rollback recovery, live WAL checkpoints, and vacuum compaction.
- Multi-replica replication with out-of-order EventBlock ingestion, concurrent scalar and `LoamMap` edits, causal reactor convergence, and matching MST sync roots.

Do not repeat module-level spec cases in `crates/loam/tests/`.

## Placement checklist

Before adding or editing a test, check four questions:

1. Does it verify an edge case of a critical internal invariant? Put it in an inline `#[cfg(test)]` module inside `crates/<crate>/src/`.
2. Does it verify a single module's contract or primary error paths? Put it in `crates/loam-core/tests/` or `crates/loam-db/tests/`.
3. Does it verify an end-to-end user workflow across multiple modules? Put it in `crates/loam/tests/` and import only `loam`.
4. Does another test at the right tier already cover the same behavior? Consolidate the tests instead of adding a duplicate.
