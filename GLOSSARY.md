# Loam

Loam is a local-first, causal-consistent key-value CRDT database and document engine that reconciles peer-to-peer history via deterministic search trees and projects **Collection**s of **Document**s into native SQL **Present Table**s.

## Language

### Documents and Relational Projection

**Document**:
A key-addressed, typed CRDT entity within a **Collection** whose fields merge independently across replicas and project into a **Present Table** for relational queries.
_Avoid_: Model, row struct, schemaless JSON blob

**Collection**:
A named namespace of **Document**s sharing a field schema, secondary indexes, an optional immutable **Scope** field, and a corresponding SQL **Present Table**, configured as replicated by default or marked local-only (`replicated = false`) to persist on the local replica without emitting **EventBlock**s.
_Avoid_: Bucket, user table

**Scope**:
An immutable, plaintext routing partition value carried by a designated non-null text field on a **Document** in a scoped **Collection**, enabling partial synchronization and per-**Scope** encryption keys.
_Avoid_: Shard key, bucket ID, owner ID, tenant column

**Present Table**:
The relational SQL table projecting the current winning field values of live **Document**s in a **Collection** for native SQL queries, joins, and B-tree indexing, free of secondary uniqueness or foreign-key constraints that could abort concurrent merges.
_Avoid_: View, CRDT table

### Causal History and Replication

**EventBlock**:
An immutable, content-addressed causal unit split into plaintext metadata (causal links, touched **Document**, **Scope**, and field metadata, and salted payload commitments) and per-**Document** payloads produced by a single atomic transaction under a key-independent Merkle-rooted identifier, linked to the **Materialized Frontier** observed when it was created.
_Avoid_: Single-field event, op log entry, commit

**Materialized Frontier**:
The set of maximal **EventBlock** identifiers whose causal histories have already been applied to **Present Table**s on a replica, serving as the causal parents for new local transactions.
_Avoid_: Unverified DAG tips, vector clock, head set

**Tentative Event**:
An **EventBlock** created locally or exchanged peer-to-peer whose timestamp lies above the **Stability Horizon** (`hlc_ts > horizon_hlc`), meaning it has not yet been stabilized by **Authority** horizon consensus.
_Avoid_: Uncommitted write, optimistic op, draft block

**Causally Stable Event**:
An **EventBlock** whose timestamp lies at or below the **Authority**'s **Stability Horizon** (`hlc_ts <= horizon_hlc`), guaranteeing all active replicas have observed it and making it eligible for local horizon compaction.
_Avoid_: Finalized op, confirmed block

**MST**:
A deterministic, history-independent search tree over uncompacted **EventBlock** keys ordered by logical timestamp, used for full-sync peer-to-peer reconciliation and omitted in partial **SyncMode**.
_Avoid_: State tree, B-tree, event store

**SyncMode**:
A replica's synchronization topology—`Full` (retains all replicated **Collection**s and an **MST** for peer-to-peer or **Authority** sync) or `Partial` (requires an **Authority**, omits the **MST**, and syncs only a **SyncFilter**).
_Avoid_: Light mode, thin client, sparse mode

**SyncFilter**:
A replica's replication subscription selecting either all replicated **Collection**s or a subset of replicated **Collection**s and optional **Scope** sets.
_Avoid_: Shape query, SQL filter, WHERE clause

**Causal Sequence**:
A monotonic sequence number assigned by the **Authority** strictly after all causal parents of an **EventBlock** are present, preserving causal ordering across partial pulls.
_Avoid_: Arrival sequence, relay offset, LSN

**Projected Parents**:
The delivery-envelope ancestor identifiers computed by the **Authority** for a partial pull by bridging skipped out-of-scope events to the nearest in-scope ancestors or **Compacted Boundary Anchor**s without altering the immutable **EventBlock**.
_Avoid_: Rewritten parents, synthetic edges, virtual ancestors

### Stability and Compaction

**Authority**:
An optional, transport-agnostic service acting as a metadata-aware causal router, **Blind CRDT Metadata Engine**, **Stability Horizon** consensus coordinator, and linearizable CAS app KV store without impeding offline peer-to-peer full sync.
_Avoid_: Master node, primary server, coordinator

**Blind CRDT Metadata Engine**:
The **Authority** subsystem that tracks plaintext per-**Document** LWW stamps, tombstones, and keyed map-path digests without decrypting payload values, enabling automatic horizon compaction and **Causal-Cut Bootstrap**.
_Avoid_: Server database, plaintext mirror, master state

**PayloadCipher**:
An application-supplied cryptographic trait seam that transforms per-**Document** payloads with metadata-bound Associated Data and produces opaque map-path digests before **Authority** transit.
_Avoid_: Transport TLS, disk encryption

**Stability Horizon**:
The logical-time cutoff (`horizon_hlc`) agreed through the **Authority**'s two-stage consensus barrier at or below which no new **Tentative Event** can be admitted, enabling safe local compaction of historical events and tombstones.
_Avoid_: Watermark, GC threshold, checkpoint timestamp

**Causal-Cut Bootstrap**:
An **Authority**-assembled, paginated baseline at a consistent **Causal Sequence** delivering the minimal live encrypted **Document** chunks, surviving metadata watermarks, frontier, and **Compacted Boundary Anchor**s for a requested **SyncFilter**.
_Avoid_: SnapshotBlock, backup dump, database image

**Compacted Boundary Anchor**:
A pre-horizon **EventBlock** identifier retained across horizon compaction and **Causal-Cut Bootstrap** so surviving or post-bootstrap events can satisfy compacted causal parents.
_Avoid_: Ghost parent, dangling hash, stub event
