# Loam

Loam is a local-first, causal-consistent key-value CRDT database and document engine that reconciles peer-to-peer history via deterministic search trees and projects **Collection**s of **Document**s into native SQL **Present Table**s.

## Language

### Documents and Relational Projection

**Document**:
A key-addressed, typed CRDT entity within a **Collection** whose fields merge independently across replicas and project into a **Present Table** for relational queries.
_Avoid_: Model, row struct, schemaless JSON blob

**Collection**:
A named namespace of **Document**s sharing a field schema, secondary indexes, and a corresponding SQL **Present Table**, configured as replicated by default or marked local-only (`replicated = false`) to persist on the local replica without emitting **EventBlock**s.
_Avoid_: Bucket, user table

**Present Table**:
The relational SQL table projecting the current winning field values of live **Document**s in a **Collection** for native SQL queries, joins, and B-tree indexing, free of secondary uniqueness or foreign-key constraints that could abort concurrent merges.
_Avoid_: View, CRDT table

### Causal History and Replication

**EventBlock**:
An immutable, content-addressed causal unit recording all **Document** and field mutations produced by a single atomic transaction, linked to the **Materialized Frontier** observed when it was created.
_Avoid_: Single-field event, op log entry, commit

**Materialized Frontier**:
The set of maximal **EventBlock** identifiers whose causal histories have already been applied to **Present Table**s on a replica, serving as the causal parents for new local transactions.
_Avoid_: Unverified DAG tips, vector clock, head set

**Tentative Event**:
An **EventBlock** created locally or exchanged peer-to-peer that has not yet been ratified by an **Authority** **Admission Receipt**.
_Avoid_: Uncommitted write, optimistic op, draft block

**Causally Stable Event**:
An **EventBlock** ratified by an **Authority** **Admission Receipt** above the **Stability Horizon**, guaranteeing it will survive horizon compaction and become eligible for physical log removal once the **Stability Horizon** advances past its timestamp.
_Avoid_: Finalized op, confirmed block

**Admission Receipt**:
A cryptographic attestation signed by the **Authority** certifying that a batch of **Tentative Event**s passed the **Stability Horizon** fence and is now **Causally Stable**.
_Avoid_: Server ack, commit ticket

**Sync MST**:
A deterministic, history-independent search tree over uncompacted **EventBlock** keys ordered by logical timestamp, used to isolate missing events between peers in minimal round trips.
_Avoid_: State tree, B-tree, event store

### Stability and Compaction

**Authority**:
An optional admission and checkpointing service that ratifies **Tentative Event**s, advances the **Stability Horizon**, and publishes **SnapshotBlock**s without impeding offline peer-to-peer operation.
_Avoid_: Master node, primary server, coordinator

**Stability Horizon**:
The logical-time cutoff published by the **Authority** at or below which no new **Tentative Event** can be admitted, enabling safe physical removal of historical events and tombstones.
_Avoid_: Watermark, GC threshold, checkpoint timestamp

**SnapshotBlock**:
An immutable baseline published by the **Authority** at a **Stability Horizon**, capturing all live **Collection** state together with **Compacted Boundary Anchor**s for cold-starting or lagging replicas.
_Avoid_: Backup dump, database image

**Compacted Boundary Anchor**:
A pre-horizon **EventBlock** identifier preserved inside a **SnapshotBlock** because surviving post-horizon **Causally Stable Event**s still reference it directly as a causal parent.
_Avoid_: Ghost parent, dangling hash, stub event
