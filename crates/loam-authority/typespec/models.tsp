namespace LoamAuthority;

/** 32-byte SHA-256 EventBlock or checkpoint identifier in lowercase hex. */
@pattern("^[0-9a-f]{64}$")
scalar Cid extends string;

/** 32-byte replica identifier in lowercase hex. */
@pattern("^[0-9a-f]{64}$")
scalar NodeId extends string;

/** 32-byte SHA-256 digest in lowercase hex. */
@pattern("^[0-9a-f]{64}$")
scalar Sha256Hex extends string;

/** 16-byte nonce or keyed map-path digest in lowercase hex. */
@pattern("^[0-9a-f]{32}$")
scalar Hash16Hex extends string;

/** 10-byte big-endian Hybrid Logical Clock (`u64 physical_ms || u16 counter`) in lowercase hex. */
@pattern("^[0-9a-f]{20}$")
scalar Hlc extends string;

/** Standard padded RFC 4648 base64 bytes. */
@encode("base64")
scalar Base64Bytes extends bytes;

/** Last-Write-Wins causal stamp `(hlc_ts, node_id)`. */
model LwwStamp {
  hlc_ts: Hlc;
  node_id: NodeId;
}

/** Subscription rule targeting one replicated Collection and an optional set of immutable Scopes. */
model CollectionFilter {
  @minLength(1)
  collection: string;

  /** `null` or omitted subscribes to the whole Collection; an empty array matches zero Documents. */
  scopes?: string[] | null;
}

/** Full replication subscription filter variant. */
model SyncFilterFull {
  type: "full";
}

/** Partial replication subscription filter variant. */
model SyncFilterPartial {
  type: "partial";
  collections: CollectionFilter[];
}

/** Internally-tagged subscription filter selecting Full or Partial replication. */
@discriminated(#{ envelope: "none", discriminatorPropertyName: "type" })
union SyncFilter {
  full: SyncFilterFull,
  partial: SyncFilterPartial,
}

/** Mutation kind for an opaque 16-byte keyed `LoamMap` delta path digest. */
enum MapKeyOpKind {
  set_scalar,
  set_map,
  remove,
}

/** Plaintext keyed-hash metadata for a single mutated key path inside a `LoamMap` delta. */
model MapKeyOpMeta {
  key_hash: Hash16Hex;
  parent_hashes: Hash16Hex[];
  kind: MapKeyOpKind;
}

/** Scalar field metadata variant. */
model FieldOpMetaScalar {
  type: "scalar";

  @minLength(1)
  name: string;
}

/** Full `LoamMap` replacement metadata variant (zero per-key metadata exposed). */
model FieldOpMetaMapFull {
  type: "map_full";

  @minLength(1)
  name: string;
}

/** Incremental `LoamMap` delta metadata variant. */
model FieldOpMetaMapDelta {
  type: "map_delta";

  @minLength(1)
  name: string;

  ensure_map: boolean;
  ops: MapKeyOpMeta[];
}

/** Internally-tagged field-level metadata carried inside `DocOpMeta`. */
@discriminated(#{ envelope: "none", discriminatorPropertyName: "type" })
union FieldOpMeta {
  `scalar`: FieldOpMetaScalar,
  map_full: FieldOpMetaMapFull,
  map_delta: FieldOpMetaMapDelta,
}

/** Full Document deletion tombstone operation variant. */
model DocOpKindMetaDeleteDoc {
  type: "delete_doc";
}

/** Field upsert operation variant. */
model DocOpKindMetaUpsert {
  type: "upsert";
  fields: FieldOpMeta[];
}

/** Field patch operation variant. */
model DocOpKindMetaPatch {
  type: "patch";
  fields: FieldOpMeta[];
}

/** Internally-tagged document operation summary carried inside `DocOpMeta`. */
@discriminated(#{ envelope: "none", discriminatorPropertyName: "type" })
union DocOpKindMeta {
  delete_doc: DocOpKindMetaDeleteDoc,
  upsert: DocOpKindMetaUpsert,
  patch: DocOpKindMetaPatch,
}

/** Plaintext per-Document metadata shared with the Authority and hashed into `docs_merkle_root`. */
model DocOpMeta {
  @minLength(1)
  collection: string;

  @minLength(1)
  doc_id: string;

  @minLength(1)
  scope?: string | null;

  op_kind: DocOpKindMeta;
  payload_commitment: Sha256Hex;
}

/** Plaintext causal, routing, and per-Document metadata header of an EventBlock. */
model EventBlockMeta {
  cid: Cid;
  hlc_ts: Hlc;
  node_id: NodeId;
  parents: Cid[];
  doc_count: uint32;
  docs: DocOpMeta[];
}

/** Compact `O(log m)` Merkle multiproof for sliced multi-document EventBlocks. */
model DocsMerkleProof {
  leaf_indices: uint32[];
  sibling_hashes: Sha256Hex[];
}

/** Two-stage Stability Horizon state agreed by Authority consensus (`_loam/horizon`). */
model HorizonState {
  horizon_hlc: Hlc;
  sealed_hlc: Hlc;
  sealed_seq: uint64;
  horizon_frontier: Cid[];
}

/** Consensus record stored in `_loam_authority` (system records and CAS app KV). */
model AuthorityRecord {
  @minLength(1)
  key: string;

  version: uint64;
  deleted: boolean;

  /** Validated UTF-8 JSON document string when `deleted` is `false`; `null` when `deleted` is `true`. */
  value: string | null;
}

/** Response body for `GET /v1/authority/status`. */
model AuthorityStatusResponse {
  @example(1)
  protocol_version: uint32;

  @minLength(1)
  authority_id: string;

  horizon: HorizonState;
  latest_causal_seq: uint64;
  max_pruned_seq: uint64;
  kv_revision: uint64;
  max_clock_skew_ms: uint64 | null;
}

/** Encrypted unsliced EventBlock envelope pushed to `POST /v1/authority/relay/blocks`. */
model EncryptedRelayBlock {
  meta: EventBlockMeta;
  block_nonce: Hash16Hex;
  ciphertexts: Base64Bytes[];
}

/** Request body for `POST /v1/authority/relay/blocks`. */
model RelayPushRequest {
  node_id: NodeId;

  @minItems(1)
  blocks: EncryptedRelayBlock[];
}

/** Response body for `POST /v1/authority/relay/blocks`. */
model RelayPushResponse {
  accepted_count: uint64;
  duplicate_count: uint64;
  staged_count: uint64;
  latest_causal_seq: uint64;
  horizon_hlc: Hlc;
}

/** Request body for `POST /v1/authority/relay/pull`. */
model RelayPullRequest {
  after_seq: uint64;

  @minValue(1)
  @maxValue(1024)
  limit: uint32;

  filter: SyncFilter;
}

/** Filtered, optionally sliced EventBlock returned by `POST /v1/authority/relay/pull`. */
model SlicedRelayBlock {
  @minValue(1)
  causal_seq: uint64;

  meta: EventBlockMeta;
  block_nonce: Hash16Hex;
  ciphertexts: Base64Bytes[];
  merkle_proof?: DocsMerkleProof | null;
  projected_parents: Cid[];
  compacted_anchors: Cid[];
}

/** Response body for `POST /v1/authority/relay/pull`. */
model RelayPullResponse {
  blocks: SlicedRelayBlock[];
  next_seq: uint64;
  latest_causal_seq: uint64;
  max_pruned_seq: uint64;
  has_more: boolean;
}

/** Pagination cursor for Causal-Cut Bootstrap responses. */
model BootstrapCursor {
  after_collection: string;
  after_doc_id: string;
}

/** Request body for `POST /v1/authority/bootstrap`. */
model BootstrapRequest {
  filter: SyncFilter;
  cut_seq?: uint64 | null;
  cursor?: BootstrapCursor | null;

  @minValue(1)
  @maxValue(1024)
  limit: uint32;
}

/** Live encrypted Document chunk streamed during Causal-Cut Bootstrap. */
model BootstrapDocChunk {
  cid: Cid;
  hlc_ts: Hlc;
  node_id: NodeId;
  block_nonce: Hash16Hex;
  doc_index: uint32;

  /** `1` (`DOMAIN_TAG_DOC`) or `2` (`DOMAIN_TAG_CHECKPOINT`). */
  domain_tag: uint32;

  doc_meta: DocOpMeta;
  ciphertext: Base64Bytes;
}

/** Surviving per-Document metadata watermark streamed during Causal-Cut Bootstrap. */
model BootstrapDocMeta {
  @minLength(1)
  collection: string;

  @minLength(1)
  doc_id: string;

  @minLength(1)
  scope?: string | null;

  tombstone?: LwwStamp | null;
}

/** Response body for `POST /v1/authority/bootstrap`. */
model BootstrapResponse {
  cut_seq: uint64;
  cut_hlc: Hlc;
  horizon_hlc: Hlc;
  horizon_frontier: Cid[];
  frontier: Cid[];
  boundary_anchors: Cid[];
  chunks: BootstrapDocChunk[];
  docs: BootstrapDocMeta[];
  next_cursor?: BootstrapCursor | null;
}

/** Request body for `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`. */
model CompactedDocCheckpointRequest {
  checkpoint_cid: Cid;
  horizon_hlc: Hlc;
  node_id: NodeId;
  expected_chunk_set_hash: Sha256Hex;
  block_nonce: Hash16Hex;
  doc_meta: DocOpMeta;
  ciphertext: Base64Bytes;
}

/** Response body for `PUT /v1/authority/relay/checkpoints/{horizon_hlc}`. */
model CompactedDocCheckpointResponse {
  replaced_chunks: uint64;
}

/** Response body for `GET /v1/authority/relay/checkpoints/{horizon_hlc}/hash`. */
model ChunkSetHashResponse {
  expected_chunk_set_hash?: Sha256Hex | null;
}

/** Request body for `PUT /v1/authority/consensus/nodes/{node_id}`. */
model JoinNodeRequest {
  @example(1)
  protocol_version: uint32;

  horizon_hlc: Hlc;
  pushed_hlc: Hlc;
  pulled_seq: uint64;
}

/** Response body for `PUT /v1/authority/consensus/nodes/{node_id}`. */
model JoinNodeResponse {
  @minLength(1)
  authority_id: string;

  node_id: NodeId;
  horizon: HorizonState;
  kv_revision: uint64;
  latest_causal_seq: uint64;
  max_pruned_seq: uint64;
}

/** Request body for `POST /v1/authority/consensus/ack`. */
model ConsensusAckRequest {
  node_id: NodeId;
  pushed_hlc: Hlc;
  pulled_seq: uint64;
}

/** Response body for `POST /v1/authority/consensus/ack`. */
model ConsensusAckResponse {
  horizon: HorizonState;
  kv_revision: uint64;
}

/** Response body for `GET /v1/authority/consensus/kv`. */
model ConsensusKvListResponse {
  kv_revision: uint64;
  records: AuthorityRecord[];
}

/** Request body for `PUT /v1/authority/consensus/kv/{key}`. */
model ConsensusKvPutRequest {
  expected_version: uint64;

  /** Validated UTF-8 JSON document string. */
  value: string;
}

/** Structured error body nested under `AuthorityApiError.error`. */
model AuthorityErrorBody {
  code: string;
  message: string;
  horizon_hlc?: Hlc | null;
  stale_cids?: Cid[] | null;
  conflicting_cids?: Cid[] | null;
  current_version?: uint64 | null;
  max_pruned_seq?: uint64 | null;
  max_clock_skew_ms?: uint64 | null;
  server_time_ms?: uint64 | null;
}

/** Normative JSON error envelope returned by Authority REST API v1 endpoints. */
model AuthorityApiError {
  error: AuthorityErrorBody;
}
