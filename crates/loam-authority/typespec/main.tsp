import "@typespec/http";
import "@typespec/openapi";
import "./models.tsp";

using TypeSpec.Http;
using TypeSpec.OpenAPI;

@service(#{ title: "Loam Authority REST API" })
@info(#{
  version: "1.0.0",
  license: #{ name: "MIT", url: "https://opensource.org/licenses/MIT" },
})
@doc("Normative HTTP+JSON contract for an optional Loam Authority backend serving embedded LoamDb replicas (`protocol_version = 1`). Compiled from TypeSpec (`crates/loam-authority/typespec/`).")
@tagMetadata(
  "Discovery",
  #{ description: "Authority discovery and watermarks" }
)
@tagMetadata(
  "Relay",
  #{ description: "Metadata-only causal DAG relay push/pull" }
)
@tagMetadata(
  "Bootstrap",
  #{ description: "On-demand paginated Causal-Cut Bootstrap" }
)
@tagMetadata(
  "Checkpoints",
  #{ description: "Optional per-Document compacted checkpoints" }
)
@tagMetadata(
  "Consensus",
  #{ description: "Node membership and two-stage Stability Horizon barrier" }
)
@tagMetadata(
  "KV",
  #{ description: "Linearizable CAS consensus key-value store" }
)
@route("/v1/authority")
namespace LoamAuthority;

model BadRequestError {
  @statusCode statusCode: 400;
  @body body: AuthorityApiError;
}

model NotFoundError {
  @statusCode statusCode: 404;
  @body body: AuthorityApiError;
}

model ConflictError {
  @statusCode statusCode: 409;
  @body body: AuthorityApiError;
}

model PayloadTooLargeError {
  @statusCode statusCode: 413;
  @body body: AuthorityApiError;
}

/** Current Authority status. */
model StatusOkResponse {
  @statusCode statusCode: 200;
  @body body: AuthorityStatusResponse;
}

/** Batch validated and accepted (or deduplicated / staged). */
model PushOkResponse {
  @statusCode statusCode: 200;
  @body body: RelayPushResponse;
}

/** Matching EventBlocks ordered by causal_seq. */
model PullOkResponse {
  @statusCode statusCode: 200;
  @body body: RelayPullResponse;
}

/** Paginated bootstrap response. */
model BootstrapOkResponse {
  @statusCode statusCode: 200;
  @body body: BootstrapResponse;
}

/** Checkpoint applied. */
model CheckpointOkResponse {
  @statusCode statusCode: 200;
  @body body: CompactedDocCheckpointResponse;
}

/** Current pre-horizon chunk-set hash (omitted if none remain). */
model ChunkSetHashOkResponse {
  @statusCode statusCode: 200;
  @body body: ChunkSetHashResponse;
}

/** Replica registered in active consensus quorum. */
model JoinNodeOkResponse {
  @statusCode statusCode: 200;
  @body body: JoinNodeResponse;
}

/** Replica removed; returns resulting HorizonState. */
model RemoveNodeOkResponse {
  @statusCode statusCode: 200;
  @body body: HorizonState;
}

/** Updated HorizonState and global kv_revision. */
model AckOkResponse {
  @statusCode statusCode: 200;
  @body body: ConsensusAckResponse;
}

/** Matching records (including tombstones on delta sync). */
model ListKvOkResponse {
  @statusCode statusCode: 200;
  @body body: ConsensusKvListResponse;
}

/** Consensus KV record. */
model AuthorityRecordOkResponse {
  @statusCode statusCode: 200;
  @body body: AuthorityRecord;
}

@tag("Discovery")
@route("/status")
@get
@operationId("getAuthorityStatus")
@summary("Fetch Authority discovery metadata and watermarks")
op getAuthorityStatus(): StatusOkResponse;

@tag("Relay")
@route("/relay/blocks")
@post
@operationId("pushRelayBlocks")
@summary("Push an atomic batch of encrypted unsliced EventBlocks")
op pushRelayBlocks(@body body: RelayPushRequest):
  | PushOkResponse
  | BadRequestError
  | NotFoundError
  | ConflictError
  | PayloadTooLargeError;

@tag("Relay")
@route("/relay/pull")
@post
@operationId("pullRelayBlocks")
@summary("Pull filtered (full or sliced) encrypted EventBlocks after a causal cursor")
op pullRelayBlocks(@body body: RelayPullRequest):
  | PullOkResponse
  | BadRequestError;

@tag("Bootstrap")
@route("/bootstrap")
@post
@operationId("fetchBootstrapPage")
@summary("Stream one paginated Causal-Cut Bootstrap page anchored to cut_seq")
op fetchBootstrapPage(@body body: BootstrapRequest):
  | BootstrapOkResponse
  | BadRequestError
  | ConflictError;

@tag("Checkpoints")
@route("/relay/checkpoints/{horizon_hlc}")
@put
@operationId("applyDocCheckpoint")
@summary("Replace fragmented pre-horizon chunks for one Document via CAS")
op applyDocCheckpoint(
  /** 20-character lowercase hex HLC timestamp */
  @path horizon_hlc: Hlc,

  @body body: CompactedDocCheckpointRequest,
): CheckpointOkResponse | BadRequestError | ConflictError;

@tag("Checkpoints")
@route("/relay/checkpoints/{horizon_hlc}/hash")
@get
@operationId("getDocPreHorizonChunkSetHash")
@summary("Fetch optimistic CAS expected_chunk_set_hash for a Document's pre-horizon chunks")
op getDocPreHorizonChunkSetHash(
  /** 20-character lowercase hex HLC timestamp */
  @path horizon_hlc: Hlc,

  /** Target Collection name */
  @query collection: string,

  /** Target Document primary key (_id) */
  @query doc_id: string,
): ChunkSetHashOkResponse | BadRequestError;

@tag("Consensus")
@route("/consensus/nodes/{node_id}")
@put
@operationId("joinNode")
@summary("Register or re-join an active replica after validating state readiness")
op joinNode(
  /** 64-character lowercase hex replica identifier */
  @path node_id: NodeId,

  @body body: JoinNodeRequest,
): JoinNodeOkResponse | BadRequestError | ConflictError;

@tag("Consensus")
@route("/consensus/nodes/{node_id}")
@delete
@operationId("removeNode")
@summary("Remove or evict a replica and re-evaluate the two-stage horizon barrier")
op removeNode(
  /** 64-character lowercase hex replica identifier */
  @path node_id: NodeId,
): RemoveNodeOkResponse | BadRequestError | NotFoundError;

@tag("Consensus")
@route("/consensus/ack")
@post
@operationId("ackConsensus")
@summary("Report replica watermarks to advance the two-stage Stability Horizon barrier")
op ackConsensus(@body body: ConsensusAckRequest):
  | AckOkResponse
  | BadRequestError
  | NotFoundError
  | ConflictError;

@tag("KV")
@route("/consensus/kv")
@get
@operationId("listConsensusKv")
@summary("List consensus KV records with optional prefix and delta cursor")
op listConsensusKv(
  /** Optional key prefix filter */
  @query prefix?: string,

  /** Optional exclusive lower revision cursor */
  @query since_version?: uint64,
): ListKvOkResponse | BadRequestError;

@tag("KV")
@route("/consensus/kv/{key}")
@get
@operationId("getConsensusKv")
@summary("Fetch a single consensus KV record")
op getConsensusKv(
  /** Non-empty consensus KV key */
  @path key: string,
): AuthorityRecordOkResponse | BadRequestError | NotFoundError;

@tag("KV")
@route("/consensus/kv/{key}")
@put
@operationId("putConsensusKv")
@summary("Perform a linearizable CAS write on an application KV key")
op putConsensusKv(
  /** Non-empty application KV key (forbids `_loam/` prefix) */
  @path key: string,

  @body body: ConsensusKvPutRequest,
):
  | AuthorityRecordOkResponse
  | BadRequestError
  | ConflictError
  | PayloadTooLargeError;

@tag("KV")
@route("/consensus/kv/{key}")
@delete
@operationId("deleteConsensusKv")
@summary("Perform a linearizable CAS delete on an application KV key")
op deleteConsensusKv(
  /** Non-empty application KV key (forbids `_loam/` prefix) */
  @path key: string,

  /** Expected current record version */
  @query expected_version: uint64,
): AuthorityRecordOkResponse | BadRequestError | NotFoundError | ConflictError;
