//! Axum HTTP reference server exposing any [`Authority`] implementation over **Authority REST API
//! v1** together with a live `utoipa`-generated OpenAPI 3.1 specification.

use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use loam_core::{
    AuthorityApiError, AuthorityRecord, AuthorityStatusResponse, BootstrapRequest,
    BootstrapResponse, ChunkSetHashResponse, CompactedDocCheckpointRequest,
    CompactedDocCheckpointResponse, ConsensusAckRequest, ConsensusAckResponse,
    ConsensusKvListResponse, ConsensusKvPutRequest, HorizonState, JoinNodeRequest,
    JoinNodeResponse, RelayPullRequest, RelayPullResponse, RelayPushRequest, RelayPushResponse,
    decode_hlc_hex, decode_node_id_hex,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::Authority;

pub mod schemas;

use schemas::{
    AuthorityApiErrorSchema, AuthorityErrorBodySchema, AuthorityRecordSchema,
    AuthorityStatusResponseSchema, Base64BytesSchema, BootstrapCursorSchema,
    BootstrapDocChunkSchema, BootstrapDocMetaSchema, BootstrapRequestSchema,
    BootstrapResponseSchema, ChunkSetHashResponseSchema, CidSchema, CollectionFilterSchema,
    CompactedDocCheckpointRequestSchema, CompactedDocCheckpointResponseSchema,
    ConsensusAckRequestSchema, ConsensusAckResponseSchema, ConsensusKvListResponseSchema,
    ConsensusKvPutRequestSchema, DocOpKindMetaSchema, DocOpMetaSchema, DocsMerkleProofSchema,
    EncryptedRelayBlockSchema, EventBlockMetaSchema, FieldOpMetaSchema, Hash16HexSchema, HlcSchema,
    HorizonStateSchema, JoinNodeRequestSchema, JoinNodeResponseSchema, LwwStampSchema,
    MapKeyOpKindSchema, MapKeyOpMetaSchema, NodeIdSchema, RelayPullRequestSchema,
    RelayPullResponseSchema, RelayPushRequestSchema, RelayPushResponseSchema, Sha256HexSchema,
    SlicedRelayBlockSchema, SyncFilterSchema,
};

#[derive(Clone)]
struct AppState {
    authority: Arc<dyn Authority>,
}

struct ApiError(AuthorityApiError);

impl From<AuthorityApiError> for ApiError {
    fn from(err: AuthorityApiError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0)).into_response()
    }
}

/// Default HTTP request body limit for the Axum reference server (32 MiB), accommodating
/// base64-encoded 16 MiB relay push batches plus JSON metadata.
pub const DEFAULT_HTTP_BODY_LIMIT_BYTES: usize = 32 * 1024 * 1024;

struct ApiJson<T>(T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                let msg = format_json_rejection(&rejection);
                let err = if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    AuthorityApiError::payload_too_large(msg)
                } else {
                    AuthorityApiError::invalid_request(msg)
                };
                Err(ApiError(err))
            }
        }
    }
}

fn format_json_rejection(rejection: &JsonRejection) -> String {
    rejection.body_text()
}

struct ApiQuery<T>(T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(rejection) => Err(ApiError(AuthorityApiError::invalid_request(
                format_query_rejection(&rejection),
            ))),
        }
    }
}

fn format_query_rejection(rejection: &QueryRejection) -> String {
    rejection.body_text()
}

async fn call_authority<R, F>(authority: Arc<dyn Authority>, f: F) -> Result<R, ApiError>
where
    R: Send + 'static,
    F: FnOnce(&dyn Authority) -> Result<R, AuthorityApiError> + Send + 'static,
{
    let result = tokio::task::spawn_blocking(move || f(authority.as_ref()))
        .await
        .map_err(|e| {
            ApiError(AuthorityApiError::transport(format!(
                "authority worker panicked or was cancelled: {e}"
            )))
        })?;
    result.map_err(ApiError)
}

#[derive(Debug, Deserialize)]
struct ChunkHashQuery {
    collection: String,
    doc_id: String,
}

#[derive(Debug, Deserialize)]
struct ListKvQuery {
    prefix: Option<String>,
    since_version: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct DeleteKvQuery {
    expected_version: u64,
}

#[utoipa::path(
    get,
    path = "/v1/authority/status",
    tag = "Discovery",
    operation_id = "getAuthorityStatus",
    summary = "Fetch Authority discovery metadata and watermarks",
    responses(
        (status = 200, description = "Current Authority status", body = AuthorityStatusResponseSchema)
    )
)]
async fn get_status(
    State(state): State<AppState>,
) -> Result<Json<AuthorityStatusResponse>, ApiError> {
    let resp = call_authority(state.authority, |auth| auth.status()).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/authority/relay/blocks",
    tag = "Relay",
    operation_id = "pushRelayBlocks",
    summary = "Push an atomic batch of encrypted unsliced EventBlocks",
    request_body = RelayPushRequestSchema,
    responses(
        (status = 200, description = "Batch validated and accepted (or deduplicated / staged)", body = RelayPushResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 404, description = "Node not registered", body = AuthorityApiErrorSchema),
        (status = 409, description = "Conflict", body = AuthorityApiErrorSchema),
        (status = 413, description = "Payload too large", body = AuthorityApiErrorSchema)
    )
)]
async fn push_blocks(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<RelayPushRequest>,
) -> Result<Json<RelayPushResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.push_blocks(&req)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/authority/relay/pull",
    tag = "Relay",
    operation_id = "pullRelayBlocks",
    summary = "Pull filtered (full or sliced) encrypted EventBlocks after a causal cursor",
    request_body = RelayPullRequestSchema,
    responses(
        (status = 200, description = "Matching EventBlocks ordered by causal_seq", body = RelayPullResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema)
    )
)]
async fn pull_blocks(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<RelayPullRequest>,
) -> Result<Json<RelayPullResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.pull_blocks(&req)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/authority/bootstrap",
    tag = "Bootstrap",
    operation_id = "fetchBootstrapPage",
    summary = "Stream one paginated Causal-Cut Bootstrap page anchored to cut_seq",
    request_body = BootstrapRequestSchema,
    responses(
        (status = 200, description = "Paginated bootstrap response", body = BootstrapResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 409, description = "Cut compacted away", body = AuthorityApiErrorSchema)
    )
)]
async fn bootstrap(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<BootstrapRequest>,
) -> Result<Json<BootstrapResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.bootstrap(&req)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    put,
    path = "/v1/authority/relay/checkpoints/{horizon_hlc}",
    tag = "Checkpoints",
    operation_id = "applyDocCheckpoint",
    summary = "Replace fragmented pre-horizon chunks for one Document via CAS",
    params(
        ("horizon_hlc" = HlcSchema, Path, description = "20-character lowercase hex HLC timestamp")
    ),
    request_body = CompactedDocCheckpointRequestSchema,
    responses(
        (status = 200, description = "Checkpoint applied", body = CompactedDocCheckpointResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 409, description = "Conflict", body = AuthorityApiErrorSchema)
    )
)]
async fn apply_checkpoint(
    State(state): State<AppState>,
    Path(horizon_hlc_hex): Path<String>,
    ApiJson(req): ApiJson<CompactedDocCheckpointRequest>,
) -> Result<Json<CompactedDocCheckpointResponse>, ApiError> {
    let path_hlc = decode_hlc_hex(&horizon_hlc_hex)
        .map_err(|e| ApiError(AuthorityApiError::invalid_request(e.to_string())))?;
    if path_hlc != req.horizon_hlc {
        return Err(ApiError(AuthorityApiError::invalid_request(format!(
            "path horizon_hlc {path_hlc:?} does not match request body horizon_hlc {:?}",
            req.horizon_hlc
        ))));
    }
    let resp = call_authority(state.authority, move |auth| auth.apply_checkpoint(&req)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/v1/authority/relay/checkpoints/{horizon_hlc}/hash",
    tag = "Checkpoints",
    operation_id = "getDocPreHorizonChunkSetHash",
    summary = "Fetch optimistic CAS expected_chunk_set_hash for a Document's pre-horizon chunks",
    params(
        ("horizon_hlc" = HlcSchema, Path, description = "20-character lowercase hex HLC timestamp"),
        ("collection" = String, Query, description = "Target Collection name"),
        ("doc_id" = String, Query, description = "Target Document primary key (_id)")
    ),
    responses(
        (status = 200, description = "Current pre-horizon chunk-set hash (omitted if none remain)", body = ChunkSetHashResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema)
    )
)]
async fn get_checkpoint_hash(
    State(state): State<AppState>,
    Path(horizon_hlc_hex): Path<String>,
    ApiQuery(query): ApiQuery<ChunkHashQuery>,
) -> Result<Json<ChunkSetHashResponse>, ApiError> {
    let horizon_hlc = decode_hlc_hex(&horizon_hlc_hex)
        .map_err(|e| ApiError(AuthorityApiError::invalid_request(e.to_string())))?;
    if query.collection.is_empty() || query.doc_id.is_empty() {
        return Err(ApiError(AuthorityApiError::invalid_request(
            "collection and doc_id query parameters must be non-empty",
        )));
    }
    let resp = call_authority(state.authority, move |auth| {
        auth.doc_pre_horizon_chunk_set_hash(&query.collection, &query.doc_id, horizon_hlc)
    })
    .await?;
    Ok(Json(resp))
}

#[utoipa::path(
    put,
    path = "/v1/authority/consensus/nodes/{node_id}",
    tag = "Consensus",
    operation_id = "joinNode",
    summary = "Register or re-join an active replica after validating state readiness",
    params(
        ("node_id" = NodeIdSchema, Path, description = "64-character lowercase hex replica identifier")
    ),
    request_body = JoinNodeRequestSchema,
    responses(
        (status = 200, description = "Replica registered in active consensus quorum", body = JoinNodeResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 409, description = "Join state mismatch", body = AuthorityApiErrorSchema)
    )
)]
async fn join_node(
    State(state): State<AppState>,
    Path(node_id_hex): Path<String>,
    ApiJson(req): ApiJson<JoinNodeRequest>,
) -> Result<Json<JoinNodeResponse>, ApiError> {
    let node_id = decode_node_id_hex(&node_id_hex)
        .map_err(|e| ApiError(AuthorityApiError::invalid_request(e.to_string())))?;
    let resp = call_authority(state.authority, move |auth| auth.join_node(node_id, &req)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    delete,
    path = "/v1/authority/consensus/nodes/{node_id}",
    tag = "Consensus",
    operation_id = "removeNode",
    summary = "Remove or evict a replica and re-evaluate the two-stage horizon barrier",
    params(
        ("node_id" = NodeIdSchema, Path, description = "64-character lowercase hex replica identifier")
    ),
    responses(
        (status = 200, description = "Replica removed; returns resulting HorizonState", body = HorizonStateSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 404, description = "Node not registered", body = AuthorityApiErrorSchema)
    )
)]
async fn remove_node(
    State(state): State<AppState>,
    Path(node_id_hex): Path<String>,
) -> Result<Json<HorizonState>, ApiError> {
    let node_id = decode_node_id_hex(&node_id_hex)
        .map_err(|e| ApiError(AuthorityApiError::invalid_request(e.to_string())))?;
    let resp = call_authority(state.authority, move |auth| auth.remove_node(node_id)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/v1/authority/consensus/ack",
    tag = "Consensus",
    operation_id = "ackConsensus",
    summary = "Report replica watermarks to advance the two-stage Stability Horizon barrier",
    request_body = ConsensusAckRequestSchema,
    responses(
        (status = 200, description = "Updated HorizonState and global kv_revision", body = ConsensusAckResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 404, description = "Node not registered", body = AuthorityApiErrorSchema),
        (status = 409, description = "Conflict", body = AuthorityApiErrorSchema)
    )
)]
async fn ack(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<ConsensusAckRequest>,
) -> Result<Json<ConsensusAckResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.ack(&req)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/v1/authority/consensus/kv",
    tag = "KV",
    operation_id = "listConsensusKv",
    summary = "List consensus KV records with optional prefix and delta cursor",
    params(
        ("prefix" = Option<String>, Query, description = "Optional key prefix filter"),
        ("since_version" = Option<u64>, Query, description = "Optional exclusive lower revision cursor")
    ),
    responses(
        (status = 200, description = "Matching records (including tombstones on delta sync)", body = ConsensusKvListResponseSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema)
    )
)]
async fn list_kv(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<ListKvQuery>,
) -> Result<Json<ConsensusKvListResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| {
        auth.list_kv(query.prefix.as_deref(), query.since_version)
    })
    .await?;
    Ok(Json(resp))
}

fn normalize_kv_key(raw: &str) -> &str {
    raw.strip_prefix('/').unwrap_or(raw)
}

#[utoipa::path(
    get,
    path = "/v1/authority/consensus/kv/{*key}",
    tag = "KV",
    operation_id = "getConsensusKv",
    summary = "Fetch a single consensus KV record",
    params(
        ("key" = String, Path, description = "Non-empty consensus KV key")
    ),
    responses(
        (status = 200, description = "Consensus KV record", body = AuthorityRecordSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 404, description = "KV key not found", body = AuthorityApiErrorSchema)
    )
)]
async fn get_kv(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
) -> Result<Json<AuthorityRecord>, ApiError> {
    let key = normalize_kv_key(&raw_key).to_string();
    let resp = call_authority(state.authority, move |auth| auth.get_kv(&key)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    put,
    path = "/v1/authority/consensus/kv/{*key}",
    tag = "KV",
    operation_id = "putConsensusKv",
    summary = "Perform a linearizable CAS write on an application KV key",
    params(
        ("key" = String, Path, description = "Non-empty application KV key (forbids `_loam/` prefix)")
    ),
    request_body = ConsensusKvPutRequestSchema,
    responses(
        (status = 200, description = "Written AuthorityRecord", body = AuthorityRecordSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 409, description = "Version conflict", body = AuthorityApiErrorSchema),
        (status = 413, description = "Payload too large", body = AuthorityApiErrorSchema)
    )
)]
async fn put_kv(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    ApiJson(req): ApiJson<ConsensusKvPutRequest>,
) -> Result<Json<AuthorityRecord>, ApiError> {
    let key = normalize_kv_key(&raw_key).to_string();
    let resp = call_authority(state.authority, move |auth| auth.put_kv(&key, &req)).await?;
    Ok(Json(resp))
}

#[utoipa::path(
    delete,
    path = "/v1/authority/consensus/kv/{*key}",
    tag = "KV",
    operation_id = "deleteConsensusKv",
    summary = "Perform a linearizable CAS delete on an application KV key",
    params(
        ("key" = String, Path, description = "Non-empty application KV key (forbids `_loam/` prefix)"),
        ("expected_version" = u64, Query, description = "Expected current record version")
    ),
    responses(
        (status = 200, description = "Versioned tombstone AuthorityRecord", body = AuthorityRecordSchema),
        (status = 400, description = "Bad request", body = AuthorityApiErrorSchema),
        (status = 404, description = "KV key not found", body = AuthorityApiErrorSchema),
        (status = 409, description = "Version conflict", body = AuthorityApiErrorSchema)
    )
)]
async fn delete_kv(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    ApiQuery(query): ApiQuery<DeleteKvQuery>,
) -> Result<Json<AuthorityRecord>, ApiError> {
    let key = normalize_kv_key(&raw_key).to_string();
    let resp = call_authority(state.authority, move |auth| {
        auth.delete_kv(&key, query.expected_version)
    })
    .await?;
    Ok(Json(resp))
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Loam Authority REST API",
        version = "1.0.0",
        description = "Normative HTTP+JSON contract for an optional Loam Authority backend serving embedded LoamDb replicas (`protocol_version = 1`). Generated directly from the Axum reference server routes."
    ),
    tags(
        (name = "Discovery", description = "Authority discovery and watermarks"),
        (name = "Relay", description = "Metadata-only causal DAG relay push/pull"),
        (name = "Bootstrap", description = "On-demand paginated Causal-Cut Bootstrap"),
        (name = "Checkpoints", description = "Optional per-Document compacted checkpoints"),
        (name = "Consensus", description = "Node membership and two-stage Stability Horizon barrier"),
        (name = "KV", description = "Linearizable CAS consensus key-value store")
    ),
    components(schemas(
        CidSchema,
        NodeIdSchema,
        Sha256HexSchema,
        Hash16HexSchema,
        HlcSchema,
        Base64BytesSchema,
        LwwStampSchema,
        CollectionFilterSchema,
        SyncFilterSchema,
        MapKeyOpKindSchema,
        MapKeyOpMetaSchema,
        FieldOpMetaSchema,
        DocOpKindMetaSchema,
        DocOpMetaSchema,
        EventBlockMetaSchema,
        DocsMerkleProofSchema,
        HorizonStateSchema,
        AuthorityRecordSchema,
        AuthorityStatusResponseSchema,
        EncryptedRelayBlockSchema,
        RelayPushRequestSchema,
        RelayPushResponseSchema,
        RelayPullRequestSchema,
        SlicedRelayBlockSchema,
        RelayPullResponseSchema,
        BootstrapCursorSchema,
        BootstrapRequestSchema,
        BootstrapDocChunkSchema,
        BootstrapDocMetaSchema,
        BootstrapResponseSchema,
        CompactedDocCheckpointRequestSchema,
        CompactedDocCheckpointResponseSchema,
        ChunkSetHashResponseSchema,
        JoinNodeRequestSchema,
        JoinNodeResponseSchema,
        ConsensusAckRequestSchema,
        ConsensusAckResponseSchema,
        ConsensusKvListResponseSchema,
        ConsensusKvPutRequestSchema,
        AuthorityErrorBodySchema,
        AuthorityApiErrorSchema
    ))
)]
struct AuthorityApiDoc;

fn openapi_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(AuthorityApiDoc::openapi())
        .routes(routes!(get_status))
        .routes(routes!(push_blocks))
        .routes(routes!(pull_blocks))
        .routes(routes!(bootstrap))
        .routes(routes!(apply_checkpoint))
        .routes(routes!(get_checkpoint_hash))
        .routes(routes!(join_node, remove_node))
        .routes(routes!(ack))
        .routes(routes!(list_kv))
        .routes(routes!(get_kv, put_kv, delete_kv))
}

fn normalize_openapi_paths(mut api: utoipa::openapi::OpenApi) -> utoipa::openapi::OpenApi {
    if let Some(item) = api
        .paths
        .paths
        .shift_remove("/v1/authority/consensus/kv/{*key}")
    {
        api.paths
            .paths
            .insert("/v1/authority/consensus/kv/{key}".to_string(), item);
    }
    api
}

/// Builds both the Axum [`Router`] (with `/v1/authority/openapi.json` and
/// `/v1/authority/openapi.yaml` mounted) and its generated [`utoipa::openapi::OpenApi`] document.
pub fn build_router_and_openapi(
    authority: Arc<dyn Authority>,
) -> (Router, utoipa::openapi::OpenApi) {
    let (router, api) = openapi_router().split_for_parts();
    let api = normalize_openapi_paths(api);
    let api_json = Arc::new(api.to_json().expect("OpenAPI spec serializes to JSON"));
    let api_yaml = Arc::new(api.to_yaml().expect("OpenAPI spec serializes to YAML"));

    let json_doc = Arc::clone(&api_json);
    let yaml_doc = Arc::clone(&api_yaml);
    let router = router
        .route(
            "/v1/authority/openapi.json",
            get(move || {
                let doc = Arc::clone(&json_doc);
                async move {
                    (
                        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                        doc.as_ref().clone(),
                    )
                }
            }),
        )
        .route(
            "/v1/authority/openapi.yaml",
            get(move || {
                let doc = Arc::clone(&yaml_doc);
                async move {
                    (
                        [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
                        doc.as_ref().clone(),
                    )
                }
            }),
        )
        .layer(DefaultBodyLimit::max(DEFAULT_HTTP_BODY_LIMIT_BYTES))
        .with_state(AppState { authority });

    (router, api)
}

/// Builds an Axum [`Router`] serving all 13 **Authority REST API v1** routes plus
/// `/v1/authority/openapi.json` and `/v1/authority/openapi.yaml`.
pub fn router(authority: Arc<dyn Authority>) -> Router {
    build_router_and_openapi(authority).0
}

/// Generates the OpenAPI 3.1 document directly from the registered Axum routes.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    normalize_openapi_paths(openapi_router().split_for_parts().1)
}

/// Renders the OpenAPI 3.1 specification generated from the Axum routes as YAML.
///
/// # Panics
///
/// Panics if `utoipa` fails to serialize the OpenAPI document to YAML.
#[must_use]
pub fn openapi_yaml() -> String {
    openapi()
        .to_yaml()
        .expect("OpenAPI spec serializes to YAML")
}
