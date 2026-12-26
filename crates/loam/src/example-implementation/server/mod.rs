//! Axum HTTP reference server exposing any [`Authority`] implementation over **Authority REST API
//! v1** together with the TypeSpec-compiled OpenAPI 3.2 specification.

use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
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

use crate::{Authority, OPENAPI_SPEC_YAML};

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

async fn get_status(
    State(state): State<AppState>,
) -> Result<Json<AuthorityStatusResponse>, ApiError> {
    let resp = call_authority(state.authority, |auth| auth.status()).await?;
    Ok(Json(resp))
}

async fn push_blocks(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<RelayPushRequest>,
) -> Result<Json<RelayPushResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.push_blocks(&req)).await?;
    Ok(Json(resp))
}

async fn pull_blocks(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<RelayPullRequest>,
) -> Result<Json<RelayPullResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.pull_blocks(&req)).await?;
    Ok(Json(resp))
}

async fn bootstrap(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<BootstrapRequest>,
) -> Result<Json<BootstrapResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.bootstrap(&req)).await?;
    Ok(Json(resp))
}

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

async fn remove_node(
    State(state): State<AppState>,
    Path(node_id_hex): Path<String>,
) -> Result<Json<HorizonState>, ApiError> {
    let node_id = decode_node_id_hex(&node_id_hex)
        .map_err(|e| ApiError(AuthorityApiError::invalid_request(e.to_string())))?;
    let resp = call_authority(state.authority, move |auth| auth.remove_node(node_id)).await?;
    Ok(Json(resp))
}

async fn ack(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<ConsensusAckRequest>,
) -> Result<Json<ConsensusAckResponse>, ApiError> {
    let resp = call_authority(state.authority, move |auth| auth.ack(&req)).await?;
    Ok(Json(resp))
}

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

async fn get_kv(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
) -> Result<Json<AuthorityRecord>, ApiError> {
    let key = normalize_kv_key(&raw_key).to_string();
    let resp = call_authority(state.authority, move |auth| auth.get_kv(&key)).await?;
    Ok(Json(resp))
}

async fn put_kv(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    ApiJson(req): ApiJson<ConsensusKvPutRequest>,
) -> Result<Json<AuthorityRecord>, ApiError> {
    let key = normalize_kv_key(&raw_key).to_string();
    let resp = call_authority(state.authority, move |auth| auth.put_kv(&key, &req)).await?;
    Ok(Json(resp))
}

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

/// Builds an Axum [`Router`] serving all 13 **Authority REST API v1** routes plus
/// `/v1/authority/openapi.yaml`.
pub fn router(authority: Arc<dyn Authority>) -> Router {
    Router::new()
        .route("/v1/authority/status", get(get_status))
        .route("/v1/authority/relay/blocks", post(push_blocks))
        .route("/v1/authority/relay/pull", post(pull_blocks))
        .route("/v1/authority/bootstrap", post(bootstrap))
        .route(
            "/v1/authority/relay/checkpoints/{horizon_hlc}",
            put(apply_checkpoint),
        )
        .route(
            "/v1/authority/relay/checkpoints/{horizon_hlc}/hash",
            get(get_checkpoint_hash),
        )
        .route(
            "/v1/authority/consensus/nodes/{node_id}",
            put(join_node).delete(remove_node),
        )
        .route("/v1/authority/consensus/ack", post(ack))
        .route("/v1/authority/consensus/kv", get(list_kv))
        .route(
            "/v1/authority/consensus/kv/{*key}",
            get(get_kv).put(put_kv).delete(delete_kv),
        )
        .route(
            "/v1/authority/openapi.yaml",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
                    OPENAPI_SPEC_YAML,
                )
            }),
        )
        .layer(DefaultBodyLimit::max(DEFAULT_HTTP_BODY_LIMIT_BYTES))
        .with_state(AppState { authority })
}

/// Returns the embedded TypeSpec-compiled OpenAPI 3.2 YAML specification.
#[must_use]
pub const fn openapi_yaml() -> &'static str {
    OPENAPI_SPEC_YAML
}
