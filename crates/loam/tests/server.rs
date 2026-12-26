use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use loam::server::{DEFAULT_HTTP_BODY_LIMIT_BYTES, router};
use loam::{Authority, MemoryAuthority, OPENAPI_SPEC_YAML};
use loam_core::{
    AUTHORITY_PROTOCOL_VERSION, Cid, CompactedDocCheckpointRequest, ConsensusAckRequest,
    ConsensusKvPutRequest, CoreError, DocOp, DocOpMeta, EncryptedRelayBlock, EncryptionContext,
    EventBlock, Hlc, Id, JoinNodeRequest, ManualClock, MapKey, NodeId, PayloadCipher,
    RelayPullRequest, RelayPushRequest, SyncFilter, Value, compute_checkpoint_cid,
    compute_payload_commitment, encode_doc_op_bytes, encode_hlc_hex, encode_node_id_hex,
    seal_doc_payload,
};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

struct TestCipher;

impl PayloadCipher for TestCipher {
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let mut h = Sha256::new();
        h.update(ctx.block_nonce);
        h.update(ctx.doc_index.to_be_bytes());
        h.update(ctx.domain_tag.to_be_bytes());
        h.update(aad);
        let tag: [u8; 32] = h.finalize().into();
        let mut out: Vec<u8> = plaintext.iter().map(|b| b ^ 0x55).collect();
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_doc(
        &self,
        _ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        Ok(ciphertext[..ciphertext.len() - 32]
            .iter()
            .map(|b| b ^ 0x55)
            .collect())
    }

    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError> {
        let mut h = Sha256::new();
        h.update(collection.as_bytes());
        h.update(scope.unwrap_or("").as_bytes());
        h.update(doc_id.as_bytes());
        h.update(field_name.as_bytes());
        for seg in path {
            h.update(format!("{seg:?}").as_bytes());
        }
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        Ok(out)
    }
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let req = if let Some(json) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(serde_json::to_vec(&json).expect("serialize")))
            .expect("request")
    } else {
        builder.body(Body::empty()).expect("request")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
    (status, value)
}

async fn send_raw(
    app: &axum::Router,
    method: Method,
    uri: &str,
    raw: &'static str,
) -> (StatusCode, String) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(raw))
        .expect("request");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
}

fn make_encrypted_block(
    parents: Vec<Cid>,
    doc: &str,
    title: &str,
    hlc: Hlc,
    node_id: NodeId,
    nonce: u8,
) -> EncryptedRelayBlock {
    let id = Id::raw("tasks", doc);
    let block = EventBlock::new_scoped(
        parents,
        BTreeMap::from([(
            id.clone(),
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text(title.to_string())),
            ])),
        )]),
        BTreeMap::from([(id, "proj:A".to_string())]),
        hlc,
        node_id,
    )
    .expect("event block");
    EncryptedRelayBlock::from_event_block(&block, [nonce; 16], &TestCipher).expect("encrypt")
}

#[tokio::test]
async fn openapi_spec_is_valid_3_2_and_docs_endpoints_serve_it() {
    assert!(OPENAPI_SPEC_YAML.starts_with("openapi: 3.2.0"));

    let expected_paths = [
        "/v1/authority/status",
        "/v1/authority/relay/blocks",
        "/v1/authority/relay/pull",
        "/v1/authority/bootstrap",
        "/v1/authority/relay/checkpoints/{horizon_hlc}",
        "/v1/authority/relay/checkpoints/{horizon_hlc}/hash",
        "/v1/authority/consensus/nodes/{node_id}",
        "/v1/authority/consensus/ack",
        "/v1/authority/consensus/kv",
        "/v1/authority/consensus/kv/{key}",
    ];
    for path in expected_paths {
        assert!(
            OPENAPI_SPEC_YAML.contains(&format!("\n  {path}:\n")),
            "missing OpenAPI path {path}"
        );
    }

    let expected_ops = [
        "getAuthorityStatus",
        "pushRelayBlocks",
        "pullRelayBlocks",
        "fetchBootstrapPage",
        "applyDocCheckpoint",
        "getDocPreHorizonChunkSetHash",
        "joinNode",
        "removeNode",
        "ackConsensus",
        "listConsensusKv",
        "getConsensusKv",
        "putConsensusKv",
        "deleteConsensusKv",
    ];
    for op in expected_ops {
        assert!(
            OPENAPI_SPEC_YAML.contains(&format!("operationId: {op}\n")),
            "missing OpenAPI operationId {op}"
        );
    }
    assert_eq!(
        OPENAPI_SPEC_YAML.matches("      operationId: ").count(),
        expected_ops.len()
    );

    let auth: Arc<dyn Authority> = Arc::new(MemoryAuthority::new(
        "auth-doc",
        None,
        Arc::new(ManualClock::new(1_000)),
    ));
    let app = router(auth);

    let (yaml_status, yaml_body) =
        send_raw(&app, Method::GET, "/v1/authority/openapi.yaml", "").await;
    assert_eq!(yaml_status, StatusCode::OK);
    assert_eq!(yaml_body, OPENAPI_SPEC_YAML);
}

#[tokio::test]
async fn axum_http_round_trip_exercises_all_13_authority_endpoints_and_error_envelopes() {
    let clock = Arc::new(ManualClock::new(10_000));
    let auth: Arc<dyn Authority> = Arc::new(MemoryAuthority::new("auth-http", None, clock));
    let app = router(auth);

    // 1. GET /status
    let (status, body) = send_json(&app, Method::GET, "/v1/authority/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authority_id"], "auth-http");
    assert_eq!(body["protocol_version"], AUTHORITY_PROTOCOL_VERSION);

    // 2. PUT /consensus/nodes/{node_id} (malformed + valid)
    let (bad_status, bad_body) = send_json(
        &app,
        Method::PUT,
        "/v1/authority/consensus/nodes/NOT_HEX",
        Some(
            serde_json::to_value(JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::ZERO,
                pushed_hlc: Hlc::ZERO,
                pulled_seq: 0,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_body["error"]["code"], "invalid_request");

    let n1 = NodeId([0x11; 32]);
    let n1_hex = encode_node_id_hex(n1);
    let (join_status, join_body) = send_json(
        &app,
        Method::PUT,
        &format!("/v1/authority/consensus/nodes/{n1_hex}"),
        Some(
            serde_json::to_value(JoinNodeRequest {
                protocol_version: AUTHORITY_PROTOCOL_VERSION,
                horizon_hlc: Hlc::ZERO,
                pushed_hlc: Hlc::ZERO,
                pulled_seq: 0,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(join_status, StatusCode::OK);
    assert_eq!(join_body["node_id"], n1_hex);

    // 3. POST /relay/blocks (malformed JSON + valid)
    let (raw_status, raw_body) = send_raw(
        &app,
        Method::POST,
        "/v1/authority/relay/blocks",
        "{not json",
    )
    .await;
    assert_eq!(raw_status, StatusCode::BAD_REQUEST);
    let raw_err: serde_json::Value = serde_json::from_str(&raw_body).expect("error json");
    assert_eq!(raw_err["error"]["code"], "invalid_request");

    let b1 = make_encrypted_block(vec![], "t1", "hello", Hlc::new(1_000, 0), n1, 1);
    let (push_status, push_body) = send_json(
        &app,
        Method::POST,
        "/v1/authority/relay/blocks",
        Some(
            serde_json::to_value(RelayPushRequest {
                node_id: n1,
                blocks: vec![b1],
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(push_status, StatusCode::OK);
    assert_eq!(push_body["accepted_count"], 1);
    assert_eq!(push_body["latest_causal_seq"], 1);

    // 4. POST /relay/pull (internally-tagged SyncFilter)
    let (pull_status, pull_body) = send_json(
        &app,
        Method::POST,
        "/v1/authority/relay/pull",
        Some(
            serde_json::to_value(RelayPullRequest {
                after_seq: 0,
                limit: 10,
                filter: SyncFilter::Full,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(pull_status, StatusCode::OK);
    assert_eq!(pull_body["blocks"].as_array().unwrap().len(), 1);

    // 5. POST /bootstrap
    let (boot_status, boot_body) = send_json(
        &app,
        Method::POST,
        "/v1/authority/bootstrap",
        Some(serde_json::json!({
            "filter": { "type": "full" },
            "limit": 10
        })),
    )
    .await;
    assert_eq!(boot_status, StatusCode::OK);
    assert_eq!(boot_body["cut_seq"], 1);
    assert_eq!(boot_body["chunks"].as_array().unwrap().len(), 1);

    // 6. POST /consensus/ack (commits horizon 1_000)
    let (ack_status, ack_body) = send_json(
        &app,
        Method::POST,
        "/v1/authority/consensus/ack",
        Some(
            serde_json::to_value(ConsensusAckRequest {
                node_id: n1,
                pushed_hlc: Hlc::new(1_000, 0),
                pulled_seq: 1,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(ack_status, StatusCode::OK);
    let h_hex = encode_hlc_hex(Hlc::new(1_000, 0));
    assert_eq!(ack_body["horizon"]["horizon_hlc"], h_hex);

    // 7. GET /relay/checkpoints/{horizon_hlc}/hash
    let (hash_status, hash_body) = send_json(
        &app,
        Method::GET,
        &format!("/v1/authority/relay/checkpoints/{h_hex}/hash?collection=tasks&doc_id=t1"),
        None,
    )
    .await;
    assert_eq!(hash_status, StatusCode::OK);
    let hash_str = hash_body["expected_chunk_set_hash"]
        .as_str()
        .expect("chunk set hash present");
    let expected_hash = loam_core::decode_sha256_hex(hash_str).expect("valid sha256");

    // 8. PUT /relay/checkpoints/{horizon_hlc} (path mismatch 400 + valid 200)
    let op = DocOp::Upsert(BTreeMap::from([
        ("project_id".to_string(), Value::Text("proj:A".to_string())),
        ("title".to_string(), Value::Text("hello".to_string())),
    ]));
    let op_bytes = encode_doc_op_bytes(&op).expect("encode op");
    let salt = [0x33; 16];
    let commit = compute_payload_commitment(salt, &op_bytes);
    let doc_meta = DocOpMeta::from_doc_op(
        &Id::raw("tasks", "t1"),
        Some("proj:A".to_string()),
        &op,
        commit,
    )
    .expect("doc meta");
    let cp_cid =
        compute_checkpoint_cid(Hlc::new(1_000, 0), n1, expected_hash, &doc_meta).expect("cp cid");
    let cp_req = CompactedDocCheckpointRequest {
        checkpoint_cid: cp_cid,
        horizon_hlc: Hlc::new(1_000, 0),
        node_id: n1,
        expected_chunk_set_hash: expected_hash,
        block_nonce: [0x44; 16],
        doc_meta: doc_meta.clone(),
        ciphertext: seal_doc_payload(
            &TestCipher,
            &EncryptionContext {
                cid: cp_cid,
                hlc_ts: Hlc::new(1_000, 0),
                node_id: n1,
                collection: &doc_meta.collection,
                doc_id: &doc_meta.doc_id,
                scope: doc_meta.scope.as_deref(),
                block_nonce: [0x44; 16],
                doc_index: 0,
                domain_tag: loam_core::DOMAIN_TAG_CHECKPOINT,
            },
            &doc_meta,
            salt,
            &op_bytes,
        )
        .expect("seal"),
    };

    let wrong_hlc = encode_hlc_hex(Hlc::new(2_000, 0));
    let (mismatch_status, mismatch_body) = send_json(
        &app,
        Method::PUT,
        &format!("/v1/authority/relay/checkpoints/{wrong_hlc}"),
        Some(serde_json::to_value(&cp_req).unwrap()),
    )
    .await;
    assert_eq!(mismatch_status, StatusCode::BAD_REQUEST);
    assert_eq!(mismatch_body["error"]["code"], "invalid_request");

    let (cp_status, cp_body) = send_json(
        &app,
        Method::PUT,
        &format!("/v1/authority/relay/checkpoints/{h_hex}"),
        Some(serde_json::to_value(&cp_req).unwrap()),
    )
    .await;
    assert_eq!(cp_status, StatusCode::OK);
    assert_eq!(cp_body["replaced_chunks"], 1);

    // 9. PUT / GET / LIST / DELETE /consensus/kv/{*key} with multi-segment key and error envelopes
    let (missing_status, missing_body) = send_json(
        &app,
        Method::GET,
        "/v1/authority/consensus/kv/app/config/missing",
        None,
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_body["error"]["code"], "kv_not_found");

    let (put_status, put_body) = send_json(
        &app,
        Method::PUT,
        "/v1/authority/consensus/kv/app/config/feature_x",
        Some(
            serde_json::to_value(ConsensusKvPutRequest {
                expected_version: 0,
                value: r#"{"enabled":true}"#.to_string(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(put_status, StatusCode::OK);
    let ver = put_body["version"].as_u64().expect("version");

    let (conflict_status, conflict_body) = send_json(
        &app,
        Method::PUT,
        "/v1/authority/consensus/kv/app/config/feature_x",
        Some(
            serde_json::to_value(ConsensusKvPutRequest {
                expected_version: 0,
                value: r#"{"enabled":false}"#.to_string(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(conflict_status, StatusCode::CONFLICT);
    assert_eq!(conflict_body["error"]["code"], "version_conflict");

    // Verify > 2 MiB body passes Axum's body limit while > DEFAULT_HTTP_BODY_LIMIT_BYTES returns 413 JSON.
    let mut over_2mib = vec![b' '; 3 * 1024 * 1024];
    over_2mib.extend_from_slice(br#"{"after_seq":0,"limit":1,"filter":{"type":"full"}}"#);
    let ok_large_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/authority/relay/pull")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(over_2mib))
        .expect("large request");
    let ok_large_resp = app.clone().oneshot(ok_large_req).await.expect("oneshot");
    assert_eq!(ok_large_resp.status(), StatusCode::OK);

    let too_large = vec![b' '; DEFAULT_HTTP_BODY_LIMIT_BYTES + 1];
    let too_large_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/authority/relay/blocks")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(too_large))
        .expect("too large request");
    let too_large_resp = app.clone().oneshot(too_large_req).await.expect("oneshot");
    assert_eq!(too_large_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let too_large_bytes = too_large_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let too_large_json: serde_json::Value =
        serde_json::from_slice(&too_large_bytes).expect("error json");
    assert_eq!(too_large_json["error"]["code"], "payload_too_large");

    let (get_status, get_body) = send_json(
        &app,
        Method::GET,
        "/v1/authority/consensus/kv/app/config/feature_x",
        None,
    )
    .await;
    assert_eq!(get_status, StatusCode::OK);
    assert_eq!(get_body["key"], "app/config/feature_x");

    let (list_status, list_body) = send_json(
        &app,
        Method::GET,
        "/v1/authority/consensus/kv?prefix=app/",
        None,
    )
    .await;
    assert_eq!(list_status, StatusCode::OK);
    assert_eq!(list_body["records"].as_array().unwrap().len(), 1);

    let (del_status, del_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/v1/authority/consensus/kv/app/config/feature_x?expected_version={ver}"),
        None,
    )
    .await;
    assert_eq!(del_status, StatusCode::OK);
    assert_eq!(del_body["deleted"], true);

    // 10. DELETE /consensus/nodes/{node_id}
    let (rm_status, rm_body) = send_json(
        &app,
        Method::DELETE,
        &format!("/v1/authority/consensus/nodes/{n1_hex}"),
        None,
    )
    .await;
    assert_eq!(rm_status, StatusCode::OK);
    assert_eq!(rm_body["horizon_hlc"], h_hex);
}
