//! Platform↔SEM 执行通道 API（`/internal/sem/v1`）。
//!
//! 契约镜像 `idevance-sem-protocol` 0.1.0 + SDK `SemClient` 三操作：
//! - `POST /executions` — Inbox 幂等受理（202 + `ExecutionAcceptanceEnvelope`）
//! - `GET  /executions/{id}` — 快照 + ETag/`If-None-Match`（304 分支）
//! - `POST /executions/{id}/release` — binding-fenced 释放（202/409/412/404）
//!
//! Fail-closed：所有 `/internal` 路由先过 D-04 请求签名验证；验证失败一律
//! 401 且响应不携带协议证据（客户端按 `UnverifiedPreAuthentication` 处理，
//! 不读 body）。其余响应（含错误信封）一律经响应签名器盖章。

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idevance_sem_protocol::{
    Acceptance, ExecutionAcceptanceEnvelope, ExecutionReleaseRequest, ExecutionRequest,
    ExecutionSnapshotEnvelope, InfrastructureState, ProtocolError, ProtocolErrorClass,
    ProtocolErrorEnvelope, ReleaseAcceptanceEnvelope, ReleaseDisposition,
    MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED, MESSAGE_TYPE_EXECUTION_REQUESTED, SCHEMA_VERSION_V1,
};
use idevance_sem_sdk::{HttpRequestVerifier, IncomingRequestContext, OutgoingResponseContext};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use std::sync::Arc;

use crate::state::SemState;

/// 请求体上限（4 MiB；413 走未验证通道，客户端按 fail-closed 处理）。
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const HEADER_HOST: &str = "host";
const HEADER_IDEMPOTENCY: &str = "idempotency-key";
const HEADER_IF_NONE_MATCH: &str = "if-none-match";
const HEADER_ETAG: &str = "etag";
const HEADER_CONTENT_TYPE: &str = "content-type";

pub fn router(state: Arc<SemState>) -> Router {
    Router::new()
        .route("/internal/sem/v1/executions", post(submit_execution))
        .route(
            "/internal/sem/v1/executions/{execution_id}",
            get(get_execution),
        )
        .route(
            "/internal/sem/v1/executions/{execution_id}/release",
            post(request_release),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            verify_signature,
        ))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// 签名中间件：请求验签（fail-closed）→ handler → 响应签名
// ---------------------------------------------------------------------------

async fn verify_signature(state: State<Arc<SemState>>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let Some(authority) = header_value(&parts.headers, HEADER_HOST) else {
        return unsigned_error(StatusCode::UNAUTHORIZED, "missing Host header");
    };
    let headers_vec: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|value| (k.as_str().to_string(), value.to_string()))
        })
        .collect();
    let bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return unsigned_error(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
    };
    let request_ctx = IncomingRequestContext {
        method,
        authority,
        path,
        request_headers: headers_vec,
        body: bytes.to_vec(),
    };
    if state.verifier.verify_request(&request_ctx).is_err() {
        // 401 不携带协议证据：客户端按 UnverifiedPreAuthentication 处理。
        return unsigned_error(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    let request_id = header_value(&parts.headers, HEADER_IDEMPOTENCY).unwrap_or_default();

    let response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    let (mut response_parts, response_body) = response.into_parts();
    let status = response_parts.status;
    let response_bytes = match axum::body::to_bytes(response_body, MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return unsigned_error(StatusCode::INTERNAL_SERVER_ERROR, "body read failed"),
    };
    let content_type = header_value(&response_parts.headers, HEADER_CONTENT_TYPE)
        .unwrap_or_else(|| "application/json".to_string());
    let etag = header_value(&response_parts.headers, HEADER_ETAG);

    let signed = state.responder.sign_response(&OutgoingResponseContext {
        status: status.as_u16(),
        body: response_bytes.to_vec(),
        content_type,
        etag: etag.clone(),
        request_id,
        request: request_ctx,
    });
    let signed = match signed {
        Ok(signed) => signed,
        Err(_) => {
            return unsigned_error(StatusCode::INTERNAL_SERVER_ERROR, "response signing failed")
        }
    };

    // 保留 handler 响应的全部头（Content-Type/ETag 等），再叠加签名头。
    {
        let headers = &mut response_parts.headers;
        headers.insert(
            "x-sem-request-id",
            signed.request_id.parse().expect("request id header"),
        );
        headers.insert(
            "content-digest",
            signed.content_digest.parse().expect("digest header"),
        );
        headers.insert(
            "signature-input",
            signed
                .signature_input
                .parse()
                .expect("signature input header"),
        );
        headers.insert(
            "signature",
            signed.signature.parse().expect("signature header"),
        );
    }
    Response::from_parts(response_parts, Body::from(response_bytes))
}

fn unsigned_error(status: StatusCode, message: &'static str) -> Response {
    (status, message).into_response()
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

// ---------------------------------------------------------------------------
// POST /internal/sem/v1/executions — Inbox 幂等受理
// ---------------------------------------------------------------------------

fn canonical_payload_hash(value: &serde_json::Value) -> Result<Vec<u8>, SemApiError> {
    let canonical = sem_protocol::canonical::canonical_json(value).map_err(|error| {
        SemApiError::validation(&format!(
            "execution payload canonicalization failed: {}",
            error.0
        ))
    })?;
    Ok(Sha256::digest(canonical).to_vec())
}

async fn submit_execution(
    State(state): State<Arc<SemState>>,
    body: Bytes,
) -> Result<Response, SemApiError> {
    let envelope: idevance_sem_protocol::PlatformRequestEnvelope<ExecutionRequest> =
        serde_json::from_slice(&body).map_err(|e| SemApiError::validation(&e.to_string()))?;
    if envelope.schema_version != SCHEMA_VERSION_V1
        || envelope.message_type != MESSAGE_TYPE_EXECUTION_REQUESTED
    {
        return Err(SemApiError::validation(
            "unsupported message_type/schema_version",
        ));
    }
    let payload = &envelope.payload;
    let payload_value = serde_json::to_value(payload)
        .map_err(|error| SemApiError::validation(&error.to_string()))?;
    let payload_hash = canonical_payload_hash(&payload_value)?;

    // Inbox + execution + allocation intent are one durable acceptance transaction.
    let mut tx = state.pool.begin().await.map_err(SemApiError::storage)?;
    let inserted = sqlx::query_scalar::<_, bool>(
        "INSERT INTO inbox (request_id, message_id, execution_id, payload_hash) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (request_id) DO NOTHING \
         RETURNING true",
    )
    .bind(envelope.request_id)
    .bind(envelope.message_id)
    .bind(payload.execution_id)
    .bind(payload_hash.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(SemApiError::storage)?;

    let (message_id, execution_id, acceptance, accepted_at) = if inserted.is_some() {
        let created = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO execution (execution_id, infrastructure_state, \
             prompt_content_type, prompt_body, harness_profile, runner_requirements, correlation_id) \
             VALUES ($1, 'accepted', $2, $3, $4, $5, $6) \
             ON CONFLICT (execution_id) DO NOTHING RETURNING execution_id",
        )
        .bind(payload.execution_id)
        .bind(&payload.prompt.content_type)
        .bind(&payload.prompt.body)
        .bind(&payload.harness_profile)
        .bind(
            serde_json::to_value(&payload.runner_requirements)
                .map_err(|e| SemApiError::validation(&format!("runner_requirements: {e}")))?,
        )
        .bind(envelope.correlation_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(SemApiError::storage)?;
        if created.is_none() {
            return Err(SemApiError::idempotency_conflict());
        }
        sqlx::query(
            "WITH candidate AS ( \
             SELECT e.execution_id, EXISTS (SELECT 1 FROM execution_delivery d \
                 WHERE d.execution_id = e.execution_id \
                   AND d.state IN ('queued', 'delivered', 'receipt_accepted')) AS has_delivery \
             FROM execution e \
             WHERE e.execution_id = $1 AND e.infrastructure_state = 'accepted' \
               AND e.binding_epoch IS NULL AND e.runner_id IS NULL AND e.release_id IS NULL \
             FOR UPDATE OF e SKIP LOCKED \
         ) \
         INSERT INTO execution_allocation_outbox (execution_id, state, completed_at) \
         SELECT execution_id, CASE WHEN has_delivery THEN 'completed' ELSE 'pending' END, \
             CASE WHEN has_delivery THEN now() ELSE NULL END \
         FROM candidate \
         ON CONFLICT (execution_id) DO NOTHING",
        )
        .bind(payload.execution_id)
        .execute(&mut *tx)
        .await
        .map_err(SemApiError::storage)?;
        let accepted_at = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
            "SELECT accepted_at FROM inbox WHERE request_id = $1",
        )
        .bind(envelope.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(SemApiError::storage)?;
        (
            envelope.message_id,
            payload.execution_id,
            Acceptance::Accepted,
            accepted_at,
        )
    } else {
        // Legacy rows created before migration 0009 have a NULL hash. Reconstruct
        // the semantic payload from the immutable execution row once, then persist
        // the canonical hash so old retries remain idempotent.
        let existing = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Option<Vec<u8>>,
                chrono::DateTime<chrono::Utc>,
                String,
                String,
                String,
                serde_json::Value,
            ),
        >(
            "SELECT i.message_id, i.execution_id, i.payload_hash, i.accepted_at, \
             e.prompt_content_type, e.prompt_body, e.harness_profile, e.runner_requirements \
             FROM inbox i JOIN execution e ON e.execution_id = i.execution_id \
             WHERE i.request_id = $1 FOR UPDATE OF i",
        )
        .bind(envelope.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(SemApiError::storage)?;
        let Some((
            original_message_id,
            original_execution_id,
            stored_hash,
            accepted_at,
            prompt_content_type,
            prompt_body,
            harness_profile,
            runner_requirements,
        )) = existing
        else {
            return Err(SemApiError::idempotency_conflict());
        };
        let effective_hash = match stored_hash {
            Some(hash) => hash,
            None => {
                let legacy_payload = serde_json::json!({
                    "execution_id": original_execution_id,
                    "prompt": {
                        "content_type": prompt_content_type,
                        "body": prompt_body
                    },
                    "harness_profile": harness_profile,
                    "runner_requirements": runner_requirements
                });
                let hash = canonical_payload_hash(&legacy_payload)?;
                sqlx::query("UPDATE inbox SET payload_hash = $2 WHERE request_id = $1")
                    .bind(envelope.request_id)
                    .bind(hash.as_slice())
                    .execute(&mut *tx)
                    .await
                    .map_err(SemApiError::storage)?;
                hash
            }
        };
        if effective_hash.as_slice() != payload_hash.as_slice() {
            return Err(SemApiError::idempotency_conflict());
        }
        // Repair a missing legacy allocation row without changing the accepted
        // execution identity. Released/bound executions are deliberately excluded.
        // An execution that already carries an active delivery (queued/delivered/
        // receipt_accepted) is repaired as completed — the same semantics as
        // reconcile_one_missing_outbox — so the allocator never creates a second
        // delivery for it. SKIP LOCKED defers to a concurrent release/claim; the
        // allocator's reconciliation pass is the durable backstop.
        sqlx::query(
            "WITH candidate AS ( \
             SELECT e.execution_id, EXISTS (SELECT 1 FROM execution_delivery d \
                 WHERE d.execution_id = e.execution_id \
                   AND d.state IN ('queued', 'delivered', 'receipt_accepted')) AS has_delivery \
             FROM execution e \
             WHERE e.execution_id = $1 AND e.infrastructure_state = 'accepted' \
               AND e.binding_epoch IS NULL AND e.runner_id IS NULL AND e.release_id IS NULL \
             FOR UPDATE OF e SKIP LOCKED \
         ) \
         INSERT INTO execution_allocation_outbox (execution_id, state, completed_at) \
         SELECT execution_id, CASE WHEN has_delivery THEN 'completed' ELSE 'pending' END, \
             CASE WHEN has_delivery THEN now() ELSE NULL END \
         FROM candidate \
         ON CONFLICT (execution_id) DO NOTHING",
        )
        .bind(original_execution_id)
        .execute(&mut *tx)
        .await
        .map_err(SemApiError::storage)?;
        (
            original_message_id,
            original_execution_id,
            Acceptance::Duplicate,
            accepted_at,
        )
    };

    tx.commit().await.map_err(SemApiError::storage)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ExecutionAcceptanceEnvelope {
            message_id,
            request_id: envelope.request_id,
            execution_id,
            acceptance,
            accepted_at,
        }),
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// GET /internal/sem/v1/executions/{id} — 快照 + ETag
// ---------------------------------------------------------------------------

fn etag_for(execution_id: Uuid, version: i64) -> String {
    format!("\"{execution_id}-v{version}\"")
}

async fn get_execution(
    State(state): State<Arc<SemState>>,
    axum::extract::Path(execution_id): axum::extract::Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, SemApiError> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<i64>,
            Option<uuid::Uuid>,
            chrono::DateTime<chrono::Utc>,
            i64,
        ),
    >(
        "SELECT infrastructure_state, binding_epoch, runner_id, observed_at, version \
         FROM execution WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(SemApiError::storage)?;
    let Some((infrastructure_state, binding_epoch, runner_id, observed_at, version)) = row else {
        return Err(SemApiError::not_found(execution_id));
    };
    let etag = etag_for(execution_id, version);
    if header_value(&headers, HEADER_IF_NONE_MATCH).as_deref() == Some(etag.as_str()) {
        return Ok((StatusCode::NOT_MODIFIED, [(HEADER_ETAG, etag)]).into_response());
    }
    let snapshot = ExecutionSnapshotEnvelope {
        execution_id,
        infrastructure_state: parse_state(&infrastructure_state)?,
        binding_epoch: binding_epoch.map(|v| v as u64),
        runner_id,
        delivery_id: None,
        observed_at,
        version: version as u64,
    };
    Ok((StatusCode::OK, [(HEADER_ETAG, etag)], Json(snapshot)).into_response())
}

fn parse_state(state: &str) -> Result<InfrastructureState, SemApiError> {
    match state {
        "accepted" => Ok(InfrastructureState::Accepted),
        "release_requested" => Ok(InfrastructureState::ReleaseRequested),
        other => Err(SemApiError::storage_msg(format!("unknown state {other}"))),
    }
}

// ---------------------------------------------------------------------------
// POST /internal/sem/v1/executions/{id}/release — binding-fenced 释放
// ---------------------------------------------------------------------------

async fn request_release(
    State(state): State<Arc<SemState>>,
    axum::extract::Path(execution_id): axum::extract::Path<Uuid>,
    body: Bytes,
) -> Result<Response, SemApiError> {
    let envelope: idevance_sem_protocol::PlatformRequestEnvelope<ExecutionReleaseRequest> =
        serde_json::from_slice(&body).map_err(|e| SemApiError::validation(&e.to_string()))?;
    if envelope.schema_version != SCHEMA_VERSION_V1
        || envelope.message_type != MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED
    {
        return Err(SemApiError::validation(
            "unsupported message_type/schema_version",
        ));
    }
    // 路径中的 execution_id 必须与 payload 一致（fencing 锚点唯一）。
    let payload_execution_id = match &envelope.payload {
        ExecutionReleaseRequest::Unbound(u) => u.execution_id,
        ExecutionReleaseRequest::Bound(b) => b.execution_id,
    };
    if payload_execution_id != execution_id {
        return Err(SemApiError::validation(
            "path/payload execution_id mismatch",
        ));
    }

    let mut tx = state.pool.begin().await.map_err(SemApiError::storage)?;
    let row = sqlx::query_as::<_, (String, Option<i64>, Option<Uuid>, Option<Uuid>, i64)>(
        "SELECT infrastructure_state, binding_epoch, runner_id, release_id, version \
         FROM execution WHERE execution_id = $1 FOR UPDATE",
    )
    .bind(execution_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(SemApiError::storage)?;
    let Some((infrastructure_state, binding_epoch, _runner_id, existing_release, _version)) = row
    else {
        tx.rollback().await.ok();
        return Err(SemApiError::not_found(execution_id));
    };

    // 幂等：同一执行重复 release → echo 原 disposition。
    if let Some(release_id) = existing_release {
        let (disposition, original_release_id): (String, Uuid) = sqlx::query_as(
            "SELECT disposition, release_id FROM release_log WHERE execution_id = $1",
        )
        .bind(execution_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(SemApiError::storage)?;
        let _ = release_id;
        tx.commit().await.ok();
        let acceptance = ReleaseAcceptanceEnvelope {
            message_id: envelope.message_id,
            request_id: envelope.request_id,
            execution_id,
            release_id: original_release_id,
            acceptance: Acceptance::Duplicate,
            release_disposition: serde_disposition(&disposition)?,
            accepted_at: chrono::Utc::now(),
        };
        return Ok((StatusCode::ACCEPTED, Json(acceptance)).into_response());
    }
    let _ = infrastructure_state;

    // Fencing 裁决：unbound release 只在无绑定时受理（否则 dispatch 已赢，
    // 409 + actual epoch）；bound release 校验 epoch 精确匹配（412 失配）。
    let (disposition, new_state) = match (&envelope.payload, binding_epoch) {
        (ExecutionReleaseRequest::Unbound(_), None) => (
            ReleaseDisposition::UnboundReleaseFenced,
            "release_requested",
        ),
        (ExecutionReleaseRequest::Unbound(_), Some(epoch)) => {
            return Err(SemApiError::dispatch_wins(epoch as u64, execution_id));
        }
        (
            ExecutionReleaseRequest::Bound(idevance_sem_protocol::BoundReleaseRequest {
                expected_binding:
                    idevance_sem_protocol::ExpectedBindingBound::Bound {
                        binding_epoch: expected,
                    },
                ..
            }),
            Some(current),
        ) if *expected == current as u64 => (
            ReleaseDisposition::BoundReleaseAccepted,
            "release_requested",
        ),
        (ExecutionReleaseRequest::Bound(_), _) => {
            return Err(SemApiError::stale_binding_epoch());
        }
    };

    let release_id = Uuid::new_v4();
    // 数据通道接线（R2-03 release 栅栏；RUNNER-SEM-DATA-CHANNEL-V1-DRAFT
    // section 8.2）：release 与 claim 以投递行锁串行化，两序都安全——
    // - release 先赢：queued 投递直接终结为 retracted（平台已释放、永不
    //   派发，C3 计算机槽位同时释放）；delivered/receipt_accepted 打
    //   release_requested_at，Runner 下一次 poll 恰一次取到 release 指令。
    // - claim 先赢：queued 已不在，delivered 打标路径不变。
    // 无投递时为空操作（unbound release 场景，Runner 从未收到执行）。
    // Global lock order for D-1: execution (already FOR UPDATE) → allocation outbox → delivery.
    // Cancel the durable allocation intent before touching queued delivery rows so
    // no worker can resurrect a release-fenced execution.
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'cancelled', completed_at = NULL, \
         lease_owner = NULL, lease_expires_at = NULL, updated_at = now() \
         WHERE execution_id = $1 AND state <> 'cancelled'",
    )
    .bind(execution_id)
    .execute(&mut *tx)
    .await
    .map_err(SemApiError::storage)?;

    let _ = sqlx::query(
        "UPDATE execution_delivery SET state = 'retracted' \
         WHERE execution_id = $1 AND release_requested_at IS NULL AND state = 'queued'",
    )
    .bind(execution_id)
    .execute(&mut *tx)
    .await
    .map_err(SemApiError::storage)?;
    let _ = sqlx::query(
        "UPDATE execution_delivery SET release_requested_at = now() \
         WHERE execution_id = $1 AND release_requested_at IS NULL \
         AND state IN ('delivered', 'receipt_accepted')",
    )
    .bind(execution_id)
    .execute(&mut *tx)
    .await
    .map_err(SemApiError::storage)?;
    sqlx::query(
        "INSERT INTO release_log (release_id, execution_id, disposition) VALUES ($1, $2, $3)",
    )
    .bind(release_id)
    .bind(execution_id)
    .bind(disposition_str(disposition))
    .execute(&mut *tx)
    .await
    .map_err(SemApiError::storage)?;
    sqlx::query(
        "UPDATE execution SET release_id = $1, infrastructure_state = $2, \
         observed_at = now(), version = version + 1 WHERE execution_id = $3",
    )
    .bind(release_id)
    .bind(new_state)
    .bind(execution_id)
    .execute(&mut *tx)
    .await
    .map_err(SemApiError::storage)?;
    tx.commit().await.map_err(SemApiError::storage)?;

    Ok((
        StatusCode::ACCEPTED,
        Json(ReleaseAcceptanceEnvelope {
            message_id: envelope.message_id,
            request_id: envelope.request_id,
            execution_id,
            release_id,
            acceptance: Acceptance::Accepted,
            release_disposition: disposition,
            accepted_at: chrono::Utc::now(),
        }),
    )
        .into_response())
}

fn disposition_str(d: ReleaseDisposition) -> &'static str {
    match d {
        ReleaseDisposition::BoundReleaseAccepted => "bound_release_accepted",
        ReleaseDisposition::UnboundReleaseFenced => "unbound_release_fenced",
    }
}

fn serde_disposition(s: &str) -> Result<ReleaseDisposition, SemApiError> {
    match s {
        "bound_release_accepted" => Ok(ReleaseDisposition::BoundReleaseAccepted),
        "unbound_release_fenced" => Ok(ReleaseDisposition::UnboundReleaseFenced),
        other => Err(SemApiError::storage_msg(format!(
            "unknown disposition {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// API 错误 → 契约错误信封（客户端按 status+code 分类）
// ---------------------------------------------------------------------------

struct SemApiError {
    status: StatusCode,
    // Box：ProtocolErrorEnvelope 近 170 字节，直接内联会触发 clippy::result_large_err
    //（-D warnings 下为 error）；此错误即转 Response，堆分配无碍。
    envelope: Box<ProtocolErrorEnvelope>,
}

impl SemApiError {
    fn validation(detail: &str) -> Self {
        Self::error(
            StatusCode::BAD_REQUEST,
            "PAYLOAD_INVALID",
            ProtocolErrorClass::Protocol,
            detail,
        )
    }
    fn not_found(execution_id: Uuid) -> Self {
        let mut e = Self::error(
            StatusCode::NOT_FOUND,
            "EXECUTION_UNKNOWN",
            ProtocolErrorClass::Protocol,
            "execution unknown to SEM",
        );
        e.envelope.error.execution_id = Some(execution_id);
        e
    }
    fn idempotency_conflict() -> Self {
        Self::error(
            StatusCode::CONFLICT,
            "IDEMPOTENCY_CONFLICT",
            ProtocolErrorClass::Conflict,
            "request_id was already used with a different semantic execution payload",
        )
    }
    fn dispatch_wins(actual_binding_epoch: u64, execution_id: Uuid) -> Self {
        let mut e = Self::error(
            StatusCode::CONFLICT,
            "BINDING_ALREADY_ESTABLISHED",
            ProtocolErrorClass::Conflict,
            "unbound release fenced: dispatch established a binding",
        );
        e.envelope.error.binding_epoch = Some(actual_binding_epoch);
        e.envelope.error.execution_id = Some(execution_id);
        e
    }
    fn stale_binding_epoch() -> Self {
        Self::error(
            StatusCode::PRECONDITION_FAILED,
            "STALE_BINDING_EPOCH",
            ProtocolErrorClass::Conflict,
            "expected binding epoch does not match the current binding",
        )
    }
    fn storage(err: sqlx::Error) -> Self {
        tracing::error!(error = %err, "sem storage failure");
        Self::storage_msg("internal storage failure".to_string())
    }
    fn storage_msg(detail: String) -> Self {
        tracing::error!(detail = %detail, "sem storage failure");
        Self::error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SEM_STORAGE_FAILED",
            ProtocolErrorClass::Transient,
            "internal storage failure",
        )
    }
    fn error(status: StatusCode, code: &str, class: ProtocolErrorClass, detail: &str) -> Self {
        Self {
            status,
            envelope: Box::new(ProtocolErrorEnvelope {
                message_id: None,
                in_reply_to: None,
                error: ProtocolError {
                    code: code.to_string(),
                    class,
                    retryable: status.is_server_error(),
                    retry_after_ms: None,
                    detail: detail.to_string(),
                    execution_id: None,
                    expected_sequence: None,
                    binding_epoch: None,
                },
            }),
        }
    }
}

impl IntoResponse for SemApiError {
    fn into_response(self) -> Response {
        (self.status, Json(*self.envelope)).into_response()
    }
}
