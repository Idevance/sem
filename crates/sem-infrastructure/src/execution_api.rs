//! Platform↔SEM 执行通道 API（`/internal/sem/v1`）。
//!
//! 契约镜像 `idevance-sem-protocol` 0.1.0 + SDK `SemClient` 三操作：
//! - `POST /executions` — Inbox 幂等受理（202 + `ExecutionAcceptanceEnvelope`）
//! - `GET  /executions/{id}` — 快照 + ETag/`If-None-Match`（304 分支）
//! - `POST /executions/{id}/release` — binding-fenced 释放（202/409/412/404）
//!
//! 生命周期状态映射（DEV-TASK-162）：`infrastructure_state` 随交付/执行
//! 生命周期在同事务推进——受理 accepted → claim 绑定 bound → 回执
//! starting → observation started running / exited exited；release 受理
//! released / released_unbound。推进点在 allocator / runner 数据通道
//! （claim/receipt/observation）；本文件的 release 受理是终态落点。单调
//! 守卫 `sem_execution_state_rank`（迁移 0018）保证只进不退。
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
    BOOTSTRAP_INSTRUCTION_PROFILE_V1, MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED,
    MESSAGE_TYPE_EXECUTION_REQUESTED, SCHEMA_VERSION_V1,
};
use idevance_sem_sdk::{HttpRequestVerifier, IncomingRequestContext, OutgoingResponseContext};
use sem_protocol::runner_install as rinst;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use std::sync::Arc;

use crate::identity::credential_vault::credential_fingerprint;
use crate::state::SemState;

/// 请求体上限（4 MiB；413 走未验证通道，客户端按 fail-closed 处理）。
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// 执行路径凭据值上限（8 KiB；135 `InstallCredential.value` 先例同值）。
const EXECUTION_CREDENTIAL_VALUE_MAX_BYTES: usize = 8 * 1024;
/// 凭据 key_id / MCP server_name 上限（135 铸造先例同值：1..128 字符）。
const EXECUTION_NAME_MAX_CHARS: usize = 128;
/// MCP 注册 header 名上限（135 兑换面 DB CHECK 同值：1..64）。
const EXECUTION_HEADER_NAME_MAX_CHARS: usize = 64;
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

// ---------------------------------------------------------------------------
// POST /internal/sem/v1/executions — Inbox 幂等受理
// ---------------------------------------------------------------------------

/// `bootstrap` + `credential` 成对校验产物（NULL 列集 = Absent，legacy 形态）。
struct ValidatedBootstrap {
    instruction_profile: String,
    launch_metadata: serde_json::Value,
    mcp_registration: serde_json::Value,
    credential_blob: Vec<u8>,
    credential_key_id: String,
    credential_fingerprint: String,
}

/// PLATFORM-001 0.3 §3.1/§3A-2 受理校验（D27-2/D27-3/D27-10）：
/// - `bootstrap` 与 `credential` 成对在场（成对缺席 = legacy，零变化）；
/// - `bootstrap_reference` v1 = execution_id 同值（UUID 字符串）；
/// - `instruction_profile` v1 词表单值（未知 → 400 fail-closed）；
/// - `launch_metadata` v1 = 空对象（allowlist 空）；
/// - credential 形态按 135 先例最小适配（kind 词表 / 值 ≤8KiB / 注册字段）。
///
/// vault 缺席时含 credential 的提交 fail-closed（无法证明加密落库即拒绝）。
fn validate_bootstrap_pair(
    payload: &ExecutionRequest,
    vault: Option<&crate::identity::credential_vault::CredentialVault>,
) -> Result<Option<ValidatedBootstrap>, SemApiError> {
    let missing_vault = || SemApiError::vault_unavailable();
    match (&payload.bootstrap, &payload.credential) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(SemApiError::validation(
            "bootstrap requires the paired credential member (D27-10 ticket source)",
        )),
        (None, Some(_)) => Err(SemApiError::validation(
            "credential requires the paired bootstrap member",
        )),
        (Some(bootstrap), Some(credential)) => {
            let reference = Uuid::parse_str(&bootstrap.bootstrap_reference).map_err(|_| {
                SemApiError::validation("bootstrap.bootstrap_reference must be a UUID string")
            })?;
            if reference != payload.execution_id {
                return Err(SemApiError::validation(
                    "bootstrap.bootstrap_reference must equal execution_id in v1 (D27-2)",
                ));
            }
            if bootstrap.instruction_profile != BOOTSTRAP_INSTRUCTION_PROFILE_V1 {
                return Err(SemApiError::validation(
                    "bootstrap.instruction_profile is outside the v1 vocabulary (D27-3)",
                ));
            }
            if !bootstrap.launch_metadata.is_empty() {
                return Err(SemApiError::validation(
                    "bootstrap.launch_metadata must be the empty object in v1",
                ));
            }
            if credential.value.is_empty()
                || credential.value.len() > EXECUTION_CREDENTIAL_VALUE_MAX_BYTES
            {
                return Err(SemApiError::validation(
                    "credential.value must be 1..8192 bytes",
                ));
            }
            let key_id = credential.key_id.trim();
            if key_id.is_empty() || key_id.chars().count() > EXECUTION_NAME_MAX_CHARS {
                return Err(SemApiError::validation(
                    "credential.key_id must be 1..128 characters",
                ));
            }
            validate_mcp_registration(&credential.mcp_registration)?;
            let Some(vault) = vault else {
                return Err(missing_vault());
            };
            let credential_blob = vault.encrypt(&credential.value).map_err(|error| {
                tracing::error!(error = %error, "execution credential encrypt failed");
                SemApiError::storage_msg("credential vault failure".to_string())
            })?;
            Ok(Some(ValidatedBootstrap {
                instruction_profile: bootstrap.instruction_profile.clone(),
                launch_metadata: serde_json::to_value(&bootstrap.launch_metadata).map_err(
                    |error| SemApiError::validation(&format!("launch_metadata: {error}")),
                )?,
                mcp_registration: serde_json::to_value(&credential.mcp_registration).map_err(
                    |error| SemApiError::validation(&format!("mcp_registration: {error}")),
                )?,
                credential_blob,
                credential_key_id: key_id.to_owned(),
                credential_fingerprint: credential_fingerprint(&credential.value),
            }))
        }
    }
}

/// MCP 注册字段校验（135 兑换面同强度：server_name 1..128、header_name
/// 字符集与 1..64、url 无 query/fragment 的 http/https URI）。
fn validate_mcp_registration(
    registration: &idevance_sem_protocol::ExecutionMcpRegistration,
) -> Result<(), SemApiError> {
    let server_name = registration.server_name.trim();
    if server_name.is_empty() || server_name.chars().count() > EXECUTION_NAME_MAX_CHARS {
        return Err(SemApiError::validation(
            "credential.mcp_registration.server_name must be 1..128 characters",
        ));
    }
    if registration.header_name.is_empty()
        || registration.header_name.chars().count() > EXECUTION_HEADER_NAME_MAX_CHARS
        || !registration
            .header_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(SemApiError::validation(
            "credential.mcp_registration.header_name must match [A-Za-z0-9-]{1,64}",
        ));
    }
    if !rinst::is_plain_http_url(&registration.url) {
        return Err(SemApiError::validation(
            "credential.mcp_registration.url must be an http/https URI without query or fragment",
        ));
    }
    Ok(())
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
    let bootstrap = validate_bootstrap_pair(payload, state.vault.as_deref())?;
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
             prompt_content_type, prompt_body, harness_profile, runner_requirements, correlation_id, \
             bootstrap_instruction_profile, bootstrap_launch_metadata, bootstrap_mcp_registration, \
             credential_blob, credential_key_id, credential_fingerprint) \
             VALUES ($1, 'accepted', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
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
        .bind(bootstrap.as_ref().map(|b| b.instruction_profile.as_str()))
        .bind(bootstrap.as_ref().map(|b| b.launch_metadata.clone()))
        .bind(bootstrap.as_ref().map(|b| b.mcp_registration.clone()))
        .bind(bootstrap.as_ref().map(|b| b.credential_blob.as_slice()))
        .bind(bootstrap.as_ref().map(|b| b.credential_key_id.as_str()))
        .bind(bootstrap.as_ref().map(|b| b.credential_fingerprint.as_str()))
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

/// 快照投影词表（DEV-TASK-162）：DB 生命周期词表全量映射 wire 枚举；
/// 快照与 ai-pm sync 谓词的联合语义见 PLATFORM-001 §3.3/§8 增量登记。
fn parse_state(state: &str) -> Result<InfrastructureState, SemApiError> {
    match state {
        "accepted" => Ok(InfrastructureState::Accepted),
        "bound" => Ok(InfrastructureState::Bound),
        "starting" => Ok(InfrastructureState::Starting),
        "running" => Ok(InfrastructureState::Running),
        "exited" => Ok(InfrastructureState::Exited),
        "release_requested" => Ok(InfrastructureState::ReleaseRequested),
        "released" => Ok(InfrastructureState::Released),
        "released_unbound" => Ok(InfrastructureState::ReleasedUnbound),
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
    // release 受理即 execution 终态（DEV-TASK-162）：bound_release_accepted
    // → released；unbound_release_fenced → released_unbound（两态秩同为 5，
    // 均为终态；ai-pm classify 同映射 MarkFailed(sem_released_externally)）。
    // release_requested 为 0001 遗留词，继续可读、不再新写。
    let (disposition, new_state) = match (&envelope.payload, binding_epoch) {
        (ExecutionReleaseRequest::Unbound(_), None) => {
            (ReleaseDisposition::UnboundReleaseFenced, "released_unbound")
        }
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
        ) if *expected == current as u64 => (ReleaseDisposition::BoundReleaseAccepted, "released"),
        (ExecutionReleaseRequest::Bound(_), _) => {
            return Err(SemApiError::stale_binding_epoch());
        }
    };

    let release_id = Uuid::new_v4();
    // 数据通道接线（R2-03 release 栅栏；RUNNER-SEM-DATA-CHANNEL-V1-DRAFT
    // section 8.2）：release 与 claim 以投递行锁串行化，两序都安全——
    // - release 先赢：queued 投递直接终结为 retracted（平台已释放、永不
    //   派发）；delivered/receipt_accepted 同样终结为 retracted 并打
    //   release_requested_at（平台释放即交付终结：release_log + 打标时间
    //   承载 tagged fact，Runner 无需伪造 observation；C3 计算机槽位立即
    //   释放，否则 bootstrap 失败后被释放的 Runner 将被 uq_delivery_active_
    //   per_computer 与 allocator 排除谓词永久排除）。release 指令仍经
    //   poll 恰一次交接（release_delivered_at；交接谓词含 release-pending
    //   的 retracted 投递）。
    // - claim 先赢：queued 已不在，delivered/receipt_accepted 终结路径不变。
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
    // 已派发（delivered/receipt_accepted）投递：平台释放即交付终结——
    // 终态 retracted + release_requested_at 打标（release_log 承载 tagged
    // fact；release_requested_at 同时是 release 终态与 pre-claim retracted
    // 的区分锚点）。release 指令仍恰一次交接（见 poll 交接谓词）。
    let _ = sqlx::query(
        "UPDATE execution_delivery SET state = 'retracted', release_requested_at = now() \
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
    // release 受理与 execution 终态同事务（DEV-TASK-162 单调守卫）：秩
    // 比较保证迟到的生命周期事件永不回退已受理的 release 终态。
    sqlx::query(
        "UPDATE execution SET release_id = $1, infrastructure_state = $2, \
         observed_at = now(), version = version + 1 \
         WHERE execution_id = $3 \
           AND sem_execution_state_rank(infrastructure_state) \
             < sem_execution_state_rank($2)",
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
    /// 凭据保险库未配置：bootstrap 提交无法证明加密落库 → 503 fail-closed
    ///（可重试；配置 `SEM_INSTALL_CREDENTIAL_KEY` 后恢复）。
    fn vault_unavailable() -> Self {
        Self::error(
            StatusCode::SERVICE_UNAVAILABLE,
            "BOOTSTRAP_VAULT_UNAVAILABLE",
            ProtocolErrorClass::Transient,
            "credential vault is not configured; bootstrap acceptance is unavailable",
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
