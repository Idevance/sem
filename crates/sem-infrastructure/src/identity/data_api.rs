//! Runner Data Channel HTTP API（`/internal/runner/v1/data/*`）。
//!
//! 契约：`docs/protocol/RUNNER-SEM-DATA-CHANNEL-V1-DRAFT.md`（owner 批准的
//! 方案 A）。复用身份通道的 gate（传输门禁 + Host 逐字节 authority 边界），
//! 会话经 PoP（purpose=data_session）签发，服务端会话行绑定 key_version，
//! 轮换后旧版本会话失效。
//!
//! §4.1 不确定性原则的实现约束：本模块没有任何路径会把心跳缺失/会话过期/
//! 资源过期写成进程退出事实；观测是唯一的进程事实来源，uncertain 永远
//! 非终结。
//!
//! 生命周期状态映射（DEV-TASK-162）：claim 绑定 → bound、回执受理 →
//! starting、observation started → running / exited → exited，均与触发
//! 事实同事务落库，经 `sem_execution_state_rank`（迁移 0018）秩守卫单调
//! 推进（迟到/重放事件不回退）。uncertain 不推进任何状态。
//!
//! R2 整改（docs/reviews/SEM_SECURITY_REVIEW.md）：
//! - R2-01：claim 事务同事务填充 `execution.runner_id/binding_epoch`（§8.1）；
//! - R2-02：完整 §12 资格谓词下沉 claim 事务，长轮询每拍重验
//!   session/runner/key（FOR SHARE 与撤销/轮换串行化），失效立即终止长轮询；
//! - R2-04：签发单事务（challenge 消费 + session 行 + 审计行同生共死），
//!   同 request_id 异 payload 明确 409；
//! - R2-05：资源报告 Field 语义校验 + keep-last-N 保留。

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use idevance_sem_protocol::ProtocolErrorClass;
use sem_protocol::runner_data::{
    self as rd, DataSessionPayload, DataSessionResult, DeliveryReceiptPayload,
    DeliveryReceiptResult, ExecutionObservationPayload, ExecutionObservationResult,
    ExecutionPollPayload, ExecutionPollResult, HeartbeatPayload, HeartbeatResult,
    ObservationDisposition, ObservationType, ReceiptDisposition, ReleaseOffer,
    ResourceReportPayload, ResourceReportResult,
};
use sem_protocol::runner_identity::{self as ri};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use super::runner_api::{
    error_response, DataDispatchPolicy, RunnerChannelState, VerifiedAuthority,
};
use super::store::PgIdentityTx;
use sem_application::identity_ports::{ChallengeRow, IdentityPorts, IdentityTx};
use sem_domain::{
    challenge_usable, ChallengeFact, ChallengePurpose as DomainPurpose, IdentityError,
};

pub const DATA_API_PREFIX: &str = "/internal/runner/v1/data";
const HEADER_RUNNER_SESSION: &str = "x-sem-runner-session";
const DATA_SESSION_TTL_SECONDS: i64 = 600;
/// 长轮询的内部重查间隔。
const POLL_RECHECK_INTERVAL: Duration = Duration::from_millis(300);

/// gate 校验会话后放入 extensions 的凭证；handler 只从这里取。
#[derive(Debug, Clone)]
pub struct VerifiedDataSession {
    pub session_id: Uuid,
    pub runner_id: Uuid,
    pub computer_id: Uuid,
    pub key_version: i64,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// 数据通道路由：只挂会话中间件；外层传输 gate（mode/authority）由
/// `runner_api::router` 统一施加，保证与身份通道同一套门禁。
pub(crate) fn data_routes(state: Arc<RunnerChannelState>) -> axum::Router<Arc<RunnerChannelState>> {
    // sessions 走 PoP 签发，不能套会话层；其余五个端点全部要求会话头。
    let protected = Router::new()
        .route(
            &format!("{DATA_API_PREFIX}/heartbeats"),
            post(heartbeat_endpoint),
        )
        .route(
            &format!("{DATA_API_PREFIX}/resource-reports"),
            post(resource_report_endpoint),
        )
        .route(
            &format!("{DATA_API_PREFIX}/executions/poll"),
            post(poll_endpoint),
        )
        .route(
            &format!("{DATA_API_PREFIX}/executions/receipts"),
            post(receipt_endpoint),
        )
        .route(
            &format!("{DATA_API_PREFIX}/executions/observations"),
            post(observation_endpoint),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_data_session,
        ));
    Router::new()
        .route(
            &format!("{DATA_API_PREFIX}/sessions"),
            post(session_endpoint),
        )
        .merge(protected)
}

pub(crate) async fn require_data_session(
    State(state): State<Arc<RunnerChannelState>>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let mut values = request.headers().get_all(HEADER_RUNNER_SESSION).iter();
    let session_id = match (values.next(), values.next()) {
        (Some(value), None) => value
            .to_str()
            .ok()
            .and_then(|raw| Uuid::parse_str(raw.trim()).ok()),
        _ => None,
    };
    let Some(session_id) = session_id else {
        return data_error(
            StatusCode::UNAUTHORIZED,
            rd_code::SESSION_UNKNOWN,
            "missing or malformed data-channel session header",
        );
    };
    let now = chrono::Utc::now();
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            Uuid,
            i64,
            chrono::DateTime<chrono::Utc>,
            bool,
            bool,
            Option<chrono::DateTime<chrono::Utc>>,
        ),
    >(
        "SELECT s.session_id, s.runner_id, s.computer_id, s.key_version, s.expires_at, \
         (r.status = 'active'), (c.status = 'active'), s.revoked_at \
         FROM runner_data_session s JOIN runner r ON r.runner_id = s.runner_id \
         JOIN computer c ON c.computer_id = s.computer_id \
         WHERE s.session_id = $1",
    )
    .bind(session_id)
    .fetch_optional(&state.pool)
    .await;
    let Ok(Some((
        sid,
        runner_id,
        computer_id,
        key_version,
        expires_at,
        runner_active,
        computer_active,
        revoked_at,
    ))) = row
    else {
        return data_error(
            StatusCode::UNAUTHORIZED,
            rd_code::SESSION_UNKNOWN,
            "data-channel session unknown",
        );
    };
    if !runner_active {
        return data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "runner registration is not active",
        );
    }
    if !computer_active {
        return data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "computer registration is not active",
        );
    }
    // 撤销即失效：revoked_at 一经置位（轮换事务/管理撤销），任何后续使用
    // 都拒绝且不可恢复（协议 §5/§6.2，fail-closed）。
    if revoked_at.is_some() {
        return data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "data-channel session has been revoked",
        );
    }
    // key_version 绑定：轮换提交后旧会话立即失效（协议 §2/§6.2）。
    let current_version: Option<i64> =
        sqlx::query_scalar("SELECT current_key_version FROM runner WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_optional(&state.pool)
            .await
            .ok()
            .flatten();
    if current_version != Some(key_version) {
        return data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "session was bound to a superseded key version",
        );
    }
    if expires_at <= now {
        return data_error(
            StatusCode::GONE,
            rd_code::SESSION_EXPIRED,
            "data-channel session expired; issue a new one",
        );
    }
    let _ =
        sqlx::query("UPDATE runner_data_session SET last_seen_at = now() WHERE session_id = $1")
            .bind(sid)
            .execute(&state.pool)
            .await;
    request.extensions_mut().insert(VerifiedDataSession {
        session_id: sid,
        runner_id,
        computer_id,
        key_version,
        expires_at,
    });
    next.run(request).await
}

// ---------------------------------------------------------------------------
// POST /data/sessions（PoP 签发；幂等锚点 request_id + payload hash）
// ---------------------------------------------------------------------------

async fn session_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(verified_authority): Extension<VerifiedAuthority>,
    body: Bytes,
) -> Response {
    let Ok(envelope) = parse_envelope::<DataSessionPayload>(&body, rd::MT_DATA_SESSION) else {
        return envelope_error();
    };
    let payload_hash = payload_hash(&envelope);
    let ports = state.ports.clone();
    let authority = verified_authority.authority().to_owned();

    // 幂等回执：同 request_id + 同 payload → 原会话（200）。
    if let Ok(Some((sid, issued, expires, key_version, computer, runner))) = sqlx::query_as::<
        _,
        (
            Uuid,
            chrono::DateTime<chrono::Utc>,
            chrono::DateTime<chrono::Utc>,
            i64,
            Uuid,
            Uuid,
        ),
    >(
        "SELECT session_id, issued_at, expires_at, key_version, computer_id, runner_id \
         FROM runner_data_session WHERE request_id = $1 AND payload_hash = $2",
    )
    .bind(envelope.request_id)
    .bind(payload_hash.as_slice())
    .fetch_optional(&state.pool)
    .await
    {
        let result = session_result(
            &ports,
            sid,
            computer,
            runner,
            key_version as u64,
            issued,
            expires,
        );
        return match result {
            Ok(result) => (StatusCode::OK, Json(result)).into_response(),
            Err(err) => identity_error(err),
        };
    }

    // 单事务签发（R2-04 / 任务书 SEM-DATA-01）：PoP 裁决 + challenge 消费 +
    // session 行 + 审计行在**同一**数据库事务内提交——不存在「challenge 已
    // 消费但 session 丢失」的中间态；任何一步失败整体回滚，Runner 用同一
    // 请求体重试即可（challenge 未被消费）。
    let mut itx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(err) => return identity_error(err),
    };
    let draft = match issue_session(&mut itx, &ports, &authority, &envelope).await {
        Err(err) => {
            itx.rollback().await;
            return identity_error(err);
        }
        Ok(None) => {
            itx.rollback().await;
            return data_error(
                StatusCode::UNAUTHORIZED,
                "SIGNATURE_INVALID",
                "proof-of-possession signature invalid",
            );
        }
        Ok(Some(draft)) => draft,
    };
    let transport = super::runner_api::transport_mode(state.mode);
    let insert = sqlx::query_scalar::<_, bool>(
        "INSERT INTO runner_data_session \
         (session_id, runner_id, computer_id, key_version, issued_at, expires_at, \
          transport, request_id, payload_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (request_id) DO NOTHING RETURNING true",
    )
    .bind(draft.session_id)
    .bind(draft.runner_id)
    .bind(draft.computer_id)
    .bind(draft.key_version as i64)
    .bind(draft.issued_at)
    .bind(draft.expires_at)
    .bind(transport)
    .bind(envelope.request_id)
    .bind(payload_hash.as_slice())
    .fetch_optional(itx.inner_tx())
    .await;
    match insert {
        Ok(Some(_)) => {}
        Ok(None) => {
            // request_id 已被占用（并发同锚双提交）：回滚本次尝试——本次消耗
            // 的 challenge 一并恢复，不产生任何副作用。再按 payload_hash 裁决：
            // 同 payload → 200 幂等回执；异 payload → 409 明确拒绝（§10）。
            itx.rollback().await;
            let existing = sqlx::query_as::<
                _,
                (
                    [u8; 32],
                    Uuid,
                    chrono::DateTime<chrono::Utc>,
                    chrono::DateTime<chrono::Utc>,
                    i64,
                    Uuid,
                    Uuid,
                ),
            >(
                "SELECT payload_hash, session_id, issued_at, expires_at, key_version, \
                 computer_id, runner_id FROM runner_data_session WHERE request_id = $1",
            )
            .bind(envelope.request_id)
            .fetch_optional(&state.pool)
            .await;
            let Ok(Some((hash, sid, issued, expires, key_version, computer, runner))) = existing
            else {
                // 对方事务尚未提交：保守拒绝，Runner 稍后重放将命中 200 回执。
                return data_error(
                    StatusCode::CONFLICT,
                    "PAYLOAD_CONFLICT",
                    "concurrent issuance of the same request id is in flight",
                );
            };
            if hash.as_slice() != payload_hash.as_slice() {
                return data_error(
                    StatusCode::CONFLICT,
                    "PAYLOAD_CONFLICT",
                    "replayed request id carries a different payload",
                );
            }
            let result = session_result(
                &ports,
                sid,
                computer,
                runner,
                key_version as u64,
                issued,
                expires,
            );
            return match result {
                Ok(result) => (StatusCode::OK, Json(result)).into_response(),
                Err(err) => identity_error(err),
            };
        }
        Err(err) => {
            tracing::error!(error = %err, "data session insert failed");
            itx.rollback().await;
            return storage_failed();
        }
    }
    // 同事务内写追加式审计（生命周期审计起点；撤销经轮换/管理路径，
    // 其事件由对应动作记录）。
    let audit_row = sem_application::identity_ports::AuditEventRow {
        event_id: ports.ids.new_id(),
        occurred_at: draft.issued_at,
        action: sem_application::identity_ports::audit_actions::DATA_SESSION_ISSUED,
        computer_id: Some(draft.computer_id),
        runner_id: Some(draft.runner_id),
        enrollment_code_id: None,
        key_version: Some(draft.key_version),
        operator: None,
        detail: serde_json::json!({
            "session_id": draft.session_id,
            "transport": transport,
        }),
    };
    if let Err(err) = itx.audit_insert(audit_row).await {
        tracing::error!(error = %err, "data session audit insert failed");
        itx.rollback().await;
        return storage_failed();
    }
    if let Err(err) = itx.commit().await {
        tracing::error!(error = %err, "data session commit failed");
        return storage_failed();
    }
    let result = session_result(
        &ports,
        draft.session_id,
        draft.computer_id,
        draft.runner_id,
        draft.key_version,
        draft.issued_at,
        draft.expires_at,
    );
    match result {
        Ok(result) => (StatusCode::CREATED, Json(result)).into_response(),
        Err(err) => identity_error(err),
    }
}

struct SessionDraft {
    session_id: Uuid,
    computer_id: Uuid,
    runner_id: Uuid,
    key_version: u64,
    issued_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// PoP 校验，全部通过返回会话草稿；签名/身份问题返回 None（401）。
async fn issue_session(
    tx: &mut PgIdentityTx,
    ports: &Arc<IdentityPorts>,
    authority: &str,
    envelope: &ri::RunnerRequestEnvelope<DataSessionPayload>,
) -> Result<Option<SessionDraft>, IdentityError> {
    let now = ports.db_now();
    let payload = &envelope.payload;
    let challenge = tx
        .challenge_lock(payload.challenge_id)
        .await?
        .ok_or(IdentityError::ChallengeUnknown)?;
    if payload.computer_id != challenge.computer_id {
        return Err(IdentityError::ChallengeComputerMismatch);
    }
    if challenge.purpose != DomainPurpose::DataSession {
        return Err(IdentityError::ChallengePurposeMismatch);
    }
    challenge_usable(
        &ChallengeFact {
            expires_at: challenge.expires_at,
            consumed_at: challenge.consumed_at,
        },
        now,
    )?;
    let nonce = decode_nonce(&payload.nonce)?;
    if ports.hasher.hash(&nonce) != challenge.nonce_hash {
        return Ok(None);
    }
    let runner = tx
        .runner_lock_active_by_computer(challenge.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if runner.runner_id != challenge.runner_id {
        return Ok(None);
    }
    let key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if key.key_version != challenge.key_version {
        return Err(IdentityError::StaleKeyVersion {
            expected: challenge.key_version,
            got: key.key_version,
        });
    }
    let envelope_wire = ri::ChallengeEnvelope {
        nonce: payload.nonce.clone(),
        ..challenge_envelope_from_row(&challenge)?
    };
    let message = ri::auth_signed_bytes(&envelope_wire, authority, None)?;
    let signature = decode_signature(&payload.signature)?;
    ports
        .verifier
        .verify(&key.public_key, &message, &signature)?;
    let consumed = tx.challenge_consume(challenge.challenge_id, now).await?;
    if !consumed {
        return Err(IdentityError::ChallengeAlreadyUsed);
    }
    tx.runner_touch_authenticated(runner.runner_id, now).await?;
    Ok(Some(SessionDraft {
        session_id: ports.ids.new_id(),
        computer_id: challenge.computer_id,
        runner_id: runner.runner_id,
        key_version: key.key_version,
        issued_at: now,
        expires_at: now + chrono::Duration::seconds(DATA_SESSION_TTL_SECONDS),
    }))
}

/// 行内只存 nonce 哈希；信封重建后由调用方回填 nonce 明文。
fn challenge_envelope_from_row(row: &ChallengeRow) -> Result<ri::ChallengeEnvelope, IdentityError> {
    Ok(ri::ChallengeEnvelope {
        challenge_id: row.challenge_id,
        purpose: match row.purpose {
            DomainPurpose::Authenticate => ri::ChallengePurpose::Authenticate,
            DomainPurpose::KeyRotation => ri::ChallengePurpose::KeyRotation,
            DomainPurpose::DataSession => ri::ChallengePurpose::DataSession,
        },
        computer_id: row.computer_id,
        runner_id: row.runner_id,
        key_version: row.key_version,
        nonce: String::new(),
        issued_at: unix_seconds(row.issued_at),
        expires_at: unix_seconds(row.expires_at),
    })
}

fn decode_nonce(nonce_b64url: &str) -> Result<[u8; 32], IdentityError> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(nonce_b64url.trim())
        .map_err(|_| IdentityError::NonceMismatch)?;
    bytes.try_into().map_err(|_| IdentityError::NonceMismatch)
}

/// 兼容 std/url-safe、带/无 padding（与身份通道 decode_signature_64 同宽）。
fn decode_signature(value: &str) -> Result<[u8; 64], IdentityError> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(value.trim()) {
            return bytes
                .try_into()
                .map_err(|_| IdentityError::SignatureInvalid);
        }
    }
    Err(IdentityError::SignatureInvalid)
}

fn session_result(
    ports: &Arc<IdentityPorts>,
    session_id: Uuid,
    computer_id: Uuid,
    runner_id: Uuid,
    key_version: u64,
    issued_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> Result<DataSessionResult, IdentityError> {
    let issued = unix_seconds(issued_at);
    let expires = unix_seconds(expires_at);
    let message = rd::data_session_signed_bytes(
        session_id,
        computer_id,
        runner_id,
        key_version,
        issued,
        expires,
    )
    .map_err(|_| IdentityError::SignatureInvalid)?;
    let signature = ports.signer.sign(&message)?;
    Ok(DataSessionResult {
        session_id,
        computer_id,
        runner_id,
        key_version,
        issued_at: issued,
        expires_at: expires,
        session_canonical: String::from_utf8(message[ri::ASSERTION_DOMAIN_PREFIX.len()..].to_vec())
            .map_err(|_| IdentityError::SignatureInvalid)?,
        sem_service: ri::ServiceSignature {
            key_id: ports.signer.key_id().to_owned(),
            signature: b64(&signature),
        },
    })
}

// ---------------------------------------------------------------------------
// 心跳 / 资源
// ---------------------------------------------------------------------------

async fn heartbeat_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) = parse_envelope::<HeartbeatPayload>(&body, rd::MT_DATA_HEARTBEAT) else {
        return envelope_error();
    };
    let now = chrono::Utc::now();
    let payload = &envelope.payload;
    // host_env 长度纪律（additive；IVP-SEM-RUNNER-DATA-001）：任一字段
    // trim 后 >128 字符 → 422，整拍不入库（fail-closed，无部分写入）。
    if let Err(detail) = validate_host_env(payload.host_env.as_ref()) {
        return data_error(StatusCode::UNPROCESSABLE_ENTITY, "PAYLOAD_INVALID", &detail);
    }
    let host_env = payload.host_env.as_ref();
    let upsert = sqlx::query(
        "INSERT INTO runner_heartbeat_state \
         (runner_id, last_beat_at, supervisor_state, accepting_work, draining, \
          active_execution_count, boot_id, runner_monotonic_uptime_ms, transport, \
          host_ip, os_name, os_version, arch) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
         ON CONFLICT (runner_id) DO UPDATE SET \
         last_beat_at = EXCLUDED.last_beat_at, supervisor_state = EXCLUDED.supervisor_state, \
         accepting_work = EXCLUDED.accepting_work, draining = EXCLUDED.draining, \
         active_execution_count = EXCLUDED.active_execution_count, boot_id = EXCLUDED.boot_id, \
         runner_monotonic_uptime_ms = EXCLUDED.runner_monotonic_uptime_ms, \
         host_ip = EXCLUDED.host_ip, os_name = EXCLUDED.os_name, \
         os_version = EXCLUDED.os_version, arch = EXCLUDED.arch, \
         transport = EXCLUDED.transport",
    )
    .bind(session.runner_id)
    .bind(now)
    .bind(supervisor_state_str(payload.supervisor_state))
    .bind(payload.accepting_work)
    .bind(payload.draining)
    .bind(i32::try_from(payload.active_execution_count).unwrap_or(i32::MAX))
    .bind(payload.boot_id)
    .bind(payload.runner_monotonic_uptime_ms.map(|v| v as i64))
    .bind(super::runner_api::transport_mode(state.mode))
    .bind(host_env.and_then(|h| h.ip.clone()))
    .bind(host_env.and_then(|h| h.os.clone()))
    .bind(host_env.and_then(|h| h.os_version.clone()))
    .bind(host_env.and_then(|h| h.arch.clone()))
    .execute(&state.pool)
    .await;
    if let Err(error) = upsert {
        tracing::error!(error = %error, "heartbeat upsert failed");
        return storage_failed();
    }
    let expires = unix_seconds(session.expires_at);
    (
        StatusCode::OK,
        Json(HeartbeatResult {
            received_at: unix_seconds(now),
            session_expires_at: expires,
        }),
    )
        .into_response()
}

/// host_env 字段长度校验（≤128 字符，trim 后裁决）；absent = 未采集，放行。
/// 不做 IP/OS 语义校验——SEM 对上报值保持不透明，原样存储。
fn validate_host_env(host_env: Option<&rd::HostEnv>) -> Result<(), String> {
    const HOST_ENV_MAX_CHARS: usize = 128;
    let Some(host_env) = host_env else {
        return Ok(());
    };
    for (name, value) in [
        ("ip", &host_env.ip),
        ("os", &host_env.os),
        ("os_version", &host_env.os_version),
        ("arch", &host_env.arch),
    ] {
        if let Some(value) = value {
            if value.trim().chars().count() > HOST_ENV_MAX_CHARS {
                return Err(format!("payload.host_env.{name} exceeds 128 characters"));
            }
        }
    }
    Ok(())
}

fn supervisor_state_str(state: rd::SupervisorState) -> &'static str {
    match state {
        rd::SupervisorState::Healthy => "healthy",
        rd::SupervisorState::Degraded => "degraded",
        rd::SupervisorState::Failed => "failed",
        rd::SupervisorState::Unknown => "unknown",
    }
}

async fn resource_report_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) = parse_envelope::<ResourceReportPayload>(&body, rd::MT_DATA_RESOURCE_REPORT)
    else {
        return envelope_error();
    };
    let payload = &envelope.payload;
    let sampled_at = match chrono::DateTime::from_timestamp(payload.sampled_at as i64, 0) {
        Some(ts) => ts,
        None => {
            return data_error(
                StatusCode::BAD_REQUEST,
                "PAYLOAD_INVALID",
                "sampled_at is not a valid unix timestamp",
            )
        }
    };
    // Field 语义校验（R2-05；草案 §9）：每个指标必须是 {"value": number} 或
    // {"unavailable": "<非空 reason>"}；缺失键 = 未采集，绝不伪造零值。
    // 校验与入库都用**原始请求 JSON**——typed DTO 重序列化会把
    // Option=None 变成显式 null，违反「absent metrics are absent keys」。
    let raw: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return envelope_error(),
    };
    let Some(payload_value) = raw.get("payload").cloned() else {
        return data_error(
            StatusCode::BAD_REQUEST,
            "PAYLOAD_INVALID",
            "missing payload",
        );
    };
    if !payload_value.is_object() {
        return data_error(
            StatusCode::BAD_REQUEST,
            "PAYLOAD_INVALID",
            "payload must be an object",
        );
    }
    if let Err(detail) = validate_resource_fields(&payload_value) {
        return data_error(StatusCode::BAD_REQUEST, "PAYLOAD_INVALID", &detail);
    }
    let report_id = Uuid::new_v4();
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    // R3-02（keep-last-N 并发裁剪竞态）：同一 Runner 的并发上报各自事务内
    // INSERT，互见不到对方未提交行，并发 prune 可能合计保留 > N 行。以
    // Runner 行锁（FOR UPDATE）把同一 Runner 的「INSERT + prune + COMMIT」
    // 串行化为一个临界区：锁在 INSERT 之前取得并持有到事务结束，prune 在
    // 锁内看到全部已提交历史；不同 Runner 锁不同行，互不串行化（无全局
    // 锁）。Runner 行是既有行锁事务（轮换/认证/恢复）的首锁，本锁位与之一
    // 致，不引入锁顺序反转；报告行仅由本事务写入/删除，无其他锁竞争者。
    let runner_locked =
        sqlx::query_scalar::<_, i32>("SELECT 1 FROM runner WHERE runner_id = $1 FOR UPDATE")
            .bind(session.runner_id)
            .fetch_optional(&mut *tx)
            .await;
    match runner_locked {
        Ok(Some(_)) => {}
        Err(error) => {
            tracing::error!(error = %error, "resource report runner lock failed");
            tx.rollback().await.ok();
            return storage_failed();
        }
        Ok(None) => {
            // session FK 保证 Runner 存在；未命中为防御性 fail-closed。
            tx.rollback().await.ok();
            return storage_failed();
        }
    }
    let insert = sqlx::query(
        "INSERT INTO runner_resource_report \
         (resource_report_id, runner_id, sampled_at, payload) VALUES ($1, $2, $3, $4)",
    )
    .bind(report_id)
    .bind(session.runner_id)
    .bind(sampled_at)
    .bind(payload_value)
    .execute(&mut *tx)
    .await;
    if let Err(error) = insert {
        tracing::error!(error = %error, "resource report insert failed");
        tx.rollback().await.ok();
        return storage_failed();
    }
    // 有界保留（R2-05；草案 §9 keep-last-N，V1 默认 N=1）：插入后裁剪
    // 更早历史，latest-per-runner 语义由「取最新一行」查询表达。
    let retain = state.dispatch.resource_retain;
    let prune = sqlx::query(
        "DELETE FROM runner_resource_report WHERE runner_id = $1 AND resource_report_id IN ( \
         SELECT resource_report_id FROM runner_resource_report WHERE runner_id = $1 \
         ORDER BY received_at DESC, resource_report_id DESC OFFSET $2)",
    )
    .bind(session.runner_id)
    .bind(retain)
    .execute(&mut *tx)
    .await;
    if let Err(error) = prune {
        tracing::error!(error = %error, "resource report prune failed");
        tx.rollback().await.ok();
        return storage_failed();
    }
    if tx.commit().await.is_err() {
        return storage_failed();
    }
    (
        StatusCode::CREATED,
        Json(ResourceReportResult {
            resource_report_id: report_id,
            received_at: unix_seconds(chrono::Utc::now()),
        }),
    )
        .into_response()
}

/// §9 Field 语义：`{"value": X}`（X = JSON number）或
/// `{"unavailable": "<非空字符串>"}`，恰好一键。cpu/memory/runner_load 为
/// 指标映射（键 → Field）；disks 为数组（元素含 string path + 其余键均为 Field）。
fn validate_resource_fields(payload: &serde_json::Value) -> Result<(), String> {
    fn validate_field(value: &serde_json::Value, where_: &str) -> Result<(), String> {
        let Some(obj) = value.as_object() else {
            return Err(format!(
                "{where_}: metric must be an object with exactly one key"
            ));
        };
        if obj.len() != 1 {
            return Err(format!(
                "{where_}: metric must have exactly one key (\"value\" or \"unavailable\"), got {}",
                obj.len()
            ));
        }
        if let Some(v) = obj.get("value") {
            if !v.is_number() {
                return Err(format!("{where_}: \"value\" must be a JSON number"));
            }
            Ok(())
        } else if let Some(r) = obj.get("unavailable") {
            match r.as_str() {
                Some(reason) if !reason.trim().is_empty() => Ok(()),
                _ => Err(format!(
                    "{where_}: \"unavailable\" must be a non-empty string reason"
                )),
            }
        } else {
            Err(format!(
                "{where_}: metric key must be \"value\" or \"unavailable\""
            ))
        }
    }
    fn validate_metric_map(value: Option<&serde_json::Value>, name: &str) -> Result<(), String> {
        let Some(value) = value else {
            return Ok(());
        };
        let Some(obj) = value.as_object() else {
            return Err(format!("payload.{name} must be an object of metrics"));
        };
        for (key, metric) in obj {
            validate_field(metric, &format!("payload.{name}.{key}"))?;
        }
        Ok(())
    }
    validate_metric_map(payload.get("cpu"), "cpu")?;
    validate_metric_map(payload.get("memory"), "memory")?;
    validate_metric_map(payload.get("runner_load"), "runner_load")?;
    if let Some(disks) = payload.get("disks") {
        let Some(entries) = disks.as_array() else {
            return Err("payload.disks must be an array".into());
        };
        for (index, entry) in entries.iter().enumerate() {
            let Some(obj) = entry.as_object() else {
                return Err(format!("payload.disks[{index}] must be an object"));
            };
            match obj.get("path") {
                Some(path) if path.is_string() => {}
                _ => return Err(format!("payload.disks[{index}].path must be a string")),
            }
            for (key, metric) in obj {
                if key == "path" {
                    continue;
                }
                validate_field(metric, &format!("payload.disks[{index}].{key}"))?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// poll（长轮询 + 原子 claim）/ 回执 / 观测
// ---------------------------------------------------------------------------

async fn poll_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) = parse_envelope::<ExecutionPollPayload>(&body, rd::MT_DATA_EXECUTION_POLL)
    else {
        return envelope_error();
    };
    if rd::validate_poll_wait(envelope.payload.wait_ms).is_err() {
        return data_error(
            StatusCode::BAD_REQUEST,
            rd_code::POLL_WAIT_INVALID,
            "wait_ms outside the allowed range",
        );
    }
    let deadline = std::time::Instant::now()
        + Duration::from_millis(envelope.payload.wait_ms.min(rd::POLL_WAIT_MAX_MS));
    loop {
        match claim_once(&state, &session).await {
            Ok(ClaimOutcome::Claimed(result)) => {
                return (StatusCode::OK, Json(result)).into_response();
            }
            Ok(ClaimOutcome::Idle) => {}
            Ok(ClaimOutcome::SessionInvalid(response)) => {
                // R2-02：长轮询期间会话过期/撤销/轮换 → 立即终止，不再 claim。
                return response;
            }
            Ok(ClaimOutcome::TicketMintFailed) => {
                // D27-10 fail-closed：执行路径票签发失败（整拍已回滚，投递
                // 保持 queued）→ 503 退避，绝不发无票 bootstrap 派发。
                return ticket_mint_failed();
            }
            Err(error) => {
                tracing::error!(error = %error, "poll claim failed");
                return storage_failed();
            }
        }
        if std::time::Instant::now() >= deadline {
            return (
                StatusCode::OK,
                Json(ExecutionPollResult {
                    deliveries: vec![],
                    releases: vec![],
                }),
            )
                .into_response();
        }
        tokio::time::sleep(POLL_RECHECK_INTERVAL).await;
    }
}

/// 单拍 claim 的裁决：领到 / 空转继续等 / 会话已失效（立即终止长轮询）/
/// 票签发失败（D27-10 fail-closed：整拍回滚，503 让 runner 退避）。
enum ClaimOutcome {
    Claimed(ExecutionPollResult),
    Idle,
    SessionInvalid(Response),
    TicketMintFailed,
}

/// 单次 claim 事务（R2-01/R2-02/R3-01）：
/// 1. 事务内重验 session/runner/key（FOR SHARE 与撤销/轮换事务串行化），
///    失效 → SessionInvalid（长轮询立即终止，错误与入口中间件同码）；
/// 2. 完整 §12 资格谓词下沉（心跳 healthy 带 + admission + supervisor 门禁 +
///    资源新鲜 + 无未解决 uncertain + prompt 上限 + release 栅栏 + 未绑定
///    execution），delivery queued → delivered 恰一次；
/// 3. 同事务填充 execution 绑定（§8.1 首绑即赢）；
/// 4. release 交接（release_delivered_at 原子置位）不受资格谓词约束——
///    draining 的 runner 也必须被告知停止（§4.1：资格只影响新派发）；
/// 5. 行锁全局序（R3-01）：凡同时触及 execution 与 execution_delivery 行的
///    事务一律先取 execution 行锁、再取 delivery 行锁，与 request_release
///    同序——消除「claim 持 delivery 行锁等 execution 行锁 × release 持
///    execution 行锁等 delivery 行锁」的死锁环。
async fn claim_once(
    state: &RunnerChannelState,
    session: &VerifiedDataSession,
) -> Result<ClaimOutcome, sqlx::Error> {
    let policy: DataDispatchPolicy = state.dispatch;
    let mut tx = state.pool.begin().await?;
    // 会话重验：行锁 FOR SHARE——撤销/轮换事务（UPDATE session/runner 行）
    // 与 claim 串行化：撤销先提交则本拍放弃；claim 先提交则撤销随后生效
    //（线性化，不出现「先领任务后被追溯拦截」以外的排序）。
    let revalidated = sqlx::query_as::<
        _,
        (
            Option<chrono::DateTime<chrono::Utc>>,
            chrono::DateTime<chrono::Utc>,
            i64,
            bool,
            Option<i64>,
            bool,
        ),
    >(
        "SELECT s.revoked_at, s.expires_at, s.key_version, (r.status = 'active'), \
         r.current_key_version, (c.status = 'active') \
         FROM runner_data_session s JOIN runner r ON r.runner_id = s.runner_id \
         JOIN computer c ON c.computer_id = s.computer_id \
         WHERE s.session_id = $1 \
         FOR SHARE OF s FOR SHARE OF r FOR SHARE OF c",
    )
    .bind(session.session_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((
        revoked_at,
        expires_at,
        key_version,
        runner_active,
        current_version,
        computer_active,
    )) = revalidated
    else {
        tx.rollback().await.ok();
        return Ok(ClaimOutcome::SessionInvalid(data_error(
            StatusCode::UNAUTHORIZED,
            rd_code::SESSION_UNKNOWN,
            "data-channel session unknown",
        )));
    };
    if !runner_active {
        tx.rollback().await.ok();
        return Ok(ClaimOutcome::SessionInvalid(data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "runner registration is not active",
        )));
    }
    if !computer_active {
        tx.rollback().await.ok();
        return Ok(ClaimOutcome::SessionInvalid(data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "computer registration is not active",
        )));
    }
    if revoked_at.is_some() {
        tx.rollback().await.ok();
        return Ok(ClaimOutcome::SessionInvalid(data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "data-channel session has been revoked",
        )));
    }
    if current_version != Some(key_version) {
        tx.rollback().await.ok();
        return Ok(ClaimOutcome::SessionInvalid(data_error(
            StatusCode::FORBIDDEN,
            rd_code::SESSION_REVOKED,
            "session was bound to a superseded key version",
        )));
    }
    if expires_at <= chrono::Utc::now() {
        tx.rollback().await.ok();
        return Ok(ClaimOutcome::SessionInvalid(data_error(
            StatusCode::GONE,
            rd_code::SESSION_EXPIRED,
            "data-channel session expired; issue a new one",
        )));
    }

    // 派发资格谓词（协议 §12 全集的 V1 可判定部分）。supervisor 门禁
    // （failed/unknown 不得领新任务）为 fail-closed 策略：supervisor 自报
    // failed/unknown 与 accepting_work=true 并存时不派发（§14.2 相邻未决项，
    // 见 docs/reviews/SEM_SECURITY_REVIEW.md R2-02）。release 交接不受此谓词
    // 约束；未解决 uncertain 绑定冻结该 runner 的新派发（§4.1：绝不自动
    // 重派发，解除只能经 operator reconciliation）。
    //
    // R3-01 锁序纪律：claim 不再用 FOR UPDATE SKIP LOCKED 直接锁 delivery 行
    // （旧 delivery→execution 与 release 的 execution→delivery 相反，构成死锁
    // 环），改为三步：
    //   ① 快照读（无行锁）选最旧 queued 候选；
    //   ② 先锁 execution 行——锁下重验 binding_epoch IS NULL（并发 claim 若
    //      已绑定，必先持有同一行锁，串行化是确定的；锁等待方不再持有任何
    //      delivery 行锁，死锁环无法闭合）；
    //   ③ 持锁后 UPDATE delivery 行并重跑完整资格谓词（心跳/资源/uncertain/
    //      状态在快照与加锁之间可能变化，以 UPDATE 时点谓词为准）。0 行 =
    //      候选已输（被并发领走/被 release 终结/资格不再成立），放弃本拍——
    //      长轮询下一拍重试；不降低隔离级别、不吞 deadlock 错误、不做盲目重试。
    let liveness_floor = chrono::Utc::now() - chrono::Duration::seconds(policy.liveness_seconds);
    let resource_floor =
        chrono::Utc::now() - chrono::Duration::seconds(policy.resource_ttl_seconds);
    let candidate = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            i64,
            String,
            String,
            String,
            Option<Uuid>,
            chrono::DateTime<chrono::Utc>,
            // bootstrap/credential 列（D27-10；NULL = legacy execution）。
            Option<String>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            Option<Vec<u8>>,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT d.delivery_id, d.execution_id, d.binding_epoch, d.harness_profile, \
         d.prompt_content_type, d.prompt_body, d.correlation_id, d.created_at, \
         e.bootstrap_instruction_profile, e.bootstrap_launch_metadata, \
         e.bootstrap_mcp_registration, e.credential_blob, e.credential_key_id, \
         e.credential_fingerprint \
         FROM execution_delivery d \
         JOIN execution e ON e.execution_id = d.execution_id \
         JOIN runner_heartbeat_state h ON h.runner_id = d.runner_id \
         WHERE d.runner_id = $1 AND d.state = 'queued' \
         AND d.release_requested_at IS NULL \
         AND h.accepting_work AND NOT h.draining \
         AND h.last_beat_at > $2 \
         AND h.supervisor_state IN ('healthy', 'degraded') \
         AND EXISTS (SELECT 1 FROM runner_resource_report rr \
             WHERE rr.runner_id = d.runner_id AND rr.received_at > $3) \
         AND octet_length(d.prompt_body) <= $4 \
         AND NOT EXISTS (SELECT 1 FROM execution ex \
             WHERE ex.execution_id = d.execution_id AND ex.binding_epoch IS NOT NULL) \
         AND NOT EXISTS ( \
             SELECT 1 FROM execution_delivery ad \
             JOIN execution_observation u \
                 ON u.delivery_id = ad.delivery_id AND u.observation_type = 'uncertain' \
             WHERE ad.runner_id = d.runner_id \
               AND ad.state IN ('delivered', 'receipt_accepted') \
               AND NOT EXISTS (SELECT 1 FROM execution_observation res \
                   WHERE res.delivery_id = ad.delivery_id \
                     AND res.observation_type IN ('started', 'exited') \
                     AND (res.received_at, res.observation_id) \
                         > (u.received_at, u.observation_id))) \
         ORDER BY d.created_at LIMIT 1",
    )
    .bind(session.runner_id)
    .bind(liveness_floor)
    .bind(resource_floor)
    .bind(policy.prompt_max_bytes)
    .fetch_optional(&mut *tx)
    .await?;
    // D27-10 fail-closed 预检：候选 execution 携带 credential（票签发义务）
    // 而凭据保险库未装配 → 整拍放弃并 503 退避（投递保持 queued；135 poll
    // offer withheld 同构；单槽语义下无队头阻塞面）。
    if candidate
        .as_ref()
        .is_some_and(|(_, _, _, _, _, _, _, _, _, _, _, blob, _, _)| blob.is_some())
        && state.install.vault.is_none()
    {
        tracing::error!(
            "credential vault unavailable; bootstrap execution claim withheld (fail-closed)"
        );
        tx.rollback().await.ok();
        return Ok(ClaimOutcome::TicketMintFailed);
    }
    let mut delivery = None;
    if let Some((delivery_id, execution_id, binding_epoch, ..)) = &candidate {
        // ② execution 行锁先行（R3-01 全局序），锁下重验未绑定。
        let unbound = sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM execution \
             WHERE execution_id = $1 AND binding_epoch IS NULL \
             FOR UPDATE",
        )
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await?;
        // ③ 持 execution 行锁后领 delivery 行，重跑完整资格谓词。
        if unbound.is_some() {
            let claimed = sqlx::query(
                "UPDATE execution_delivery SET state = 'delivered', delivered_at = now() \
                 WHERE delivery_id = $1 AND state = 'queued' \
                 AND release_requested_at IS NULL \
                 AND EXISTS (SELECT 1 FROM runner_heartbeat_state h \
                     WHERE h.runner_id = execution_delivery.runner_id \
                     AND h.accepting_work AND NOT h.draining \
                     AND h.last_beat_at > $2 \
                     AND h.supervisor_state IN ('healthy', 'degraded')) \
                 AND EXISTS (SELECT 1 FROM runner_resource_report rr \
                     WHERE rr.runner_id = execution_delivery.runner_id \
                       AND rr.received_at > $3) \
                 AND octet_length(execution_delivery.prompt_body) <= $4 \
                 AND NOT EXISTS ( \
                     SELECT 1 FROM execution_delivery ad \
                     JOIN execution_observation u \
                         ON u.delivery_id = ad.delivery_id AND u.observation_type = 'uncertain' \
                     WHERE ad.runner_id = execution_delivery.runner_id \
                       AND ad.state IN ('delivered', 'receipt_accepted') \
                       AND NOT EXISTS (SELECT 1 FROM execution_observation res \
                           WHERE res.delivery_id = ad.delivery_id \
                             AND res.observation_type IN ('started', 'exited') \
                             AND (res.received_at, res.observation_id) \
                                 > (u.received_at, u.observation_id)))",
            )
            .bind(delivery_id)
            .bind(liveness_floor)
            .bind(resource_floor)
            .bind(policy.prompt_max_bytes)
            .execute(&mut *tx)
            .await?;
            if claimed.rows_affected() == 1 {
                // R2-01：claim 同事务填充 execution 绑定（§8.1 首绑即赢；V1 无
                // rebind；execution 行已由本事务持有行锁，binding_epoch 无法并发
                // 变化，此 UPDATE 必命中恰一次；谓词仅兜底异常）。
                // DEV-TASK-162：绑定即生命周期推进 accepted → bound（同事务；
                // 秩守卫单调，迟到事件不回退）。
                let bound = sqlx::query(
                    "UPDATE execution SET runner_id = $1, binding_epoch = $2, \
                     infrastructure_state = 'bound', \
                     observed_at = now(), version = version + 1 \
                     WHERE execution_id = $3 AND binding_epoch IS NULL \
                       AND sem_execution_state_rank(infrastructure_state) \
                         < sem_execution_state_rank('bound')",
                )
                .bind(session.runner_id)
                .bind(*binding_epoch)
                .bind(execution_id)
                .execute(&mut *tx)
                .await?;
                if bound.rows_affected() != 1 {
                    // 并发绑定竞争（理论不可达：行锁串行）：回滚整拍。
                    tx.rollback().await.ok();
                    return Ok(ClaimOutcome::Idle);
                }
                delivery = candidate.clone();
            }
        }
    }
    // release 交接（§4.1：release 交接不受资格谓词约束——draining 的 runner
    // 也必须被告知停止）。同一 R3-01 锁序：① 快照读选最旧 release-pending
    // 投递；② 先锁其 execution 行；③ 再 UPDATE delivery 行并重验 pending
    // 谓词（同一 Runner 的并发拍可能已交接，输家本拍不取、下一拍取下一
    // 候选——恰一次交接仍由 release_delivered_at 谓词保证）。
    // release 终态化后（平台释放即交付终结，request_release 置
    // state='retracted' + release_requested_at），release-pending 的
    // retracted 投递仍在交接集合内；queued 路径的 pre-claim retracted
    // （release_requested_at IS NULL）永不匹配。
    let handover = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT delivery_id, execution_id FROM execution_delivery \
         WHERE runner_id = $1 AND state IN ('delivered', 'receipt_accepted', 'retracted') \
         AND release_requested_at IS NOT NULL AND release_delivered_at IS NULL \
         ORDER BY created_at LIMIT 1",
    )
    .bind(session.runner_id)
    .fetch_optional(&mut *tx)
    .await?;
    let mut offers = Vec::new();
    if let Some((delivery_id, execution_id)) = handover {
        let locked = sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM execution WHERE execution_id = $1 FOR UPDATE",
        )
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await?;
        let handed = if locked.is_some() {
            sqlx::query_as::<_, (Uuid, i64)>(
                "UPDATE execution_delivery SET release_delivered_at = now() \
                 WHERE delivery_id = $1 AND state IN ('delivered', 'receipt_accepted', 'retracted') \
                 AND release_requested_at IS NOT NULL AND release_delivered_at IS NULL \
                 RETURNING execution_id, binding_epoch",
            )
            .bind(delivery_id)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            None
        };
        // release_id 在 release_log 中；delivery 行未存——join 取回。
        if let Some((execution_id, binding_epoch)) = handed {
            let release_id: Uuid = sqlx::query_scalar(
                "SELECT release_id FROM release_log WHERE execution_id = $1 ORDER BY accepted_at DESC LIMIT 1",
            )
            .bind(execution_id)
            .fetch_one(&mut *tx)
            .await?;
            offers.push(ReleaseOffer {
                execution_id,
                binding_epoch: binding_epoch as u64,
                release_id,
            });
        }
    }
    // D27-10：claim 绑定即签发执行路径票（同一事务——绑定回滚则票不存在；
    // 票签发失败则整拍回滚，投递保持 queued）。凭据密文自 execution 行原样
    // 复制，claim 全程不经手明文（TB-013）；票值只落 sha256 指纹。
    let mut setup_ticket_offer: Option<rd::ExecutionSetupTicketOffer> = None;
    if let Some((
        _,
        _,
        _,
        harness_profile,
        _,
        _,
        _,
        _,
        _,
        _,
        mcp_registration,
        Some(credential_blob),
        Some(credential_key_id),
        Some(credential_fingerprint),
    )) = &delivery
    {
        let Some(registration) = mcp_registration else {
            // 行内一致性由 ck_execution_bootstrap_shape 保证；此处为防御性
            // fail-closed（不可达即不领取）。
            tracing::error!("bootstrap execution missing mcp_registration; claim rolled back");
            tx.rollback().await.ok();
            return Ok(ClaimOutcome::TicketMintFailed);
        };
        if state.install.vault.is_none() {
            tracing::error!("credential vault unavailable; claim rolled back (fail-closed)");
            tx.rollback().await.ok();
            return Ok(ClaimOutcome::TicketMintFailed);
        }
        let minted = crate::identity::install_api::mint_execution_setup_ticket_tx(
            tx.as_mut(),
            session.runner_id,
            session.computer_id,
            delivery.as_ref().unwrap().1,
            harness_profile,
            registration,
            credential_blob,
            credential_key_id,
            credential_fingerprint,
            crate::identity::install_api::SETUP_TICKET_TTL_SECS,
        )
        .await;
        match minted {
            Ok(mint) => {
                setup_ticket_offer = Some(rd::ExecutionSetupTicketOffer {
                    ticket_id: mint.ticket_id,
                    ticket: mint.ticket_value,
                    expires_at: mint.expires_at,
                });
            }
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "execution setup ticket mint failed; claim rolled back (fail-closed)"
                );
                tx.rollback().await.ok();
                return Ok(ClaimOutcome::TicketMintFailed);
            }
        }
    }
    let deliveries: Vec<rd::DeliveryOffer> = delivery
        .map(
            |(
                delivery_id,
                execution_id,
                binding_epoch,
                harness_profile,
                content_type,
                prompt_body,
                correlation_id,
                created_at,
                instruction_profile,
                launch_metadata,
                _mcp_registration,
                _credential_blob,
                _credential_key_id,
                _credential_fingerprint,
            )| {
                let _ = launch_metadata;
                rd::DeliveryOffer {
                    delivery_id,
                    execution_id,
                    binding_epoch: binding_epoch as u64,
                    harness_profile,
                    prompt: rd::PromptBody {
                        content_type,
                        body: prompt_body,
                    },
                    correlation_id,
                    created_at,
                    // bootstrap 引用对象随派发载荷（§3A-1）：引用 v1 =
                    // execution_id 同值（不另设 wire 成员），模板选择器必带。
                    instruction_profile,
                    setup_ticket: setup_ticket_offer.take(),
                }
            },
        )
        .into_iter()
        .collect();
    tx.commit().await?;
    if deliveries.is_empty() && offers.is_empty() {
        return Ok(ClaimOutcome::Idle);
    }
    Ok(ClaimOutcome::Claimed(ExecutionPollResult {
        deliveries,
        releases: offers,
    }))
}

async fn receipt_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) =
        parse_envelope::<DeliveryReceiptPayload>(&body, rd::MT_DATA_EXECUTION_RECEIPT)
    else {
        return envelope_error();
    };
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    // 快照读（无行锁）：归属预检 + 取 execution_id（与 claim 同构三步锁序）。
    let row = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT runner_id, execution_id FROM execution_delivery \
         WHERE delivery_id = $1",
    )
    .bind(envelope.payload.delivery_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((runner_id, execution_id))) = row else {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    };
    if runner_id != session.runner_id {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    }
    // R3-01 全局锁序（execution → delivery）：DEV-TASK-162 起回执同事务推进
    // execution 生命周期；若持 delivery 行锁后再取 execution 行锁，将与
    // release（execution → delivery）构成死锁环。先锁 execution 行，再锁
    // delivery 行重验状态（快照与加锁之间可能已被并发回执/release 推进）。
    let locked =
        sqlx::query_scalar::<_, i32>("SELECT 1 FROM execution WHERE execution_id = $1 FOR UPDATE")
            .bind(execution_id)
            .fetch_optional(&mut *tx)
            .await;
    let Ok(Some(_)) = locked else {
        // FK 保证 execution 行存在；防御性 404。
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    };
    let state_row = sqlx::query_scalar::<_, String>(
        "SELECT state FROM execution_delivery \
         WHERE delivery_id = $1 FOR UPDATE",
    )
    .bind(envelope.payload.delivery_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some(state_str)) = state_row else {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    };
    // 幂等回执：已受理的重复回执按协议回 duplicate（draft section 10）。
    if state_str == "receipt_accepted" {
        tx.commit().await.ok();
        return (
            StatusCode::OK,
            Json(DeliveryReceiptResult {
                delivery_id: envelope.payload.delivery_id,
                receipt: ReceiptDisposition::Duplicate,
            }),
        )
            .into_response();
    }
    if state_str != "delivered" {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::CONFLICT,
            rd_code::DELIVERY_ALREADY_TERMINAL,
            "delivery is not in the delivered state",
        );
    }
    let updated = sqlx::query(
        "UPDATE execution_delivery SET state = 'receipt_accepted', \
         receipt_accepted_at = now() WHERE delivery_id = $1 AND state = 'delivered'",
    )
    .bind(envelope.payload.delivery_id)
    .execute(&mut *tx)
    .await;
    if updated.is_err() {
        tx.rollback().await.ok();
        return storage_failed();
    }
    // DEV-TASK-162：回执受理与生命周期推进同事务（bound → starting，语义 =
    // harness 将启动）。秩守卫单调：started observation 先到（running）时
    // 迟到回执不再回退——0 行命中是合法幂等 no-op；SQL 失败则整拍回滚，
    // 回执不落账（保账面一致）。
    let projected = sqlx::query(
        "UPDATE execution SET infrastructure_state = 'starting', \
         observed_at = now(), version = version + 1 \
         WHERE execution_id = $1 \
           AND sem_execution_state_rank(infrastructure_state) \
             < sem_execution_state_rank('starting')",
    )
    .bind(execution_id)
    .execute(&mut *tx)
    .await;
    if projected.is_err() {
        tx.rollback().await.ok();
        return storage_failed();
    }
    if tx.commit().await.is_err() {
        return storage_failed();
    }
    (
        StatusCode::OK,
        Json(DeliveryReceiptResult {
            delivery_id: envelope.payload.delivery_id,
            receipt: ReceiptDisposition::Accepted,
        }),
    )
        .into_response()
}

async fn observation_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) =
        parse_envelope::<ExecutionObservationPayload>(&body, rd::MT_DATA_EXECUTION_OBSERVATION)
    else {
        return envelope_error();
    };
    let payload = &envelope.payload;
    // C4 跨字段裁决（DB CHECK 是兜底，这里给确定性错误码）。
    if let Err(detail) = validate_observation_shape(payload) {
        return data_error(StatusCode::BAD_REQUEST, "PAYLOAD_INVALID", &detail);
    }
    let observed_at = match chrono::DateTime::from_timestamp(payload.observed_at as i64, 0) {
        Some(ts) => ts,
        None => {
            return data_error(
                StatusCode::BAD_REQUEST,
                "PAYLOAD_INVALID",
                "observed_at is not a valid unix timestamp",
            )
        }
    };
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    // 快照读（无行锁）：归属/绑定/状态预检（与 claim 同构三步锁序）。
    let row = sqlx::query_as::<_, (Uuid, Uuid, i64, String)>(
        "SELECT runner_id, execution_id, binding_epoch, state FROM execution_delivery \
         WHERE delivery_id = $1",
    )
    .bind(payload.delivery_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((runner_id, execution_id, binding_epoch, delivery_state))) = row else {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    };
    if runner_id != session.runner_id {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    }
    if execution_id != payload.execution_id || binding_epoch as u64 != payload.binding_epoch {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::PRECONDITION_FAILED,
            "STALE_BINDING_EPOCH",
            "observation does not match the current delivery binding",
        );
    }
    if delivery_state == "retracted" || delivery_state == "failed" {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::CONFLICT,
            rd_code::DELIVERY_ALREADY_TERMINAL,
            "delivery is terminal",
        );
    }
    // R3-01 全局锁序（execution → delivery）：DEV-TASK-162 起 observation
    // 同事务推进 execution 生命周期；持 delivery 行锁后再取 execution 行锁
    // 会与 release（execution → delivery）构成死锁环。先锁 execution 行，
    // 再锁 delivery 行重验状态（快照与加锁之间可能已被 release 终态化）。
    let locked =
        sqlx::query_scalar::<_, i32>("SELECT 1 FROM execution WHERE execution_id = $1 FOR UPDATE")
            .bind(execution_id)
            .fetch_optional(&mut *tx)
            .await;
    let Ok(Some(_)) = locked else {
        // FK 保证 execution 行存在；防御性 404。
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    };
    let state_row = sqlx::query_scalar::<_, String>(
        "SELECT state FROM execution_delivery \
         WHERE delivery_id = $1 FOR UPDATE",
    )
    .bind(payload.delivery_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some(delivery_state)) = state_row else {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rd_code::DELIVERY_UNKNOWN,
            "delivery unknown to this runner",
        );
    };
    if delivery_state == "retracted" || delivery_state == "failed" {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::CONFLICT,
            rd_code::DELIVERY_ALREADY_TERMINAL,
            "delivery is terminal",
        );
    }
    let payload_hash = observation_hash(payload);
    // 幂等：observation_id 冲突时比较 payload hash（同 → duplicate；
    // 异 → conflict）。插行前预查以拿到确定性 duplicate。
    let prior = sqlx::query_as::<_, ([u8; 32],)>(
        "SELECT payload_hash FROM execution_observation WHERE observation_id = $1",
    )
    .bind(payload.observation_id)
    .fetch_optional(&mut *tx)
    .await;
    match prior {
        Ok(Some((prior_hash,))) => {
            if prior_hash.as_slice() != payload_hash.as_slice() {
                // conflict 在错误通道表达，不在 200 体里。
                tx.commit().await.ok();
                return data_error(
                    StatusCode::CONFLICT,
                    rd_code::OBSERVATION_CONFLICT,
                    "same observation id with a different payload",
                );
            }
            return (
                StatusCode::OK,
                Json(ExecutionObservationResult {
                    observation_id: payload.observation_id,
                    disposition: ObservationDisposition::Duplicate,
                }),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(err) => {
            tx.rollback().await.ok();
            tracing::error!(error = %err, "observation lookup failed");
            return storage_failed();
        }
    }
    let (exit_kind, exit_code, exit_signal) = exit_columns(payload);
    let insert = sqlx::query(
        "INSERT INTO execution_observation \
         (observation_id, delivery_id, execution_id, runner_id, binding_epoch, \
          observation_type, observed_at, exit_kind, exit_code, exit_signal, \
          process_identity, reason, payload_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(payload.observation_id)
    .bind(payload.delivery_id)
    .bind(payload.execution_id)
    .bind(session.runner_id)
    .bind(binding_epoch)
    .bind(observation_type_str(payload.observation_type))
    .bind(observed_at)
    .bind(exit_kind)
    .bind(exit_code)
    .bind(exit_signal)
    .bind(payload.process_identity.clone())
    .bind(payload.reason.clone())
    .bind(payload_hash.as_slice())
    .execute(&mut *tx)
    .await;
    if insert.is_err() {
        tx.rollback().await.ok();
        return storage_failed();
    }
    // DEV-TASK-162：observation 落账与生命周期推进同事务——started →
    // running；exited → exited（终态；exit 事实本身在 observation 账面，
    // 不经 execution 状态二次表达）。uncertain 不映射任何状态推进（非
    // 退出事实，DATA-001 §5.6）。秩守卫单调：迟到/重放 observation（如
    // exited 后的迟到 started）不回退已推进状态——0 行命中是合法幂等
    // no-op；SQL 失败则整拍回滚，observation 不落账（保账面一致）。
    let lifecycle_state = match payload.observation_type {
        ObservationType::Started => Some("running"),
        ObservationType::Exited => Some("exited"),
        ObservationType::Uncertain => None,
    };
    if let Some(next_state) = lifecycle_state {
        let projected = sqlx::query(
            "UPDATE execution SET infrastructure_state = $2, \
             observed_at = now(), version = version + 1 \
             WHERE execution_id = $1 \
               AND sem_execution_state_rank(infrastructure_state) \
                 < sem_execution_state_rank($2)",
        )
        .bind(execution_id)
        .bind(next_state)
        .execute(&mut *tx)
        .await;
        if projected.is_err() {
            tx.rollback().await.ok();
            return storage_failed();
        }
    }
    if tx.commit().await.is_err() {
        return storage_failed();
    }
    (
        StatusCode::CREATED,
        Json(ExecutionObservationResult {
            observation_id: payload.observation_id,
            disposition: ObservationDisposition::Accepted,
        }),
    )
        .into_response()
}

fn validate_observation_shape(payload: &ExecutionObservationPayload) -> Result<(), String> {
    match payload.observation_type {
        ObservationType::Started => {
            if payload.exit.is_some() || payload.process_identity.is_none() {
                return Err("started requires process_identity and forbids exit".into());
            }
        }
        ObservationType::Exited => {
            if payload.exit.is_none() {
                return Err("exited requires an exit status".into());
            }
        }
        ObservationType::Uncertain => {
            if payload.exit.is_some() || payload.reason.is_none() {
                return Err("uncertain requires reason and forbids exit".into());
            }
        }
    }
    Ok(())
}

fn exit_columns(
    payload: &ExecutionObservationPayload,
) -> (Option<&'static str>, Option<i32>, Option<i32>) {
    match &payload.exit {
        Some(rd::ExitStatus::Code { code }) => (Some("code"), Some(*code), None),
        Some(rd::ExitStatus::Signal { signal }) => (Some("signal"), None, Some(*signal)),
        Some(rd::ExitStatus::Unknown) => (Some("unknown"), None, None),
        None => (None, None, None),
    }
}

fn observation_type_str(t: ObservationType) -> &'static str {
    match t {
        ObservationType::Started => "started",
        ObservationType::Exited => "exited",
        ObservationType::Uncertain => "uncertain",
    }
}

// ---------------------------------------------------------------------------
// 共用小件
// ---------------------------------------------------------------------------

mod rd_code {
    pub const SESSION_UNKNOWN: &str = "SESSION_UNKNOWN";
    pub const SESSION_EXPIRED: &str = "SESSION_EXPIRED";
    pub const SESSION_REVOKED: &str = "SESSION_REVOKED";
    pub const DELIVERY_UNKNOWN: &str = "DELIVERY_UNKNOWN";
    pub const DELIVERY_ALREADY_TERMINAL: &str = "DELIVERY_ALREADY_TERMINAL";
    pub const OBSERVATION_CONFLICT: &str = "OBSERVATION_CONFLICT";
    pub const POLL_WAIT_INVALID: &str = "POLL_WAIT_INVALID";
}

pub(crate) fn parse_envelope<T: serde::de::DeserializeOwned>(
    body: &Bytes,
    expected_message_type: &str,
) -> Result<ri::RunnerRequestEnvelope<T>, ()> {
    let envelope: ri::RunnerRequestEnvelope<T> = serde_json::from_slice(body).map_err(|_| ())?;
    if envelope.message_type != expected_message_type
        || envelope.schema_version != ri::RUNNER_SCHEMA_VERSION
    {
        return Err(());
    }
    Ok(envelope)
}

pub(crate) fn envelope_error() -> Response {
    data_error(
        StatusCode::BAD_REQUEST,
        "PAYLOAD_INVALID",
        "request body is not a valid data-channel envelope",
    )
}

fn payload_hash<T: serde::Serialize>(envelope: &ri::RunnerRequestEnvelope<T>) -> [u8; 32] {
    let bytes = serde_json::to_vec(envelope).unwrap_or_default();
    Sha256::digest(bytes).into()
}

fn observation_hash(payload: &ExecutionObservationPayload) -> [u8; 32] {
    let bytes = serde_json::to_vec(payload).unwrap_or_default();
    Sha256::digest(bytes).into()
}

fn b64(data: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    STANDARD.encode(data)
}

pub(crate) fn unix_seconds(t: chrono::DateTime<chrono::Utc>) -> u64 {
    u64::try_from(t.timestamp()).unwrap_or_default()
}

pub(crate) fn data_error(status: StatusCode, code: &str, detail: &str) -> Response {
    (
        status,
        Json(idevance_sem_protocol::ProtocolErrorEnvelope {
            message_id: None,
            in_reply_to: None,
            error: idevance_sem_protocol::ProtocolError {
                code: code.to_owned(),
                class: ProtocolErrorClass::Protocol,
                retryable: status.is_server_error(),
                retry_after_ms: None,
                detail: detail.to_owned(),
                execution_id: None,
                expected_sequence: None,
                binding_epoch: None,
            },
        }),
    )
        .into_response()
}

pub(crate) fn storage_failed() -> Response {
    data_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "INTERNAL_STORAGE_FAILED",
        "internal storage failure",
    )
}

/// D27-10 fail-closed：执行路径 setup_ticket 签发失败（含 vault 缺席）。
/// 503 让 runner 退避；整拍已回滚，投递保持 queued（不迁移状态、不发
/// 无票 bootstrap 派发——135 poll offer withheld 同构）。
pub(crate) fn ticket_mint_failed() -> Response {
    data_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "EXECUTION_TICKET_MINT_FAILED",
        "execution setup ticket issuance failed; delivery remains queued",
    )
}

fn identity_error(err: IdentityError) -> Response {
    let (status, code, detail): (StatusCode, &str, String) = match &err {
        IdentityError::ChallengePurposeMismatch => (
            StatusCode::BAD_REQUEST,
            "CHALLENGE_PURPOSE_MISMATCH",
            "challenge purpose does not match this operation".into(),
        ),
        IdentityError::ChallengeComputerMismatch => (
            StatusCode::BAD_REQUEST,
            "CHALLENGE_COMPUTER_MISMATCH",
            "request computer does not match challenge computer".into(),
        ),
        IdentityError::ChallengeUnknown => (
            StatusCode::NOT_FOUND,
            "CHALLENGE_UNKNOWN",
            "challenge unknown to SEM".into(),
        ),
        IdentityError::ChallengeExpired => (
            StatusCode::GONE,
            "CHALLENGE_EXPIRED",
            "challenge expired".into(),
        ),
        IdentityError::ChallengeAlreadyUsed => (
            StatusCode::CONFLICT,
            "CHALLENGE_ALREADY_USED",
            "challenge nonce already consumed (replay)".into(),
        ),
        IdentityError::StaleKeyVersion { expected, got } => (
            StatusCode::PRECONDITION_FAILED,
            "STALE_KEY_VERSION",
            format!("stale key version: expected {expected}, got {got}"),
        ),
        IdentityError::RunnerUnknown | IdentityError::ComputerUnknown => (
            StatusCode::NOT_FOUND,
            "RUNNER_UNKNOWN",
            "runner unknown to SEM".into(),
        ),
        IdentityError::RunnerNotActive => (
            StatusCode::CONFLICT,
            "RUNNER_NOT_ACTIVE",
            "runner registration is not active".into(),
        ),
        IdentityError::NonceMismatch | IdentityError::SignatureInvalid => (
            StatusCode::UNAUTHORIZED,
            "SIGNATURE_INVALID",
            "proof-of-possession signature invalid".into(),
        ),
        other => {
            tracing::error!(error = %other, "data channel identity failure");
            return storage_failed();
        }
    };
    error_response(status, code, ProtocolErrorClass::Protocol, &detail)
}
