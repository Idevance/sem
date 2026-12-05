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

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use cognivance_sem_protocol::ProtocolErrorClass;
use sem_protocol::runner_data::{
    self as rd, DataSessionPayload, DataSessionResult, DeliveryReceiptPayload,
    DeliveryReceiptResult, ExecutionObservationPayload, ExecutionObservationResult,
    ExecutionPollPayload, ExecutionPollResult, HeartbeatPayload, HeartbeatResult,
    ObservationDisposition, ObservationType, ReceiptDisposition, ReleaseOffer,
    ResourceReportPayload, ResourceReportResult,
};
use sem_protocol::runner_identity::{self as ri};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use super::runner_api::{error_response, RunnerChannelState, VerifiedAuthority};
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
/// 心跳新鲜度阈值：last_beat_at 落后超过该窗口即失去派发资格（协议草案
/// §7 默认 suspect_after=45s；§14.2 列为 wire-freeze 前 owner 确认项，本值
/// 可随冻结调整，形状不变）。suspect/stale 带与资源新鲜度暂不参与资格
/// （suspect 的 capacity 规则与资源 TTL 均为 §14.2 未决项），一律 fail-closed：
/// 无心跳 = 无新任务；已有投递与 release 交接不受影响（§4.1 只影响派发资格）。
const LIVENESS_HEALTHY_WINDOW_SECONDS: i64 = 45;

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

async fn require_data_session(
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
            Option<chrono::DateTime<chrono::Utc>>,
        ),
    >(
        "SELECT s.session_id, s.runner_id, s.computer_id, s.key_version, s.expires_at, \
         (r.status = 'active'), s.revoked_at \
         FROM runner_data_session s JOIN runner r ON r.runner_id = s.runner_id \
         WHERE s.session_id = $1",
    )
    .bind(session_id)
    .fetch_optional(&state.pool)
    .await;
    let Ok(Some((sid, runner_id, computer_id, key_version, expires_at, runner_active, revoked_at))) =
        row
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
        (Uuid, chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>, i64, Uuid, Uuid),
    >(
        "SELECT session_id, issued_at, expires_at, key_version, computer_id, runner_id          FROM runner_data_session WHERE request_id = $1 AND payload_hash = $2",
    )
    .bind(envelope.request_id)
    .bind(payload_hash.as_slice())
    .fetch_optional(&state.pool)
    .await
    {
        let result = session_result(&ports, sid, computer, runner, key_version as u64, issued, expires);
        return match result {
            Ok(result) => (StatusCode::OK, Json(result)).into_response(),
            Err(err) => identity_error(err),
        };
    }

    // PoP 校验（身份域事务）：挑战裁决 + 消费 + runner touch。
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
    if let Err(err) = itx.commit().await {
        tracing::error!(error = %err, "data session identity commit failed");
        return storage_failed();
    }

    // 会话行（幂等锚点 request_id + payload hash）。挑战已消费；若此刻
    // 失败，Runner 用同 request_id 重试会走"新挑战 + 同锚点"路径（协议 §8）。
    // 同一事务内写追加式审计（生命周期审计起点；撤销经轮换/管理路径，
    // 其事件由对应动作记录）。
    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    let transport = super::runner_api::transport_mode(state.mode);
    let insert = sqlx::query_scalar::<_, bool>(
        "INSERT INTO runner_data_session          (session_id, runner_id, computer_id, key_version, issued_at, expires_at,           transport, request_id, payload_hash)          VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)          ON CONFLICT (request_id) DO NOTHING RETURNING true",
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
    .fetch_optional(tx.inner_tx())
    .await;
    if let Ok(None) = insert {
        tx.rollback().await;
        return data_error(
            StatusCode::CONFLICT,
            "PAYLOAD_CONFLICT",
            "replayed request id carries a different payload",
        );
    }
    if let Err(err) = insert {
        tracing::error!(error = %err, "data session insert failed");
        tx.rollback().await;
        return storage_failed();
    }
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
    if let Err(err) = tx.audit_insert(audit_row).await {
        tracing::error!(error = %err, "data session audit insert failed");
        tx.rollback().await;
        return storage_failed();
    }
    if let Err(err) = tx.commit().await {
        tracing::error!(error = %err, "data session insert commit failed");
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
    let upsert = sqlx::query(
        "INSERT INTO runner_heartbeat_state \
         (runner_id, last_beat_at, supervisor_state, accepting_work, draining, \
          active_execution_count, boot_id, runner_monotonic_uptime_ms, transport) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (runner_id) DO UPDATE SET \
         last_beat_at = EXCLUDED.last_beat_at, supervisor_state = EXCLUDED.supervisor_state, \
         accepting_work = EXCLUDED.accepting_work, draining = EXCLUDED.draining, \
         active_execution_count = EXCLUDED.active_execution_count, boot_id = EXCLUDED.boot_id, \
         runner_monotonic_uptime_ms = EXCLUDED.runner_monotonic_uptime_ms, \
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
    // Field 语义底线：cpu/memory 必须是对象或缺失；缺失键 = 未采集。
    let payload_value = serde_json::to_value(payload).unwrap_or_else(|_| serde_json::json!({}));
    let report_id = Uuid::new_v4();
    let insert = sqlx::query(
        "INSERT INTO runner_resource_report \
         (resource_report_id, runner_id, sampled_at, payload) VALUES ($1, $2, $3, $4)",
    )
    .bind(report_id)
    .bind(session.runner_id)
    .bind(sampled_at)
    .bind(payload_value)
    .execute(&state.pool)
    .await;
    if let Err(error) = insert {
        tracing::error!(error = %error, "resource report insert failed");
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
        match claim_once(&state.pool, &session).await {
            Ok(Some(result)) => return (StatusCode::OK, Json(result)).into_response(),
            Ok(None) => {}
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

/// 单次 claim 事务：delivery（queued → delivered）与 release 交接
///（release_delivered_at 原子置位）恰一次返回。
async fn claim_once(
    pool: &PgPool,
    session: &VerifiedDataSession,
) -> Result<Option<ExecutionPollResult>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // 派发资格谓词（协议 §8.2/§12 的非未决部分）：runner 处于 admission
    // accepting 且未 draining，且心跳新鲜（liveness healthy 带）。谓词只过滤
    // 新 claim，不放行任何跨 runner 数据；release 交接不受此谓词约束——
    // draining 的 runner 也必须被告知停止（§4.1：资格只影响新派发）。
    let liveness_floor =
        chrono::Utc::now() - chrono::Duration::seconds(LIVENESS_HEALTHY_WINDOW_SECONDS);
    let delivery = sqlx::query_as::<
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
        ),
    >(
        "UPDATE execution_delivery SET state = 'delivered', delivered_at = now() \
         WHERE delivery_id = (SELECT d.delivery_id FROM execution_delivery d \
         JOIN runner_heartbeat_state h ON h.runner_id = d.runner_id \
         WHERE d.runner_id = $1 AND d.state = 'queued' \
         AND h.accepting_work AND NOT h.draining AND h.last_beat_at > $2 \
         ORDER BY d.created_at LIMIT 1 FOR UPDATE SKIP LOCKED) \
         RETURNING delivery_id, execution_id, binding_epoch, harness_profile, \
         prompt_content_type, prompt_body, correlation_id, created_at",
    )
    .bind(session.runner_id)
    .bind(liveness_floor)
    .fetch_optional(&mut *tx)
    .await?;
    let releases = sqlx::query_as::<_, (Uuid, i64)>(
        "UPDATE execution_delivery SET release_delivered_at = now() \
         WHERE delivery_id = (SELECT delivery_id FROM execution_delivery \
         WHERE runner_id = $1 AND state IN ('delivered', 'receipt_accepted') \
         AND release_requested_at IS NOT NULL AND release_delivered_at IS NULL \
         ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) \
         RETURNING execution_id, binding_epoch",
    )
    .bind(session.runner_id)
    .fetch_optional(&mut *tx)
    .await?;
    // release_id 在 release_log 中；delivery 行未存——join 取回。
    let offers = if let Some((execution_id, binding_epoch)) = releases {
        let release_id: Uuid = sqlx::query_scalar(
            "SELECT release_id FROM release_log WHERE execution_id = $1 ORDER BY accepted_at DESC LIMIT 1",
        )
        .bind(execution_id)
        .fetch_one(&mut *tx)
        .await?;
        vec![ReleaseOffer {
            execution_id,
            binding_epoch: binding_epoch as u64,
            release_id,
        }]
    } else {
        vec![]
    };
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
            )| {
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
                }
            },
        )
        .into_iter()
        .collect();
    tx.commit().await?;
    if deliveries.is_empty() && offers.is_empty() {
        return Ok(None);
    }
    Ok(Some(ExecutionPollResult {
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
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT runner_id, state FROM execution_delivery \
         WHERE delivery_id = $1 FOR UPDATE",
    )
    .bind(envelope.payload.delivery_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((runner_id, state_str))) = row else {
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
    let row = sqlx::query_as::<_, (Uuid, Uuid, i64, String)>(
        "SELECT runner_id, execution_id, binding_epoch, state FROM execution_delivery \
         WHERE delivery_id = $1 FOR UPDATE",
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

fn parse_envelope<T: serde::de::DeserializeOwned>(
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

fn envelope_error() -> Response {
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

fn unix_seconds(t: chrono::DateTime<chrono::Utc>) -> u64 {
    u64::try_from(t.timestamp()).unwrap_or_default()
}

fn data_error(status: StatusCode, code: &str, detail: &str) -> Response {
    (
        status,
        Json(cognivance_sem_protocol::ProtocolErrorEnvelope {
            message_id: None,
            in_reply_to: None,
            error: cognivance_sem_protocol::ProtocolError {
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

fn storage_failed() -> Response {
    data_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "INTERNAL_STORAGE_FAILED",
        "internal storage failure",
    )
}

fn identity_error(err: IdentityError) -> Response {
    let (status, code, detail): (StatusCode, &str, String) = match &err {
        IdentityError::ChallengePurposeMismatch => (
            StatusCode::BAD_REQUEST,
            "CHALLENGE_PURPOSE_MISMATCH",
            "challenge purpose does not match this operation".into(),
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
