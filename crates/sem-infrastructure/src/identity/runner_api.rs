//! Runner 通道 HTTP API（`/internal/runner/v1`）。
//!
//! 身份模型与 Platform 通道不同：redeem 靠注册码知识证明，后续端点靠
//! challenge-response proof-of-possession——因此**不经过** D-04 Platform
//! 验签中间件，两通道路由隔离。
//!
//! 传输机密性门禁（`SEM_RUNNER_CHANNEL_MODE`）：
//! - `disabled`（默认）：通道整体关闭，任何请求 → 503 fail-closed；
//! - `internal-http`：显式声明的内网明文模式（启动时高声告警；审计记录
//!   transport 模式）——仅限受控内网开发/试运行，不得用于生产；
//! - `https`：前置 TLS ingress 必须注入独立共享令牌；SEM 验证令牌后才接受请求（注册码不得经明文 HTTP）。
//!   V1 不实现进程内 TLS 终结。**传输安全（HTTPS / TLS / 前置 TLS Ingress）
//!   的实现已由 owner 决定延期至 SEM 2.0 之后（见 AGENTS.md 规则 2）**：当前
//!   `https` 模式只是「声明 + 令牌门禁」，既不终结 TLS，也未经部署验证，
//!   不得描述为已实现的传输安全。届时入口必须剥离外部同名头并注入
//!   `SEM_RUNNER_TRUSTED_INGRESS_TOKEN`；客户端证书强校验是 Runner 侧的
//!   强制要求（SEM 交付物中不存在任何「跳过校验」配置项）。
//!
//! Host / authority 边界（RIV1-P2-02 整改）：
//! - 签名 transcript 里的 `authority` **只**来自运维配置的 canonical authority
//!   （`SEM_RUNNER_PUBLIC_AUTHORITY`，启动期校验为 canonical form）；
//! - 请求 `Host` 必须与它**逐字节相同**，否则 `400 AUTHORITY_MISMATCH`——服务端
//!   不做大小写、端口、尾点或 IDNA 归一化，任何 `X-Forwarded-Host` /
//!   `Forwarded` 值都不读取、不信任；
//! - 通道启用但未配置 canonical authority → `503 AUTHORITY_NOT_CONFIGURED`
//!   （fail-closed）；
//! - 该校验对所有 runner 端点生效（含 redeem：redeem 没有签名 transcript，
//!   但统一的入口边界能在 ingress 误配置的第一个请求上暴露问题）。

use axum::body::Bytes;
use axum::extract::{Extension, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use cognivance_sem_protocol::{ProtocolError, ProtocolErrorClass, ProtocolErrorEnvelope};
use sem_application::identity::{
    accept_sem_key_rotation, issue_challenge, issue_rotation_credential, redeem, rotate_key,
    verify_authentication, AcceptSemKeyRotationCommand, ChallengeCommand, RedeemCommand,
    RotateCommand, VerifyCommand,
};
use sem_application::identity_ports::IdentityPorts;
use sem_domain::IdentityError;
use sem_protocol::{
    error_codes, AuthChallengePayload, AuthVerifyPayload, AuthVerifyResult, CanonicalAuthority,
    ChallengePurpose, EnrollmentRedeemPayload, EnrollmentRedeemResult, KeyRotationPayload,
    KeyRotationRequestPayload, KeyRotationRequestResult, KeyRotationResult, RunnerRequestEnvelope,
    SemKeyRotationAckPayload, SemKeyRotationAckResult, MT_AUTH_CHALLENGE, MT_AUTH_VERIFY,
    MT_ENROLLMENT_REDEEM, MT_KEY_ROTATION, MT_KEY_ROTATION_REQUEST, MT_SEM_KEY_ROTATION_ACK,
    RUNNER_SCHEMA_VERSION,
};
use serde::de::DeserializeOwned;
use sqlx::PgPool;
use std::fmt;
use std::sync::Arc;

use super::store::PgIdentityTx;

pub const RUNNER_API_PREFIX: &str = "/internal/runner/v1";
const HEADER_HOST: &str = "host";
const HEADER_TRUSTED_INGRESS: &str = "x-sem-trusted-ingress-token";
const TRANSPORT_INTERNAL_HTTP: &str = "internal-http";
const TRANSPORT_HTTPS: &str = "https";

/// Runner 通道传输模式（见模块文档；默认 disabled = fail-closed）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelMode {
    #[default]
    Disabled,
    InternalHttp,
    Https,
}

impl fmt::Display for ChannelMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelMode::Disabled => write!(f, "disabled"),
            ChannelMode::InternalHttp => write!(f, "internal-http"),
            ChannelMode::Https => write!(f, "https"),
        }
    }
}

impl std::str::FromStr for ChannelMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(ChannelMode::Disabled),
            "internal-http" => Ok(ChannelMode::InternalHttp),
            "https" => Ok(ChannelMode::Https),
            other => Err(format!(
                "unknown SEM_RUNNER_CHANNEL_MODE {other:?} (expected disabled|internal-http|https)"
            )),
        }
    }
}

pub struct RunnerChannelState {
    pub mode: ChannelMode,
    /// Shared secret injected only by the trusted TLS ingress; required in Https mode.
    pub trusted_ingress_token: Option<String>,
    /// 运维配置的 canonical authority（`SEM_RUNNER_PUBLIC_AUTHORITY`）。
    /// 通道启用时必须配置：`None` 时所有端点 fail-closed（503）。
    pub authority: Option<CanonicalAuthority>,
    pub ports: Arc<IdentityPorts>,
    pub pool: PgPool,
}

/// gate 校验 Host 后放入 request extensions 的凭证；handler **只**从这里取
/// authority，绝不自行读取 Host 头。extensions 里没有它 = gate 没有运行，
/// handler 提取失败 → 500（fail-closed）。
#[derive(Debug, Clone)]
pub struct VerifiedAuthority(Arc<CanonicalAuthority>);

impl VerifiedAuthority {
    pub fn authority(&self) -> &str {
        self.0.as_str()
    }
}

pub fn router(state: Arc<RunnerChannelState>) -> Router {
    Router::new()
        .route(
            &format!("{RUNNER_API_PREFIX}/enrollments/redeem"),
            post(redeem_endpoint),
        )
        .route(
            &format!("{RUNNER_API_PREFIX}/auth/challenges"),
            post(challenge_endpoint),
        )
        .route(
            &format!("{RUNNER_API_PREFIX}/auth/verifications"),
            post(verify_endpoint),
        )
        .route(
            &format!("{RUNNER_API_PREFIX}/keys/rotations"),
            post(rotation_endpoint),
        )
        .route(
            &format!("{RUNNER_API_PREFIX}/keys/rotation-requests"),
            post(rotation_request_endpoint),
        )
        .route(
            &format!("{RUNNER_API_PREFIX}/keys/sem-rotation-acks"),
            post(sem_rotation_ack_endpoint),
        )
        .layer(middleware::from_fn_with_state(state.clone(), gate))
        .with_state(state)
}

/// Constant-time comparison for the trusted-ingress bearer token.
/// The reverse proxy MUST strip any client-supplied copy and inject its own value.
fn constant_time_token_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

/// fail-closed 门禁：默认 disabled 时整个通道 503；Https 模式只接受可信 TLS ingress 注入的令牌。
async fn gate(
    State(state): State<Arc<RunnerChannelState>>,
    request: Request,
    next: Next,
) -> Response {
    if state.mode == ChannelMode::Disabled {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::RUNNER_CHANNEL_DISABLED,
            ProtocolErrorClass::Transient,
            "runner channel is disabled (set SEM_RUNNER_CHANNEL_MODE to enable)",
        );
    }
    if state.mode == ChannelMode::Https {
        let Some(expected) = state.trusted_ingress_token.as_deref() else {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                error_codes::TRUSTED_INGRESS_REQUIRED,
                ProtocolErrorClass::Transient,
                "HTTPS mode is not ready: trusted ingress token is not configured",
            );
        };
        // 纵深防御：启动路径已拒绝 <32 字节令牌，但通道自身也必须
        // fail-closed，避免任何装配方式把弱令牌送进 gate。
        if expected.len() < 32 {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                error_codes::TRUSTED_INGRESS_REQUIRED,
                ProtocolErrorClass::Transient,
                "HTTPS mode is not ready: trusted ingress token must contain at least 32 bytes",
            );
        }
        // 可信 ingress 必须**替换**（而非追加）同名头：恰好一个值才可信。
        // 缺失或重复一律视为"未经可信 ingress"（客户端伪造 + ingress 追加的
        // 混淆场景 fail-closed）。
        let mut token_values = request.headers().get_all(HEADER_TRUSTED_INGRESS).iter();
        let supplied = match (token_values.next(), token_values.next()) {
            (Some(value), None) => value.to_str().ok(),
            _ => None,
        };
        if !supplied
            .is_some_and(|value| constant_time_token_eq(value.as_bytes(), expected.as_bytes()))
        {
            return error_response(
                StatusCode::FORBIDDEN,
                error_codes::TRUSTED_INGRESS_REQUIRED,
                ProtocolErrorClass::Protocol,
                "request did not arrive through the configured trusted TLS ingress",
            );
        }
    }

    // Host 边界（在传输门禁之后）：transcript 的 authority 只来自配置，
    // 请求 Host 必须逐字节相同。不读取任何 forwarded/代理头。
    let mut request = request;
    let Some(canonical) = state.authority.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            error_codes::AUTHORITY_NOT_CONFIGURED,
            ProtocolErrorClass::Transient,
            "runner channel is enabled but the canonical authority is not configured \
             (set SEM_RUNNER_PUBLIC_AUTHORITY)",
        );
    };
    let mut host_values = request.headers().get_all(HEADER_HOST).iter();
    let host = match (host_values.next(), host_values.next()) {
        (Some(value), None) => value,
        (None, _) => return authority_mismatch("missing Host header"),
        (Some(_), Some(_)) => return authority_mismatch("duplicate Host header"),
    };
    let Some(host) = host.to_str().ok() else {
        return authority_mismatch("Host header is not a valid visible-ASCII string");
    };
    if !canonical.matches_host(host) {
        // 不回显实际 Host 值：避免把代理注入的外部值写进错误响应/日志。
        return authority_mismatch(
            "Host header is not byte-identical to the configured canonical authority",
        );
    }
    request
        .extensions_mut()
        .insert(VerifiedAuthority(Arc::new(canonical.clone())));
    next.run(request).await
}

fn authority_mismatch(detail: &'static str) -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        error_codes::AUTHORITY_MISMATCH,
        ProtocolErrorClass::Protocol,
        detail,
    )
}

fn transport_mode(mode: ChannelMode) -> &'static str {
    match mode {
        ChannelMode::Https => TRANSPORT_HTTPS,
        _ => TRANSPORT_INTERNAL_HTTP,
    }
}

/// Envelope 解析失败类型（小枚举；直接携带 `Response` 会触发
/// clippy::result_large_err）。
enum EnvelopeParseError {
    Invalid,
    VersionUnsupported,
}

fn parse_envelope<T: DeserializeOwned>(
    body: &Bytes,
    expected_message_type: &str,
) -> Result<RunnerRequestEnvelope<T>, EnvelopeParseError> {
    let envelope: RunnerRequestEnvelope<T> =
        serde_json::from_slice(body).map_err(|_| EnvelopeParseError::Invalid)?;
    if envelope.message_type != expected_message_type
        || envelope.schema_version != RUNNER_SCHEMA_VERSION
    {
        return Err(EnvelopeParseError::VersionUnsupported);
    }
    Ok(envelope)
}

fn envelope_parse_error_response(err: EnvelopeParseError) -> Response {
    match err {
        EnvelopeParseError::Invalid => error_response(
            StatusCode::BAD_REQUEST,
            error_codes::PAYLOAD_INVALID,
            ProtocolErrorClass::Protocol,
            "request body is not a valid runner envelope",
        ),
        EnvelopeParseError::VersionUnsupported => error_response(
            StatusCode::BAD_REQUEST,
            error_codes::VERSION_UNSUPPORTED,
            ProtocolErrorClass::Protocol,
            "unsupported message_type/schema_version",
        ),
    }
}

/// base64（std padded，兼容 url-safe）→ 32 字节。
fn decode_key_32(value: &str) -> Result<[u8; 32], IdentityError> {
    let bytes = decode_base64_any(value).ok_or(IdentityError::PublicKeyInvalid)?;
    bytes
        .try_into()
        .map_err(|_| IdentityError::PublicKeyInvalid)
}

fn decode_signature_64(value: &str) -> Result<[u8; 64], IdentityError> {
    let bytes = decode_base64_any(value).ok_or(IdentityError::SignatureInvalid)?;
    bytes
        .try_into()
        .map_err(|_| IdentityError::SignatureInvalid)
}

fn decode_base64_any(value: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    for engine in [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(value.trim()) {
            return Some(bytes);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// POST /enrollments/redeem
// ---------------------------------------------------------------------------

async fn redeem_endpoint(State(state): State<Arc<RunnerChannelState>>, body: Bytes) -> Response {
    // redeem 靠注册码知识证明，没有签名 transcript，不使用 authority；
    // Host 边界由 gate 对所有端点统一强制。
    let envelope = match parse_envelope::<EnrollmentRedeemPayload>(&body, MT_ENROLLMENT_REDEEM) {
        Ok(envelope) => envelope,
        Err(err) => return envelope_parse_error_response(err),
    };
    let payload = envelope.payload;
    let public_key = match decode_key_32(&payload.public_key) {
        Ok(key) => key,
        Err(err) => return map_identity_error(err),
    };

    let cmd = RedeemCommand {
        request_id: envelope.request_id,
        computer_id: payload.computer_id,
        enrollment_code: payload.enrollment_code,
        public_key: public_key.to_vec(),
        algorithm: payload.algorithm,
        runner_metadata: payload.runner_metadata,
        transport: transport_mode(state.mode).to_string(),
    };

    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(err) => return map_identity_error(err),
    };
    let outcome = match redeem(&mut tx, &state.ports, cmd).await {
        Ok(outcome) => outcome,
        Err(err) => {
            tx.rollback().await;
            return map_identity_error(err);
        }
    };
    if let Err(err) = tx.commit().await {
        return map_identity_error(err);
    }

    let status = if outcome.replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (
        status,
        Json(EnrollmentRedeemResult {
            request_id: envelope.request_id,
            computer_id: outcome.computer_id,
            runner_id: outcome.runner_id,
            key_version: outcome.key_version,
            enrolled_at: outcome.enrolled_at,
            replay: outcome.replay,
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// POST /auth/challenges
// ---------------------------------------------------------------------------

async fn challenge_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(verified_authority): Extension<VerifiedAuthority>,
    body: Bytes,
) -> Response {
    // authority 只来自 gate 校验过的配置值；handler 不读 Host 头。
    let authority = verified_authority.authority().to_string();
    let envelope = match parse_envelope::<AuthChallengePayload>(&body, MT_AUTH_CHALLENGE) {
        Ok(envelope) => envelope,
        Err(err) => return envelope_parse_error_response(err),
    };
    let cmd = ChallengeCommand {
        computer_id: envelope.payload.computer_id,
        purpose: match envelope.payload.purpose {
            ChallengePurpose::Authenticate => sem_domain::ChallengePurpose::Authenticate,
            ChallengePurpose::KeyRotation => sem_domain::ChallengePurpose::KeyRotation,
        },
        authority,
    };

    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(err) => return map_identity_error(err),
    };
    let result = match issue_challenge(&mut tx, &state.ports, cmd).await {
        Ok(result) => result,
        Err(err) => {
            tx.rollback().await;
            return map_identity_error(err);
        }
    };
    if let Err(err) = tx.commit().await {
        return map_identity_error(err);
    }
    (StatusCode::OK, Json(result)).into_response()
}

// ---------------------------------------------------------------------------
// POST /auth/verifications
// ---------------------------------------------------------------------------

async fn verify_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(verified_authority): Extension<VerifiedAuthority>,
    body: Bytes,
) -> Response {
    // authority 只来自 gate 校验过的配置值；handler 不读 Host 头。
    let authority = verified_authority.authority().to_string();
    let envelope = match parse_envelope::<AuthVerifyPayload>(&body, MT_AUTH_VERIFY) {
        Ok(envelope) => envelope,
        Err(err) => return envelope_parse_error_response(err),
    };
    let signature = match decode_signature_64(&envelope.payload.signature) {
        Ok(signature) => signature,
        Err(err) => return map_identity_error(err),
    };
    let cmd = VerifyCommand {
        challenge_id: envelope.payload.challenge_id,
        nonce: envelope.payload.nonce,
        signature: signature.to_vec(),
        authority,
    };

    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(err) => return map_identity_error(err),
    };
    let result: AuthVerifyResult = match verify_authentication(&mut tx, &state.ports, cmd).await {
        Ok(result) => result,
        Err(err) => {
            tx.rollback().await;
            return map_identity_error(err);
        }
    };
    if let Err(err) = tx.commit().await {
        return map_identity_error(err);
    }
    (StatusCode::OK, Json(result)).into_response()
}

// ---------------------------------------------------------------------------
// POST /keys/rotations
// ---------------------------------------------------------------------------

async fn rotation_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(verified_authority): Extension<VerifiedAuthority>,
    body: Bytes,
) -> Response {
    // authority 只来自 gate 校验过的配置值；handler 不读 Host 头。
    let authority = verified_authority.authority().to_string();
    let envelope = match parse_envelope::<KeyRotationPayload>(&body, MT_KEY_ROTATION) {
        Ok(envelope) => envelope,
        Err(err) => return envelope_parse_error_response(err),
    };
    let new_public_key = match decode_key_32(&envelope.payload.new_public_key) {
        Ok(key) => key,
        Err(err) => return map_identity_error(err),
    };
    let signature = match decode_signature_64(&envelope.payload.signature) {
        Ok(signature) => signature,
        Err(err) => return map_identity_error(err),
    };
    let cmd = RotateCommand {
        request_id: envelope.request_id,
        computer_id: envelope.payload.computer_id,
        challenge_id: envelope.payload.challenge_id,
        nonce: envelope.payload.nonce,
        new_public_key: new_public_key.to_vec(),
        new_key_version: envelope.payload.new_key_version,
        signature: signature.to_vec(),
        authority,
        rotation_credential: envelope.payload.rotation_credential,
    };

    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(err) => return map_identity_error(err),
    };
    let outcome = match rotate_key(&mut tx, &state.ports, cmd).await {
        Ok(outcome) => outcome,
        Err(err) => {
            tx.rollback().await;
            return map_identity_error(err);
        }
    };
    if let Err(err) = tx.commit().await {
        return map_identity_error(err);
    }

    let status = if outcome.replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (
        status,
        Json(KeyRotationResult {
            request_id: envelope.request_id,
            computer_id: outcome.computer_id,
            runner_id: outcome.runner_id,
            key_version: outcome.new_key_version,
            rotated_at: outcome.rotated_at,
            replay: outcome.replay,
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// POST /keys/rotation-requests（换钥凭证签发：旧钥签名授权，不切换公钥）
// ---------------------------------------------------------------------------

async fn rotation_request_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(verified_authority): Extension<VerifiedAuthority>,
    body: Bytes,
) -> Response {
    let authority = verified_authority.authority().to_string();
    let envelope = match parse_envelope::<KeyRotationRequestPayload>(&body, MT_KEY_ROTATION_REQUEST)
    {
        Ok(envelope) => envelope,
        Err(err) => return envelope_parse_error_response(err),
    };
    let new_public_key = match decode_key_32(&envelope.payload.new_public_key) {
        Ok(key) => key,
        Err(err) => return map_identity_error(err),
    };
    let signature = match decode_signature_64(&envelope.payload.signature) {
        Ok(signature) => signature,
        Err(err) => return map_identity_error(err),
    };
    let cmd = sem_application::identity::IssueRotationCredentialCommand {
        request_id: envelope.request_id,
        computer_id: envelope.payload.computer_id,
        challenge_id: envelope.payload.challenge_id,
        nonce: envelope.payload.nonce,
        runner_id: envelope.payload.runner_id,
        current_key_version: envelope.payload.current_key_version,
        new_public_key: new_public_key.to_vec(),
        new_key_version: envelope.payload.new_key_version,
        signature: signature.to_vec(),
        authority,
    };

    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(err) => return map_identity_error(err),
    };
    let outcome = match issue_rotation_credential(&mut tx, &state.ports, cmd).await {
        Ok(outcome) => outcome,
        Err(err) => {
            tx.rollback().await;
            return map_identity_error(err);
        }
    };
    if let Err(err) = tx.commit().await {
        return map_identity_error(err);
    }

    let status = if outcome.superseded {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (
        status,
        Json(KeyRotationRequestResult {
            request_id: envelope.request_id,
            computer_id: outcome.computer_id,
            runner_id: outcome.runner_id,
            rotation_credential: outcome.rotation_credential,
            expires_at: outcome.expires_at,
            superseded: outcome.superseded,
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// POST /keys/sem-rotation-acks（SEM Service Key 轮换的 Runner 签名回执）
// ---------------------------------------------------------------------------

async fn sem_rotation_ack_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(verified_authority): Extension<VerifiedAuthority>,
    body: Bytes,
) -> Response {
    let authority = verified_authority.authority().to_string();
    let envelope = match parse_envelope::<SemKeyRotationAckPayload>(&body, MT_SEM_KEY_ROTATION_ACK)
    {
        Ok(envelope) => envelope,
        Err(err) => return envelope_parse_error_response(err),
    };
    let signature = match decode_signature_64(&envelope.payload.signature) {
        Ok(signature) => signature,
        Err(err) => return map_identity_error(err),
    };
    let cmd = AcceptSemKeyRotationCommand {
        request_id: envelope.request_id,
        notice_id: envelope.payload.notice_id,
        computer_id: envelope.payload.computer_id,
        runner_id: envelope.payload.runner_id,
        nonce: envelope.payload.nonce,
        signature: signature.to_vec(),
        authority,
    };

    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(err) => return map_identity_error(err),
    };
    let outcome = match accept_sem_key_rotation(&mut tx, &state.ports, cmd).await {
        Ok(outcome) => outcome,
        Err(err) => {
            tx.rollback().await;
            return map_identity_error(err);
        }
    };
    if let Err(err) = tx.commit().await {
        return map_identity_error(err);
    }

    let status = if outcome.replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (
        status,
        Json(SemKeyRotationAckResult {
            request_id: envelope.request_id,
            notice_id: outcome.notice_id,
            runner_id: outcome.runner_id,
            acked_at: outcome.acked_at,
            replay: outcome.replay,
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// 错误映射（确定性、可识别；内部细节不外泄）
// ---------------------------------------------------------------------------

fn map_identity_error(err: IdentityError) -> Response {
    let (status, code, class, detail) = match &err {
        IdentityError::CodeMalformed | IdentityError::CodeComputerMismatch => (
            StatusCode::BAD_REQUEST,
            error_codes::CODE_MALFORMED,
            ProtocolErrorClass::Protocol,
            "enrollment code malformed or not bound to the given computer".to_string(),
        ),
        IdentityError::CodeUnknown => (
            StatusCode::NOT_FOUND,
            error_codes::CODE_UNKNOWN,
            ProtocolErrorClass::Protocol,
            "enrollment code unknown to SEM".to_string(),
        ),
        IdentityError::CodeExpired => (
            StatusCode::GONE,
            error_codes::CODE_EXPIRED,
            ProtocolErrorClass::Protocol,
            "enrollment code expired".to_string(),
        ),
        IdentityError::CodeRevoked => (
            StatusCode::CONFLICT,
            error_codes::CODE_REVOKED,
            ProtocolErrorClass::Conflict,
            "enrollment code revoked".to_string(),
        ),
        IdentityError::CodeAlreadyConsumed => (
            StatusCode::CONFLICT,
            error_codes::CODE_ALREADY_CONSUMED,
            ProtocolErrorClass::Conflict,
            "enrollment code already consumed".to_string(),
        ),
        IdentityError::ComputerOccupied => (
            StatusCode::CONFLICT,
            error_codes::COMPUTER_ALREADY_HAS_RUNNER,
            ProtocolErrorClass::Conflict,
            "computer already has an active runner registration".to_string(),
        ),
        IdentityError::ComputerUnknown => (
            StatusCode::NOT_FOUND,
            error_codes::COMPUTER_UNKNOWN,
            ProtocolErrorClass::Protocol,
            "computer unknown to SEM".to_string(),
        ),
        IdentityError::ComputerRetired => (
            StatusCode::CONFLICT,
            error_codes::COMPUTER_RETIRED,
            ProtocolErrorClass::Conflict,
            "computer is retired".to_string(),
        ),
        IdentityError::RunnerUnknown => (
            StatusCode::NOT_FOUND,
            error_codes::RUNNER_UNKNOWN,
            ProtocolErrorClass::Protocol,
            "runner unknown to SEM".to_string(),
        ),
        IdentityError::RunnerNotActive => (
            StatusCode::CONFLICT,
            error_codes::RUNNER_NOT_ACTIVE,
            ProtocolErrorClass::Conflict,
            "runner registration is not active".to_string(),
        ),
        IdentityError::PublicKeyInvalid => (
            StatusCode::BAD_REQUEST,
            error_codes::KEY_INVALID,
            ProtocolErrorClass::Protocol,
            "public key invalid".to_string(),
        ),
        IdentityError::AlgorithmUnsupported => (
            StatusCode::BAD_REQUEST,
            error_codes::ALGORITHM_UNSUPPORTED,
            ProtocolErrorClass::Protocol,
            "public key algorithm unsupported".to_string(),
        ),
        IdentityError::ChallengeUnknown => (
            StatusCode::NOT_FOUND,
            error_codes::CHALLENGE_UNKNOWN,
            ProtocolErrorClass::Protocol,
            "challenge unknown to SEM".to_string(),
        ),
        IdentityError::ChallengeExpired => (
            StatusCode::GONE,
            error_codes::CHALLENGE_EXPIRED,
            ProtocolErrorClass::Protocol,
            "challenge expired".to_string(),
        ),
        IdentityError::ChallengeAlreadyUsed => (
            StatusCode::CONFLICT,
            error_codes::CHALLENGE_ALREADY_USED,
            ProtocolErrorClass::Conflict,
            "challenge nonce already consumed (replay)".to_string(),
        ),
        IdentityError::ChallengePurposeMismatch => (
            StatusCode::BAD_REQUEST,
            error_codes::CHALLENGE_PURPOSE_MISMATCH,
            ProtocolErrorClass::Protocol,
            "challenge purpose does not match this operation".to_string(),
        ),
        // NonceMismatch 归入签名失败类（fail-closed，不提供区分 oracle）。
        IdentityError::NonceMismatch | IdentityError::SignatureInvalid => (
            StatusCode::UNAUTHORIZED,
            error_codes::SIGNATURE_INVALID,
            ProtocolErrorClass::Protocol,
            "proof-of-possession signature invalid".to_string(),
        ),
        IdentityError::StaleKeyVersion { expected, got } => (
            StatusCode::PRECONDITION_FAILED,
            error_codes::STALE_KEY_VERSION,
            ProtocolErrorClass::Conflict,
            format!("stale key version: expected {expected}, got {got}"),
        ),
        IdentityError::PayloadConflict => (
            StatusCode::CONFLICT,
            error_codes::PAYLOAD_CONFLICT,
            ProtocolErrorClass::Conflict,
            "replayed request id carries a different payload".to_string(),
        ),
        IdentityError::RotationCredentialInvalid => (
            StatusCode::BAD_REQUEST,
            error_codes::ROTATION_CREDENTIAL_INVALID,
            ProtocolErrorClass::Protocol,
            "rotation credential unknown, malformed, or not bound to this rotation request"
                .to_string(),
        ),
        IdentityError::RotationCredentialExpired => (
            StatusCode::GONE,
            error_codes::ROTATION_CREDENTIAL_EXPIRED,
            ProtocolErrorClass::Protocol,
            "rotation credential expired; request a new credential".to_string(),
        ),
        IdentityError::RotationCredentialConsumed => (
            StatusCode::CONFLICT,
            error_codes::ROTATION_CREDENTIAL_CONSUMED,
            ProtocolErrorClass::Conflict,
            "rotation credential already consumed".to_string(),
        ),
        IdentityError::RotationCredentialSuperseded => (
            StatusCode::CONFLICT,
            error_codes::ROTATION_CREDENTIAL_SUPERSEDED,
            ProtocolErrorClass::Conflict,
            "rotation credential superseded by a re-issued credential for the same request"
                .to_string(),
        ),
        IdentityError::SemRotationUnknown => (
            StatusCode::NOT_FOUND,
            error_codes::SEM_ROTATION_UNKNOWN,
            ProtocolErrorClass::Protocol,
            "SEM key rotation notice unknown to SEM".to_string(),
        ),
        IdentityError::SemRotationExpired => (
            StatusCode::GONE,
            error_codes::SEM_ROTATION_EXPIRED,
            ProtocolErrorClass::Protocol,
            "SEM key rotation notice expired".to_string(),
        ),
        IdentityError::SemRotationClosed => (
            StatusCode::CONFLICT,
            error_codes::SEM_ROTATION_CLOSED,
            ProtocolErrorClass::Conflict,
            "SEM key rotation notice is closed".to_string(),
        ),
        IdentityError::ServiceKeyMismatch => (
            StatusCode::BAD_REQUEST,
            error_codes::PAYLOAD_INVALID,
            ProtocolErrorClass::Protocol,
            "SEM service signer key id does not match the requested old key id".to_string(),
        ),
        IdentityError::MetadataTooLarge => (
            StatusCode::BAD_REQUEST,
            error_codes::METADATA_TOO_LARGE,
            ProtocolErrorClass::Protocol,
            "runner metadata too large".to_string(),
        ),
        IdentityError::TtlOutOfBounds => (
            StatusCode::BAD_REQUEST,
            error_codes::PAYLOAD_INVALID,
            ProtocolErrorClass::Protocol,
            "enrollment ttl out of bounds".to_string(),
        ),
        IdentityError::StoreConflict(detail) => {
            tracing::error!(detail = %detail, "identity storage conflict");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                error_codes::INTERNAL_STORAGE_FAILED,
                ProtocolErrorClass::Transient,
                "internal storage failure".to_string(),
            )
        }
        // 管理员恢复的静默窗口拒绝只在 admin CLI 路径出现；runner HTTP
        // 通道不应到达这里。防御性映射为内部错误并记录完整错误。
        IdentityError::RecoveryRunnerRecentlyActive { .. } => {
            tracing::error!(error = %err, "admin-only recovery gate reached runner HTTP API");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                error_codes::INTERNAL_STORAGE_FAILED,
                ProtocolErrorClass::Transient,
                "internal failure".to_string(),
            )
        }
        IdentityError::StoreFailure(_) | IdentityError::KeyVersionOverflow => {
            tracing::error!(error = %err, "identity storage failure");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                error_codes::INTERNAL_STORAGE_FAILED,
                ProtocolErrorClass::Transient,
                "internal storage failure".to_string(),
            )
        }
    };
    error_response(status, code, class, &detail)
}

fn error_response(
    status: StatusCode,
    code: &str,
    class: ProtocolErrorClass,
    detail: &str,
) -> Response {
    (
        status,
        Json(ProtocolErrorEnvelope {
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
    )
        .into_response()
}
