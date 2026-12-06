//! Runner 通道（Computer 身份 / 注册 / 认证 / 轮换）wire DTO 与签名 transcript。
//!
//! 版本风格与 Platform↔SEM 通道一致（`message_type` + `schema_version` +
//! request id 信封）；错误信封由 sem-infrastructure 复用
//! `cognivance-sem-protocol::ProtocolErrorEnvelope` 映射。
//!
//! transport-neutral 签名格式（D-04 算法族：Ed25519 + RFC 8785 JCS）：
//! `signed_bytes = <domain prefix>\n || canonical_json(transcript)`。
//! 两个 domain 明确分离：`SEM-RUNNER-HTTP-AUTH-V1`（Runner→SEM 持钥证明，
//! purpose 区分 authenticate / key_rotation）与 `SEM-RUNNER-ASSERTION-V1`
//! （SEM Service Identity Key 签发的 challenge 信封与身份 assertion）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use sem_domain::IdentityError;

use crate::canonical::canonical_json;

pub const RUNNER_API_VERSION: &str = "v1";
pub const RUNNER_SCHEMA_VERSION: u16 = 1;

pub const MT_ENROLLMENT_REDEEM: &str = "runner.enrollment.redeem";
pub const MT_AUTH_CHALLENGE: &str = "runner.auth.challenge";
pub const MT_AUTH_VERIFY: &str = "runner.auth.verify";
pub const MT_KEY_ROTATION: &str = "runner.key.rotation";
/// 换钥凭证申请（旧钥签名授权 → SEM 签发一次性凭证；不切换公钥）。
pub const MT_KEY_ROTATION_REQUEST: &str = "runner.key.rotation_request";
/// Runner 对 SEM Service Key 轮换通知的签名接受回执。
pub const MT_SEM_KEY_ROTATION_ACK: &str = "runner.sem_key_rotation.ack";

pub const AUTH_DOMAIN_PREFIX: &str = "SEM-RUNNER-HTTP-AUTH-V1\n";
pub const ASSERTION_DOMAIN_PREFIX: &str = "SEM-RUNNER-ASSERTION-V1\n";
pub const AUTH_AUDIENCE: &str = "sem-runner-channel-v1";
pub const ASSERTION_AUDIENCE: &str = "sem-identity-assertion-v1";

pub const ALGORITHM_ED25519: &str = "ed25519";
pub const CHALLENGE_TTL_SECONDS: u64 = 60;
pub const ASSERTION_TTL_SECONDS: u64 = 300;
pub const CODE_RANDOM_BYTES: usize = 32;
pub const RUNNER_METADATA_MAX_BYTES: usize = 4096;

/// Runner 通道错误码（`ProtocolErrorEnvelope.error.code`）。
pub mod error_codes {
    pub const RUNNER_CHANNEL_DISABLED: &str = "RUNNER_CHANNEL_DISABLED";
    pub const TRUSTED_INGRESS_REQUIRED: &str = "TRUSTED_INGRESS_REQUIRED";
    /// 请求 Host 缺失、重复，或与配置的 canonical authority 不逐字节相同。
    pub const AUTHORITY_MISMATCH: &str = "AUTHORITY_MISMATCH";
    /// Runner 通道已启用但未配置 canonical authority（fail-closed）。
    pub const AUTHORITY_NOT_CONFIGURED: &str = "AUTHORITY_NOT_CONFIGURED";
    pub const PAYLOAD_INVALID: &str = "PAYLOAD_INVALID";
    pub const VERSION_UNSUPPORTED: &str = "VERSION_UNSUPPORTED";
    pub const CODE_MALFORMED: &str = "CODE_MALFORMED";
    pub const CODE_UNKNOWN: &str = "CODE_UNKNOWN";
    pub const CODE_EXPIRED: &str = "CODE_EXPIRED";
    pub const CODE_REVOKED: &str = "CODE_REVOKED";
    pub const CODE_ALREADY_CONSUMED: &str = "CODE_ALREADY_CONSUMED";
    pub const COMPUTER_UNKNOWN: &str = "COMPUTER_UNKNOWN";
    pub const COMPUTER_RETIRED: &str = "COMPUTER_RETIRED";
    pub const COMPUTER_ALREADY_HAS_RUNNER: &str = "COMPUTER_ALREADY_HAS_RUNNER";
    pub const RUNNER_UNKNOWN: &str = "RUNNER_UNKNOWN";
    pub const RUNNER_NOT_ACTIVE: &str = "RUNNER_NOT_ACTIVE";
    pub const KEY_INVALID: &str = "KEY_INVALID";
    pub const ALGORITHM_UNSUPPORTED: &str = "ALGORITHM_UNSUPPORTED";
    pub const CHALLENGE_UNKNOWN: &str = "CHALLENGE_UNKNOWN";
    pub const CHALLENGE_EXPIRED: &str = "CHALLENGE_EXPIRED";
    pub const CHALLENGE_ALREADY_USED: &str = "CHALLENGE_ALREADY_USED";
    pub const CHALLENGE_PURPOSE_MISMATCH: &str = "CHALLENGE_PURPOSE_MISMATCH";
    pub const SIGNATURE_INVALID: &str = "SIGNATURE_INVALID";
    pub const STALE_KEY_VERSION: &str = "STALE_KEY_VERSION";
    pub const PAYLOAD_CONFLICT: &str = "PAYLOAD_CONFLICT";
    pub const METADATA_TOO_LARGE: &str = "METADATA_TOO_LARGE";
    /// 换钥凭证格式错误、与请求绑定不符或未知（fail-closed，不区分具体原因）。
    pub const ROTATION_CREDENTIAL_INVALID: &str = "ROTATION_CREDENTIAL_INVALID";
    pub const ROTATION_CREDENTIAL_EXPIRED: &str = "ROTATION_CREDENTIAL_EXPIRED";
    pub const ROTATION_CREDENTIAL_CONSUMED: &str = "ROTATION_CREDENTIAL_CONSUMED";
    /// 同一换钥请求重新申请后旧凭证已被取代。
    pub const ROTATION_CREDENTIAL_SUPERSEDED: &str = "ROTATION_CREDENTIAL_SUPERSEDED";
    /// SEM Service Key 轮换通知未知（未签发或已关闭）。
    pub const SEM_ROTATION_UNKNOWN: &str = "SEM_ROTATION_UNKNOWN";
    pub const SEM_ROTATION_EXPIRED: &str = "SEM_ROTATION_EXPIRED";
    pub const SEM_ROTATION_CLOSED: &str = "SEM_ROTATION_CLOSED";
    pub const INTERNAL_STORAGE_FAILED: &str = "INTERNAL_STORAGE_FAILED";
}

// ---------------------------------------------------------------------------
// 信封
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RunnerRequestEnvelope<T> {
    pub message_type: String,
    pub schema_version: u16,
    /// 幂等锚点：redeem / key rotation 必须在重试时复用。
    pub request_id: Uuid,
    pub payload: T,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengePurpose {
    Authenticate,
    KeyRotation,
}

impl From<ChallengePurpose> for sem_domain::ChallengePurpose {
    fn from(value: ChallengePurpose) -> Self {
        match value {
            ChallengePurpose::Authenticate => sem_domain::ChallengePurpose::Authenticate,
            ChallengePurpose::KeyRotation => sem_domain::ChallengePurpose::KeyRotation,
        }
    }
}

// ---------------------------------------------------------------------------
// 注册码格式：`<computer_id uuid>.<base64url 32B no pad>`
// ---------------------------------------------------------------------------

pub fn format_enrollment_code(computer_id: Uuid, random: &[u8; CODE_RANDOM_BYTES]) -> String {
    format_uuid_dot_random(computer_id, random)
}

pub fn parse_enrollment_code(code: &str) -> Result<(Uuid, [u8; CODE_RANDOM_BYTES]), IdentityError> {
    parse_uuid_dot_random(code)
}

// ---------------------------------------------------------------------------
// 换钥凭证格式：`<request_id uuid>.<base64url 32B no pad>`（与注册码同构，
// 但哈希落在独立表，结构性不可用于首次注册 redeem）。
// ---------------------------------------------------------------------------

/// 一次性换钥凭证明文（仅签发响应返回一次；SEM 只存 SHA-256 哈希）。
pub fn format_rotation_credential(request_id: Uuid, random: &[u8; CODE_RANDOM_BYTES]) -> String {
    format_uuid_dot_random(request_id, random)
}

/// 解析换钥凭证 → `(request_id, random)`。
pub fn parse_rotation_credential(
    code: &str,
) -> Result<(Uuid, [u8; CODE_RANDOM_BYTES]), IdentityError> {
    parse_uuid_dot_random(code)
}

fn format_uuid_dot_random(id: Uuid, random: &[u8; CODE_RANDOM_BYTES]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    format!("{id}.{}", URL_SAFE_NO_PAD.encode(random))
}

fn parse_uuid_dot_random(code: &str) -> Result<(Uuid, [u8; CODE_RANDOM_BYTES]), IdentityError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let (id_part, random_part) = code.split_once('.').ok_or(IdentityError::CodeMalformed)?;
    let id = Uuid::parse_str(id_part).map_err(|_| IdentityError::CodeMalformed)?;
    let mut random = [0u8; CODE_RANDOM_BYTES];
    let bytes = URL_SAFE_NO_PAD
        .decode(random_part)
        .map_err(|_| IdentityError::CodeMalformed)?;
    if bytes.len() != CODE_RANDOM_BYTES {
        return Err(IdentityError::CodeMalformed);
    }
    random.copy_from_slice(&bytes);
    Ok((id, random))
}

// ---------------------------------------------------------------------------
// redeem
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRedeemPayload {
    pub computer_id: Uuid,
    pub enrollment_code: String,
    /// base64（std padded）编码的 32 字节 Ed25519 公钥。
    pub public_key: String,
    pub algorithm: String,
    /// 非敏感安装元数据（runner 版本 / OS 等）；序列化 ≤ 4 KiB。
    #[serde(default)]
    pub runner_metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrollmentRedeemResult {
    pub request_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    pub enrolled_at: DateTime<Utc>,
    /// true = 同 request_id 幂等重放（返回原结果）。
    pub replay: bool,
}

// ---------------------------------------------------------------------------
// challenge / verify
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuthChallengePayload {
    pub computer_id: Uuid,
    pub purpose: ChallengePurpose,
}

/// SEM 签发的 challenge 信封（SEM Service Identity Key 对 transcript 签名）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChallengeEnvelope {
    pub challenge_id: Uuid,
    pub purpose: ChallengePurpose,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    /// 32 字节 CSPRNG，base64url 无 padding。
    pub nonce: String,
    /// unix 秒。
    pub issued_at: u64,
    /// unix 秒（issued_at + CHALLENGE_TTL_SECONDS）。
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceSignature {
    pub key_id: String,
    /// base64（std padded）64 字节 Ed25519 签名。
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthChallengeResult {
    pub envelope: ChallengeEnvelope,
    /// Runner PoP 使用的 JCS(auth_transcript)，不含 `kind` / `rotation`。
    /// 注意：`sem_service.signature` 不直接签这个字段；它签的是同一基础
    /// transcript 追加 `kind = "challenge"` 后的 challenge-envelope transcript。
    /// 客户端必须分别重建并验证这两份 canonical bytes。
    pub canonical_transcript: String,
    pub sem_service: ServiceSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuthVerifyPayload {
    pub challenge_id: Uuid,
    /// 挑战 nonce 回显（base64url）；服务端校验 SHA-256 后参与 transcript 重建。
    pub nonce: String,
    /// 对 `SEM-RUNNER-HTTP-AUTH-V1\n || JCS(transcript)` 的 Ed25519 签名（std base64）。
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IdentityAssertion {
    pub assertion_id: Uuid,
    pub audience: String,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    pub authenticated_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthVerifyResult {
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    pub authenticated_at: DateTime<Utc>,
    pub assertion_canonical: String,
    pub sem_service: ServiceSignature,
    /// 待投递的 SEM Service Key 轮换通知（无通知时缺省/为 null）。
    /// 旧客户端忽略即可；存在时 Runner 必须验签后才能暂存新公钥。
    #[serde(default)]
    pub sem_key_rotation: Option<SemKeyRotationNotice>,
}

// ---------------------------------------------------------------------------
// key rotation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeyRotationPayload {
    pub computer_id: Uuid,
    pub challenge_id: Uuid,
    pub nonce: String,
    /// base64（std padded）32 字节新公钥。
    pub new_public_key: String,
    /// 必须恰为 `current_key_version + 1`。
    pub new_key_version: u64,
    pub signature: String,
    /// 一次性换钥凭证（`runner.key.rotation_request` 签发，格式
    /// `<request_id uuid>.<base64url 32B no pad>`）；绑定本次请求，
    /// 一次性消费，不能用于首次注册。
    pub rotation_credential: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyRotationResult {
    pub request_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    pub rotated_at: DateTime<Utc>,
    pub replay: bool,
}

// ---------------------------------------------------------------------------
// 换钥凭证申请（Runner 主动换钥第一步：旧钥签名授权，SEM 签发一次性凭证）
// ---------------------------------------------------------------------------

/// `runner.key.rotation_request` payload。旧私钥对 rotation transcript
/// （与 `runner.key.rotation` 完全同形：challenge envelope + rotation 字段）
/// 签名；`runner_id` / `current_key_version` 是 SEM 交叉核对的回显字段
/// （它们同时经 challenge envelope 进入签名）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeyRotationRequestPayload {
    pub computer_id: Uuid,
    pub challenge_id: Uuid,
    pub nonce: String,
    /// 必须与 challenge envelope 的 runner_id 一致。
    pub runner_id: Uuid,
    /// 必须与 challenge envelope 的 key_version（= 当前 active 版本）一致。
    pub current_key_version: u64,
    /// base64（std padded）32 字节新公钥。
    pub new_public_key: String,
    /// 必须恰为 `current_key_version + 1`。
    pub new_key_version: u64,
    pub signature: String,
}

/// 凭证只签发一次：明文 `rotation_credential` 仅出现在本响应里，
/// SEM 只存 SHA-256 哈希。同 request_id 重新申请会作废（supersede）旧凭证
/// 并签发新凭证（`superseded = true`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyRotationRequestResult {
    pub request_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub rotation_credential: String,
    pub expires_at: DateTime<Utc>,
    pub superseded: bool,
}

// ---------------------------------------------------------------------------
// SEM Service Key 轮换（SEM 主动换钥：pull 通知 + Runner 签名回执）
// ---------------------------------------------------------------------------

/// 随 `runner.auth.verify` 响应投递的 SEM Service Key 轮换通知（pull 投递，
/// 无推送通道；见协议 §6b）。**签名者是旧 SEM Service Identity Key**；
/// Runner 用已 pin 的旧公钥验签后才可暂存新公钥（pending trust），
/// 不允许仅凭收到新公钥就信任。通知按 Runner 逐个实例化并签名：
/// transcript 绑定 `computer_id` + `runner_id` + 一次性 `nonce`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemKeyRotationNotice {
    pub notice_id: Uuid,
    pub old_key_id: String,
    pub new_key_id: String,
    /// base64（std padded）32 字节新 SEM 公钥。
    pub new_public_key: String,
    /// SEM 侧单调递增的服务密钥版本（每次 announce +1）。
    pub service_key_version: u64,
    /// base64url 无 padding 32B 随机码（防重放；ack 时原样回显）。
    pub nonce: String,
    /// 本 Runner 通知实例化的 unix 秒。
    pub issued_at: u64,
    /// unix 秒。
    pub expires_at: u64,
    /// 旧 SEM Service Identity Key 签名（SEM-RUNNER-ASSERTION-V1 域）。
    pub sem_service: ServiceSignature,
}

/// `runner.sem_key_rotation.ack` payload：Runner 用**当前 active 私钥**对
/// ack transcript（SEM-RUNNER-HTTP-AUTH-V1 域）签名，确认已暂存新 SEM 公钥。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SemKeyRotationAckPayload {
    pub notice_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    /// 通知 nonce 原样回显（base64url）。
    pub nonce: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SemKeyRotationAckResult {
    pub request_id: Uuid,
    pub notice_id: Uuid,
    pub runner_id: Uuid,
    pub acked_at: DateTime<Utc>,
    /// true = 该 Runner 已 ack 过（幂等重放）。
    pub replay: bool,
}

// ---------------------------------------------------------------------------
// transcript 构造（限定值域：ASCII 字符串 + ≤2^53 无符号整数）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RotationTranscriptFields {
    pub request_id: Uuid,
    pub new_public_key: String,
    pub new_key_version: u64,
}

/// Runner→SEM proof-of-possession transcript（authenticate / key_rotation）。
pub fn auth_transcript(
    envelope: &ChallengeEnvelope,
    authority: &str,
    rotation: Option<&RotationTranscriptFields>,
) -> serde_json::Value {
    let mut value = serde_json::json!({
        "audience": AUTH_AUDIENCE,
        "authority": authority,
        "purpose": envelope.purpose,
        "computer_id": envelope.computer_id.to_string(),
        "runner_id": envelope.runner_id.to_string(),
        "key_version": envelope.key_version,
        "challenge_id": envelope.challenge_id.to_string(),
        "nonce": envelope.nonce,
        "issued_at": envelope.issued_at,
        "expires_at": envelope.expires_at,
    });
    if let Some(rotation) = rotation {
        value["rotation"] = serde_json::json!({
            "request_id": rotation.request_id.to_string(),
            "new_public_key": rotation.new_public_key,
            "new_key_version": rotation.new_key_version,
        });
    }
    value
}

/// `domain prefix || canonical` 待签/待验字节。
pub fn auth_signed_bytes(
    envelope: &ChallengeEnvelope,
    authority: &str,
    rotation: Option<&RotationTranscriptFields>,
) -> Result<Vec<u8>, IdentityError> {
    let canonical = canonical_json(&auth_transcript(envelope, authority, rotation))
        .map_err(|_| IdentityError::SignatureInvalid)?;
    let mut bytes = AUTH_DOMAIN_PREFIX.as_bytes().to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

/// SEM→Runner challenge 信封签名 transcript（kind = "challenge"）。
pub fn challenge_envelope_transcript(
    envelope: &ChallengeEnvelope,
    authority: &str,
) -> serde_json::Value {
    let mut value = auth_transcript(envelope, authority, None);
    value["kind"] = serde_json::json!("challenge");
    value
}

pub fn challenge_envelope_signed_bytes(
    envelope: &ChallengeEnvelope,
    authority: &str,
) -> Result<Vec<u8>, IdentityError> {
    let canonical = canonical_json(&challenge_envelope_transcript(envelope, authority))
        .map_err(|_| IdentityError::SignatureInvalid)?;
    let mut bytes = ASSERTION_DOMAIN_PREFIX.as_bytes().to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

/// SEM→Runner 身份 assertion 签名 transcript（kind = "identity_assertion"）。
pub fn identity_assertion_transcript(assertion: &IdentityAssertion) -> serde_json::Value {
    serde_json::json!({
        "kind": "identity_assertion",
        "audience": assertion.audience,
        "assertion_id": assertion.assertion_id.to_string(),
        "computer_id": assertion.computer_id.to_string(),
        "runner_id": assertion.runner_id.to_string(),
        "key_version": assertion.key_version,
        "authenticated_at": assertion.authenticated_at,
        "expires_at": assertion.expires_at,
    })
}

pub fn identity_assertion_signed_bytes(
    assertion: &IdentityAssertion,
) -> Result<Vec<u8>, IdentityError> {
    let canonical = canonical_json(&identity_assertion_transcript(assertion))
        .map_err(|_| IdentityError::SignatureInvalid)?;
    let mut bytes = ASSERTION_DOMAIN_PREFIX.as_bytes().to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// SEM Service Key 轮换 transcript（kind 区分；域分离沿用既有双前缀）
// ---------------------------------------------------------------------------

/// SEM Service Key 轮换通知的签名字段（不含签名本身）。
#[derive(Debug, Clone)]
pub struct SemKeyRotationNoticeFields<'a> {
    pub notice_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub old_key_id: &'a str,
    pub new_key_id: &'a str,
    /// base64（std padded）新公钥（与 wire DTO 字段一致）。
    pub new_public_key: &'a str,
    pub service_key_version: u64,
    /// base64url 无 padding nonce。
    pub nonce: &'a str,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// SEM→Runner 轮换通知 transcript（kind = "sem_key_rotation_notice"，
/// ASSERTION 域；签名者是**旧** SEM Service Identity Key）。
pub fn sem_key_rotation_notice_transcript(
    fields: &SemKeyRotationNoticeFields<'_>,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "sem_key_rotation_notice",
        "notice_id": fields.notice_id.to_string(),
        "computer_id": fields.computer_id.to_string(),
        "runner_id": fields.runner_id.to_string(),
        "old_key_id": fields.old_key_id,
        "new_key_id": fields.new_key_id,
        "new_public_key": fields.new_public_key,
        "service_key_version": fields.service_key_version,
        "nonce": fields.nonce,
        "issued_at": fields.issued_at,
        "expires_at": fields.expires_at,
    })
}

pub fn sem_key_rotation_notice_signed_bytes(
    fields: &SemKeyRotationNoticeFields<'_>,
) -> Result<Vec<u8>, IdentityError> {
    let canonical = canonical_json(&sem_key_rotation_notice_transcript(fields))
        .map_err(|_| IdentityError::SignatureInvalid)?;
    let mut bytes = ASSERTION_DOMAIN_PREFIX.as_bytes().to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

/// Runner→SEM 轮换接受回执的签名字段。
#[derive(Debug, Clone)]
pub struct SemKeyRotationAckFields<'a> {
    pub notice_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub old_key_id: &'a str,
    pub new_key_id: &'a str,
    pub service_key_version: u64,
    /// base64url 无 padding nonce（原样回显）。
    pub nonce: &'a str,
    /// canonical authority（与其他 Runner→SEM 签名一致，绑定传输边界）。
    pub authority: &'a str,
}

/// Runner ack transcript（kind = "sem_key_rotation_ack"，AUTH 域；
/// 签名者是 Runner **当前 active** 私钥——SEM 用其保存的 active 公钥验签）。
pub fn sem_key_rotation_ack_transcript(fields: &SemKeyRotationAckFields<'_>) -> serde_json::Value {
    serde_json::json!({
        "kind": "sem_key_rotation_ack",
        "audience": AUTH_AUDIENCE,
        "authority": fields.authority,
        "notice_id": fields.notice_id.to_string(),
        "computer_id": fields.computer_id.to_string(),
        "runner_id": fields.runner_id.to_string(),
        "old_key_id": fields.old_key_id,
        "new_key_id": fields.new_key_id,
        "service_key_version": fields.service_key_version,
        "nonce": fields.nonce,
    })
}

pub fn sem_key_rotation_ack_signed_bytes(
    fields: &SemKeyRotationAckFields<'_>,
) -> Result<Vec<u8>, IdentityError> {
    let canonical = canonical_json(&sem_key_rotation_ack_transcript(fields))
        .map_err(|_| IdentityError::SignatureInvalid)?;
    let mut bytes = AUTH_DOMAIN_PREFIX.as_bytes().to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine;
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

    fn sample_envelope() -> ChallengeEnvelope {
        ChallengeEnvelope {
            challenge_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0001").unwrap(),
            purpose: ChallengePurpose::Authenticate,
            computer_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002").unwrap(),
            runner_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003").unwrap(),
            key_version: 3,
            nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_string(),
            issued_at: 1_795_608_000,
            expires_at: 1_795_608_060,
        }
    }

    #[test]
    fn enrollment_code_roundtrip_is_ambiguous_free() {
        let computer_id = Uuid::new_v4();
        let random = [7u8; CODE_RANDOM_BYTES];
        let code = format_enrollment_code(computer_id, &random);
        assert!(code.contains('.'));
        let (parsed_id, parsed_random) = parse_enrollment_code(&code).unwrap();
        assert_eq!(parsed_id, computer_id);
        assert_eq!(parsed_random, random);
        assert!(parse_enrollment_code("not-a-code").is_err());
        assert!(parse_enrollment_code(&format!("{computer_id}.###")).is_err());
        assert!(
            parse_enrollment_code(&format!("{computer_id}.AAAA")).is_err(),
            "长度错拒绝"
        );
    }

    #[test]
    fn code_random_component_has_256_bits() {
        let code = format_enrollment_code(Uuid::new_v4(), &[0u8; 32]);
        let random = code.split_once('.').unwrap().1;
        assert_eq!(random.len(), 43, "32 字节 base64url 无 padding = 43 字符");
        assert_eq!(URL_SAFE_NO_PAD.decode(random).unwrap().len(), 32);
    }

    #[test]
    fn auth_transcript_is_deterministic_and_domain_separated() {
        let envelope = sample_envelope();
        let a = auth_signed_bytes(&envelope, "sem.internal:8080", None).unwrap();
        let b = auth_signed_bytes(&envelope, "sem.internal:8080", None).unwrap();
        assert_eq!(a, b);
        assert!(a.starts_with(AUTH_DOMAIN_PREFIX.as_bytes()));
        // authority 或 purpose 变化 → 字节变化（绑定失效）。
        assert_ne!(a, auth_signed_bytes(&envelope, "other:8080", None).unwrap());
        let mut rotated = envelope.clone();
        rotated.purpose = ChallengePurpose::KeyRotation;
        assert_ne!(
            a,
            auth_signed_bytes(&rotated, "sem.internal:8080", None).unwrap()
        );
    }

    #[test]
    fn rotation_transcript_binds_new_key_and_request() {
        let envelope = sample_envelope();
        let rotation = RotationTranscriptFields {
            request_id: Uuid::new_v4(),
            new_public_key: STANDARD.encode([9u8; 32]),
            new_key_version: 4,
        };
        let with = auth_signed_bytes(&envelope, "a", Some(&rotation)).unwrap();
        let without = auth_signed_bytes(&envelope, "a", None).unwrap();
        assert_ne!(with, without);
        let mut other = rotation.clone();
        other.new_key_version = 5;
        assert_ne!(
            with,
            auth_signed_bytes(&envelope, "a", Some(&other)).unwrap()
        );
    }

    #[test]
    fn assertion_and_challenge_domains_differ_from_auth_domain() {
        let envelope = sample_envelope();
        let challenge_bytes = challenge_envelope_signed_bytes(&envelope, "a").unwrap();
        assert!(challenge_bytes.starts_with(ASSERTION_DOMAIN_PREFIX.as_bytes()));
        let assertion = IdentityAssertion {
            assertion_id: Uuid::new_v4(),
            audience: ASSERTION_AUDIENCE.to_string(),
            computer_id: envelope.computer_id,
            runner_id: envelope.runner_id,
            key_version: 1,
            authenticated_at: 1,
            expires_at: 2,
        };
        let assertion_bytes = identity_assertion_signed_bytes(&assertion).unwrap();
        assert_ne!(challenge_bytes, assertion_bytes);
        assert_ne!(
            challenge_bytes,
            auth_signed_bytes(&envelope, "a", None).unwrap()
        );
    }

    #[test]
    fn end_to_end_sign_and_verify_over_auth_transcript() {
        let seed = [42u8; 32];
        let signing = SigningKey::from_bytes(&seed);
        let verifying: VerifyingKey = signing.verifying_key();
        let envelope = sample_envelope();
        let bytes = auth_signed_bytes(&envelope, "sem:1", None).unwrap();
        let signature = signing.sign(&bytes);
        verifying
            .verify(&bytes, &signature)
            .expect("signature verifies over canonical transcript");
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(verifying.verify(&tampered, &signature).is_err());
        let sig_b64 = STANDARD.encode(signature.to_bytes());
        assert_eq!(
            Signature::from_slice(&STANDARD.decode(&sig_b64).unwrap())
                .unwrap()
                .to_bytes(),
            signature.to_bytes()
        );
    }

    fn vector_hex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0);
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    fn assert_crypto_vector(
        vectors: &serde_json::Value,
        name: &str,
        signed_bytes: &[u8],
        public_key: &[u8; 32],
    ) {
        let vector = &vectors["vectors"][name];
        let mut expected = vector["domain_prefix_utf8"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        expected.extend_from_slice(vector["canonical_utf8"].as_str().unwrap().as_bytes());
        assert_eq!(signed_bytes, expected, "{name}: exact signed bytes");
        let signature_bytes = STANDARD
            .decode(vector["signature_base64"].as_str().unwrap())
            .unwrap();
        let signature = Signature::from_slice(&signature_bytes).unwrap();
        VerifyingKey::from_bytes(public_key)
            .unwrap()
            .verify(signed_bytes, &signature)
            .unwrap_or_else(|_| panic!("{name}: deterministic signature must verify"));
    }

    #[test]
    fn cross_language_crypto_vectors_v1_match_exact_bytes_and_signatures() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/protocol/fixtures/runner-identity-crypto-v1.json"
        ))
        .unwrap();
        let runner_seed: [u8; 32] = vector_hex(
            vectors["keys"]["runner"]["private_seed_hex_test_only"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        let sem_seed: [u8; 32] = vector_hex(
            vectors["keys"]["sem_service"]["private_seed_hex_test_only"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        let runner_signing = SigningKey::from_bytes(&runner_seed);
        let sem_signing = SigningKey::from_bytes(&sem_seed);
        let runner_public = runner_signing.verifying_key().to_bytes();
        let sem_public = sem_signing.verifying_key().to_bytes();
        assert_eq!(
            STANDARD.encode(runner_public),
            vectors["keys"]["runner"]["public_key_base64"]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            STANDARD.encode(sem_public),
            vectors["keys"]["sem_service"]["public_key_base64"]
                .as_str()
                .unwrap()
        );

        let mut envelope = ChallengeEnvelope {
            challenge_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0011").unwrap(),
            purpose: ChallengePurpose::Authenticate,
            computer_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0002").unwrap(),
            runner_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0003").unwrap(),
            key_version: 3,
            nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_string(),
            issued_at: 1_795_608_000,
            expires_at: 1_795_608_060,
        };
        let authority = "sem.example.net:8443";
        let auth_bytes = auth_signed_bytes(&envelope, authority, None).unwrap();
        assert_crypto_vector(&vectors, "runner_authenticate", &auth_bytes, &runner_public);

        let new_seed: [u8; 32] = vector_hex(
            vectors["keys"]["rotation_new_runner"]["private_seed_hex_test_only"]
                .as_str()
                .unwrap(),
        )
        .try_into()
        .unwrap();
        let new_public = SigningKey::from_bytes(&new_seed).verifying_key().to_bytes();
        assert_eq!(
            STANDARD.encode(new_public),
            vectors["keys"]["rotation_new_runner"]["public_key_base64"]
                .as_str()
                .unwrap()
        );
        let rotation = RotationTranscriptFields {
            request_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0099").unwrap(),
            new_public_key: STANDARD.encode(new_public),
            new_key_version: 4,
        };
        envelope.purpose = ChallengePurpose::KeyRotation;
        let rotation_bytes = auth_signed_bytes(&envelope, authority, Some(&rotation)).unwrap();
        assert_crypto_vector(
            &vectors,
            "runner_key_rotation",
            &rotation_bytes,
            &runner_public,
        );

        let mut auth_envelope = envelope.clone();
        auth_envelope.purpose = ChallengePurpose::Authenticate;
        let challenge_auth_bytes =
            challenge_envelope_signed_bytes(&auth_envelope, authority).unwrap();
        assert_crypto_vector(
            &vectors,
            "sem_challenge_envelope_authenticate",
            &challenge_auth_bytes,
            &sem_public,
        );
        let challenge_rotation_bytes =
            challenge_envelope_signed_bytes(&envelope, authority).unwrap();
        assert_crypto_vector(
            &vectors,
            "sem_challenge_envelope_key_rotation",
            &challenge_rotation_bytes,
            &sem_public,
        );

        let assertion = IdentityAssertion {
            assertion_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0022").unwrap(),
            audience: ASSERTION_AUDIENCE.to_string(),
            computer_id: envelope.computer_id,
            runner_id: envelope.runner_id,
            key_version: 3,
            authenticated_at: 1_795_608_001,
            expires_at: 1_795_608_301,
        };
        let assertion_bytes = identity_assertion_signed_bytes(&assertion).unwrap();
        assert_crypto_vector(
            &vectors,
            "sem_identity_assertion",
            &assertion_bytes,
            &sem_public,
        );

        // SEM Service Key 轮换通知：旧 SEM key 签名（ASSERTION 域）。
        let notice_public_key = STANDARD.encode(runner_public);
        let notice_fields = SemKeyRotationNoticeFields {
            notice_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0031").unwrap(),
            computer_id: envelope.computer_id,
            runner_id: envelope.runner_id,
            old_key_id: "sem-identity-3e4d5f60",
            new_key_id: "sem-identity-7a8b9c01",
            new_public_key: &notice_public_key,
            service_key_version: 2,
            nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            issued_at: 1_795_608_000,
            expires_at: 1_795_611_600,
        };
        let notice_bytes = sem_key_rotation_notice_signed_bytes(&notice_fields).unwrap();
        assert_crypto_vector(
            &vectors,
            "sem_key_rotation_notice",
            &notice_bytes,
            &sem_public,
        );

        // Runner ack：当前 runner key 签名（AUTH 域）。
        let ack_fields = SemKeyRotationAckFields {
            notice_id: Uuid::parse_str("0197aaaa-bbbb-7ccc-8ddd-eeeeffff0031").unwrap(),
            computer_id: envelope.computer_id,
            runner_id: envelope.runner_id,
            old_key_id: "sem-identity-3e4d5f60",
            new_key_id: "sem-identity-7a8b9c01",
            service_key_version: 2,
            nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            authority,
        };
        let ack_bytes = sem_key_rotation_ack_signed_bytes(&ack_fields).unwrap();
        assert_crypto_vector(
            &vectors,
            "runner_sem_key_rotation_ack",
            &ack_bytes,
            &runner_public,
        );
    }

    /// Shape fixtures 与 Rust wire DTO / canonical transcript 的一致性：
    /// 正样本必须严格反序列化（未知字段拒绝，对应 schema 的
    /// additionalProperties:false），且 challenge canonical_transcript
    /// 必须与 Rust RFC 8785 规范化输出逐字节一致。
    #[test]
    fn runner_identity_shape_fixtures_are_conformant() {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/protocol/fixtures/runner-identity-v1-fixtures.json"
        ))
        .unwrap();
        let positive = &fixtures["positive"];

        let redeem: RunnerRequestEnvelope<EnrollmentRedeemPayload> =
            serde_json::from_value(positive["redeem_request"].clone())
                .expect("redeem_request 必须匹配 wire DTO");
        assert_eq!(redeem.message_type, "runner.enrollment.redeem");
        assert_eq!(redeem.schema_version, 1);

        let redeem_result: EnrollmentRedeemResult =
            serde_json::from_value(positive["redeem_result_201"].clone())
                .expect("redeem_result_201 必须匹配 wire DTO");
        assert!(!redeem_result.replay);

        let rotation: RunnerRequestEnvelope<KeyRotationPayload> =
            serde_json::from_value(positive["rotation_request"].clone())
                .expect("rotation_request 必须匹配 wire DTO");
        assert_eq!(rotation.message_type, MT_KEY_ROTATION);
        // 凭证字段是必填的一次性授权；格式 `<request_id>.<base64url 32B>`。
        let (cred_request_id, cred_random) =
            parse_rotation_credential(&rotation.payload.rotation_credential)
                .expect("rotation_credential 必须可解析");
        assert_eq!(cred_request_id, rotation.request_id);
        assert_eq!(
            cred_random,
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31
            ]
        );

        let rotation_issuance: RunnerRequestEnvelope<KeyRotationRequestPayload> =
            serde_json::from_value(positive["rotation_request_issuance"].clone())
                .expect("rotation_request_issuance 必须匹配 wire DTO");
        assert_eq!(rotation_issuance.message_type, MT_KEY_ROTATION_REQUEST);
        let issuance_result: KeyRotationRequestResult =
            serde_json::from_value(positive["rotation_request_issuance_result"].clone())
                .expect("rotation_request_issuance_result 必须匹配 wire DTO");

        let verify_with_notice: AuthVerifyResult =
            serde_json::from_value(positive["verify_result_with_sem_rotation_notice"].clone())
                .expect("verify_result_with_sem_rotation_notice 必须匹配 wire DTO");
        let notice = verify_with_notice
            .sem_key_rotation
            .expect("SEM 轮换通知必须被解析");
        let notice_fields = SemKeyRotationNoticeFields {
            notice_id: notice.notice_id,
            computer_id: verify_with_notice.computer_id,
            runner_id: verify_with_notice.runner_id,
            old_key_id: &notice.old_key_id,
            new_key_id: &notice.new_key_id,
            new_public_key: &notice.new_public_key,
            service_key_version: notice.service_key_version,
            nonce: &notice.nonce,
            issued_at: notice.issued_at,
            expires_at: notice.expires_at,
        };
        let _ = sem_key_rotation_notice_signed_bytes(&notice_fields).expect("notice transcript");
        let _ = issuance_result;

        let ack: RunnerRequestEnvelope<SemKeyRotationAckPayload> =
            serde_json::from_value(positive["sem_rotation_ack_request"].clone())
                .expect("sem_rotation_ack_request 必须匹配 wire DTO");
        assert_eq!(ack.message_type, MT_SEM_KEY_ROTATION_ACK);
        let ack_fields = SemKeyRotationAckFields {
            notice_id: ack.payload.notice_id,
            computer_id: ack.payload.computer_id,
            runner_id: ack.payload.runner_id,
            old_key_id: "sem-identity-shape",
            new_key_id: "sem-identity-next1",
            service_key_version: notice.service_key_version,
            nonce: &ack.payload.nonce,
            authority: "sem.internal:8080",
        };
        let _ = sem_key_rotation_ack_signed_bytes(&ack_fields).expect("ack transcript");
        let ack_result: SemKeyRotationAckResult =
            serde_json::from_value(positive["sem_rotation_ack_result"].clone())
                .expect("sem_rotation_ack_result 必须匹配 wire DTO");
        assert!(!ack_result.replay);

        let challenge: AuthChallengeResult =
            serde_json::from_value(positive["challenge_result"].clone())
                .expect("challenge_result 必须匹配 wire DTO");
        assert_eq!(challenge.envelope.purpose, ChallengePurpose::Authenticate);

        // fixture 的 canonical_transcript 是该 envelope 的 Runner 侧
        // proof transcript 的 JCS 字节；authority 为 fixture 样本值。
        let transcript = auth_transcript(&challenge.envelope, "sem.internal:8080", None);
        let canonical = crate::canonical::canonical_json(&transcript).expect("canonical");
        assert_eq!(
            String::from_utf8(canonical).unwrap(),
            challenge.canonical_transcript,
            "fixture canonical transcript 必须与 Rust 规范化逐字节一致"
        );

        // schema 声明 state-changing payload 拒绝未声明字段：Rust 解析必须
        // 同样严格（信封层与 payload 层）。
        let mut payload_extra = positive["redeem_request"].clone();
        payload_extra["payload"]["unexpected"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<RunnerRequestEnvelope<EnrollmentRedeemPayload>>(payload_extra)
                .is_err(),
            "未声明的 payload 字段必须被拒绝"
        );
        let mut envelope_extra = positive["rotation_request"].clone();
        envelope_extra["unexpected_top_level"] = serde_json::json!(1);
        assert!(
            serde_json::from_value::<RunnerRequestEnvelope<KeyRotationPayload>>(envelope_extra)
                .is_err(),
            "未声明的信封字段必须被拒绝"
        );
    }
}
