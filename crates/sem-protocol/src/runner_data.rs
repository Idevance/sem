//! Runner Data Channel V1 wire DTOs（`RUNNER-SEM-DATA-CHANNEL-V1-DRAFT`）。
//!
//! 信封风格与身份通道一致（`RunnerRequestEnvelope`）；错误信封复用
//! `ProtocolErrorEnvelope`。会话 transcript 沿用 `SEM-RUNNER-ASSERTION-V1`
//! domain（kind = "data_channel_session"）；PoP proof 沿用
//! `SEM-RUNNER-HTTP-AUTH-V1` domain（purpose = data_session）。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::runner_identity::RunnerRequestEnvelope;

pub const MT_DATA_SESSION: &str = "runner.data.session";
pub const MT_DATA_HEARTBEAT: &str = "runner.data.heartbeat";
pub const MT_DATA_RESOURCE_REPORT: &str = "runner.data.resource_report";
pub const MT_DATA_EXECUTION_POLL: &str = "runner.data.execution_poll";
pub const MT_DATA_EXECUTION_RECEIPT: &str = "runner.data.execution_receipt";
pub const MT_DATA_EXECUTION_OBSERVATION: &str = "runner.data.execution_observation";

pub const DATA_SESSION_AUDIENCE: &str = "sem-runner-data-session-v1";
pub const DATA_SESSION_KIND: &str = "data_channel_session";

pub const POLL_WAIT_MIN_MS: u64 = 0;
pub const POLL_WAIT_MAX_MS: u64 = 30_000;
pub const DATA_SESSION_TTL_SECONDS: u64 = 600;

/// 数据通道新增错误码（复用身份通道错误码的判定纪律：分支看
/// status + code，未知 code 一律不可重试）。
pub mod data_error_codes {
    pub const SESSION_UNKNOWN: &str = "SESSION_UNKNOWN";
    pub const SESSION_EXPIRED: &str = "SESSION_EXPIRED";
    pub const SESSION_REVOKED: &str = "SESSION_REVOKED";
    pub const DELIVERY_UNKNOWN: &str = "DELIVERY_UNKNOWN";
    pub const DELIVERY_ALREADY_TERMINAL: &str = "DELIVERY_ALREADY_TERMINAL";
    pub const OBSERVATION_CONFLICT: &str = "OBSERVATION_CONFLICT";
    pub const COMPUTER_SLOT_OCCUPIED: &str = "COMPUTER_SLOT_OCCUPIED";
    pub const POLL_WAIT_INVALID: &str = "POLL_WAIT_INVALID";
}

// ---------------------------------------------------------------------------
// data_session（签发请求复用 PoP proof 形态）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DataSessionPayload {
    pub computer_id: Uuid,
    pub challenge_id: Uuid,
    pub nonce: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DataSessionResult {
    pub session_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub session_canonical: String,
    pub sem_service: crate::runner_identity::ServiceSignature,
}

/// `data_channel_session` transcript（kind/audience 与 identity assertion
/// 分离；domain 前缀共用 `SEM-RUNNER-ASSERTION-V1`）。
pub fn data_session_transcript(
    session_id: Uuid,
    computer_id: Uuid,
    runner_id: Uuid,
    key_version: u64,
    issued_at: u64,
    expires_at: u64,
) -> serde_json::Value {
    serde_json::json!({
        "kind": DATA_SESSION_KIND,
        "audience": DATA_SESSION_AUDIENCE,
        "session_id": session_id.to_string(),
        "computer_id": computer_id.to_string(),
        "runner_id": runner_id.to_string(),
        "key_version": key_version,
        "issued_at": issued_at,
        "expires_at": expires_at,
    })
}

pub fn data_session_signed_bytes(
    session_id: Uuid,
    computer_id: Uuid,
    runner_id: Uuid,
    key_version: u64,
    issued_at: u64,
    expires_at: u64,
) -> Result<Vec<u8>, crate::canonical::CanonicalJsonError> {
    use crate::canonical::canonical_json;
    use crate::runner_identity::ASSERTION_DOMAIN_PREFIX;
    let canonical = canonical_json(&data_session_transcript(
        session_id,
        computer_id,
        runner_id,
        key_version,
        issued_at,
        expires_at,
    ))?;
    let mut bytes = ASSERTION_DOMAIN_PREFIX.as_bytes().to_vec();
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// 心跳 / 资源
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorState {
    Healthy,
    Degraded,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatPayload {
    pub supervisor_state: SupervisorState,
    pub accepting_work: bool,
    #[serde(default)]
    pub draining: bool,
    pub active_execution_count: u32,
    #[serde(default)]
    pub boot_id: Option<Uuid>,
    #[serde(default)]
    pub runner_monotonic_uptime_ms: Option<u64>,
    /// 主机环境上报（additive；IVP-SEM-RUNNER-DATA-001）。absent = 未采集；
    /// SEM 原样存储不做语义校验，各字段 ≤128 字符（服务端 422 裁决）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_env: Option<HostEnv>,
}

/// Runner 主机环境：全字段可选（部分采集合法）；strict face（未知键拒绝，
/// 与心跳整体一致）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HostEnv {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HeartbeatResult {
    /// 服务端时钟 unix 秒；freshness 只看这个。
    pub received_at: u64,
    pub session_expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResourceReportPayload {
    /// Runner 采样 unix 秒（仅记录；freshness 裁决用 SEM received_at）。
    pub sampled_at: u64,
    #[serde(default)]
    pub cpu: Option<serde_json::Value>,
    #[serde(default)]
    pub memory: Option<serde_json::Value>,
    #[serde(default)]
    pub disks: Option<serde_json::Value>,
    #[serde(default)]
    pub runner_load: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourceReportResult {
    pub resource_report_id: Uuid,
    pub received_at: u64,
}

// ---------------------------------------------------------------------------
// poll / 回执 / 观测
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPollPayload {
    #[serde(default = "default_wait_ms")]
    pub wait_ms: u64,
}

fn default_wait_ms() -> u64 {
    0
}

/// claim 响应的派发载荷（PLATFORM-001 0.3 §3A-1：派发命令只携带标识符、
/// bootstrap 引用对象、harness_profile 与 runner_requirements）。两个新成员
/// 均为 additive optional（D27-10 执行路径票随派发载荷附带；bootstrap 引用
/// v1 = execution_id 同值，无需独立 wire 成员）：
/// - `instruction_profile`：Runner 侧固定引导模板选择器（D27-3，词表权威落
///   Runner 仓库适配面）；
/// - `setup_ticket`：一次性执行路径凭据票（签发时机 = claim 绑定；绑定维度
///   = (runner, execution)；兑换面复用既有 setup-tickets/redeem）。
///
/// 本结构无 `deny_unknown_fields`（既有纪律）：旧 Runner 对新成员缺省容忍。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeliveryOffer {
    pub delivery_id: Uuid,
    pub execution_id: Uuid,
    pub binding_epoch: u64,
    pub harness_profile: String,
    pub prompt: PromptBody,
    #[serde(default)]
    pub correlation_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_ticket: Option<ExecutionSetupTicketOffer>,
}

/// 执行路径 setup_ticket 派发载荷（D27-10）。票值为一次性不透明随机串
/// （≥128bit 熵；兑换即吊销；TTL 见 expires_at）。凭据本体不在派发载荷
/// 内——只在票兑换响应中回带（票非业务内容非 cpk_ 本体，不触 §3A-2 红线）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSetupTicketOffer {
    pub ticket_id: Uuid,
    pub ticket: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PromptBody {
    pub content_type: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseOffer {
    pub execution_id: Uuid,
    pub binding_epoch: u64,
    pub release_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionPollResult {
    #[serde(default)]
    pub deliveries: Vec<DeliveryOffer>,
    #[serde(default)]
    pub releases: Vec<ReleaseOffer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeliveryReceiptPayload {
    pub delivery_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptDisposition {
    Accepted,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeliveryReceiptResult {
    pub delivery_id: Uuid,
    pub receipt: ReceiptDisposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationType {
    Started,
    Exited,
    Uncertain,
}

/// 退出状态 tagged union：code / signal / unknown 互斥（§8.4）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExitStatus {
    Code { code: i32 },
    Signal { signal: i32 },
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionObservationPayload {
    pub observation_id: Uuid,
    pub delivery_id: Uuid,
    pub execution_id: Uuid,
    pub binding_epoch: u64,
    pub observation_type: ObservationType,
    /// Runner 观察时刻 unix 秒（记录用；SEM 另存 received_at）。
    pub observed_at: u64,
    #[serde(default)]
    pub exit: Option<ExitStatus>,
    #[serde(default)]
    pub process_identity: Option<serde_json::Value>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationDisposition {
    Accepted,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionObservationResult {
    pub observation_id: Uuid,
    pub disposition: ObservationDisposition,
}

// ---------------------------------------------------------------------------
// 会话请求头与校验辅助
// ---------------------------------------------------------------------------

pub const HEADER_RUNNER_SESSION: &str = "x-sem-runner-session";

/// Runner 侧重建 envelope transcript 的会话校验入口（与 identity assertion
/// 同构：key_id 等值 → pinned 公钥验签 → 域/身份/期限核对）。
pub fn verify_data_session_shape(
    session_canonical: &str,
    expected: (Uuid, Uuid, u64),
) -> Result<(Uuid, u64, u64), String> {
    let parsed: serde_json::Value = serde_json::from_str(session_canonical)
        .map_err(|e| format!("session_canonical is not JSON: {e}"))?;
    let object = parsed
        .as_object()
        .ok_or("session_canonical is not an object")?;
    const EXPECTED: [&str; 8] = [
        "kind",
        "audience",
        "session_id",
        "computer_id",
        "runner_id",
        "key_version",
        "issued_at",
        "expires_at",
    ];
    if object.len() != EXPECTED.len() || EXPECTED.iter().any(|k| !object.contains_key(*k)) {
        return Err("session has an unexpected field set".into());
    }
    if object["kind"].as_str() != Some(DATA_SESSION_KIND)
        || object["audience"].as_str() != Some(DATA_SESSION_AUDIENCE)
    {
        return Err("session kind/audience mismatch".into());
    }
    let (computer_id, runner_id, key_version) = expected;
    if object["computer_id"].as_str() != Some(&computer_id.to_string())
        || object["runner_id"].as_str() != Some(&runner_id.to_string())
        || object["key_version"].as_u64() != Some(key_version)
    {
        return Err("session identity tuple mismatch".into());
    }
    let issued_at = object["issued_at"].as_u64().ok_or("issued_at invalid")?;
    let expires_at = object["expires_at"].as_u64().ok_or("expires_at invalid")?;
    let session_id: Uuid = object["session_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or("session_id invalid")?;
    Ok((session_id, issued_at, expires_at))
}

/// poll wait 边界校验。
pub fn validate_poll_wait(wait_ms: u64) -> Result<(), String> {
    if (POLL_WAIT_MIN_MS..=POLL_WAIT_MAX_MS).contains(&wait_ms) {
        Ok(())
    } else {
        Err(format!(
            "wait_ms must be within [{POLL_WAIT_MIN_MS}, {POLL_WAIT_MAX_MS}]"
        ))
    }
}

/// 信封别名：本通道全部请求共用身份通道信封结构。
pub type DataRequestEnvelope<T> = RunnerRequestEnvelope<T>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_wait_bounds_are_enforced() {
        assert!(validate_poll_wait(0).is_ok());
        assert!(validate_poll_wait(30_000).is_ok());
        assert!(validate_poll_wait(30_001).is_err());
    }

    #[test]
    fn exit_status_tagged_union_serializes_without_extra_fields() {
        let code = serde_json::to_value(ExitStatus::Code { code: 7 }).unwrap();
        assert_eq!(code, serde_json::json!({"kind": "code", "code": 7}));
        let unknown = serde_json::to_value(ExitStatus::Unknown).unwrap();
        assert_eq!(unknown, serde_json::json!({"kind": "unknown"}));
        let parsed: ExitStatus =
            serde_json::from_value(serde_json::json!({"kind": "signal", "signal": 15})).unwrap();
        assert_eq!(parsed, ExitStatus::Signal { signal: 15 });
    }

    #[test]
    fn session_shape_rejects_field_set_drift() {
        let sid = Uuid::new_v4();
        let cid = Uuid::new_v4();
        let rid = Uuid::new_v4();
        let canonical =
            serde_json::to_string(&data_session_transcript(sid, cid, rid, 2, 100, 700)).unwrap();
        let (parsed_sid, issued, expires) =
            verify_data_session_shape(&canonical, (cid, rid, 2)).unwrap();
        assert_eq!(parsed_sid, sid);
        assert_eq!((issued, expires), (100, 700));
        // 键集合漂移 fail-closed。
        let mut drifted: serde_json::Value = serde_json::from_str(&canonical).unwrap();
        drifted["extra"] = serde_json::json!(1);
        assert!(verify_data_session_shape(&drifted.to_string(), (cid, rid, 2)).is_err());
        assert!(verify_data_session_shape(&canonical, (cid, rid, 3)).is_err());
    }

    #[test]
    fn heartbeat_and_observation_payloads_are_strict() {
        let hb: serde_json::Value = serde_json::json!({
            "supervisor_state": "healthy", "accepting_work": true,
            "draining": false, "active_execution_count": 0,
            "unexpected": 1
        });
        assert!(serde_json::from_value::<HeartbeatPayload>(hb).is_err());
        let obs: serde_json::Value = serde_json::json!({
            "observation_id": Uuid::nil(), "delivery_id": Uuid::nil(),
            "execution_id": Uuid::nil(), "binding_epoch": 1,
            "observation_type": "exited", "observed_at": 1,
            "exit": {"kind": "unknown"}
        });
        let parsed: ExecutionObservationPayload = serde_json::from_value(obs).unwrap();
        assert_eq!(parsed.exit, Some(ExitStatus::Unknown));
    }

    #[test]
    fn heartbeat_host_env_is_optional_and_strict() {
        // 旧 Runner（无 host_env）向后兼容：absent → None。
        let legacy: serde_json::Value = serde_json::json!({
            "supervisor_state": "healthy", "accepting_work": true,
            "draining": false, "active_execution_count": 0,
        });
        let parsed: HeartbeatPayload = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.host_env, None);

        // 全字段可选：部分采集合法；空对象 = 四字段全 None。
        let partial = serde_json::json!({
            "supervisor_state": "healthy", "accepting_work": true,
            "active_execution_count": 0, "host_env": {"arch": "x86_64"},
        });
        let parsed: HeartbeatPayload = serde_json::from_value(partial).unwrap();
        assert_eq!(
            parsed.host_env,
            Some(HostEnv {
                ip: None,
                os: None,
                os_version: None,
                arch: Some("x86_64".into()),
            })
        );

        // strict face：host_env 内未知键拒绝（与心跳整体纪律一致）。
        let unknown_key = serde_json::json!({
            "supervisor_state": "healthy", "accepting_work": true,
            "active_execution_count": 0,
            "host_env": {"ip": "10.0.0.1", "unexpected": 1},
        });
        assert!(serde_json::from_value::<HeartbeatPayload>(unknown_key).is_err());
    }
}
