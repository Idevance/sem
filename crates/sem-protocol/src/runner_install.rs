//! Runner Install Channel V1 wire DTOs（`IVP-SEM-RUNNER-INSTALL-001` Approved 0.1.0）。
//!
//! 信封风格与身份/数据通道一致（`RunnerRequestEnvelope`）；错误信封复用
//! `ProtocolErrorEnvelope`。message_type 词表为本协议自有（**不**加入
//! DATA-001 冻结词表）：`runner.install.poll` / `runner.install.receipt` /
//! `runner.install.progress` / `runner.install.result`。
//!
//! 字段封闭性（协议 §5.1 规范）：安装命令的全部字段即本文件的 offer 结构；
//! **不存在** `command_line`/`script`/`args_generic` 等开放执行字段。任何一层
//! 未知字段均拒绝（`deny_unknown_fields`，协议 §5.0 子对象约束）。
//!
//! 无 shell 语义（执行边界 R-133-3/OC-3）：`validate.version_command_args`
//! 是参数数组逐项传递，不经 shell/解释器/PATH 查找；字符白名单
//! `[A-Za-z0-9-_.]` 同时排除路径分隔符/重定向/管道字符。服务端与客户端
//! **双侧校验**（本模块的 `validate_offer_shape` 两端共用同一条规则源）。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::runner_identity::RunnerRequestEnvelope;

pub const MT_INSTALL_POLL: &str = "runner.install.poll";
pub const MT_INSTALL_RECEIPT: &str = "runner.install.receipt";
pub const MT_INSTALL_PROGRESS: &str = "runner.install.progress";
pub const MT_INSTALL_RESULT: &str = "runner.install.result";

/// 安装命令 payload 上限（协议 §4）：命令 payload ≤ 256 KiB；
/// 凭据字段 ≤ 8 KiB。
pub const CREDENTIAL_VALUE_MAX_BYTES: usize = 8 * 1024;
/// progress/result detail 上限（协议 §5.3/§5.4）。
pub const INSTALL_DETAIL_MAX_CHARS: usize = 256;
/// 长轮询 wait 上限（同 DATA-001 口径，协议 §4）。
pub const INSTALL_POLL_WAIT_MAX_MS: u64 = 30_000;
/// 结果超时窗默认值（协议 §8：6h，env `SEM_INSTALL_RESULT_TIMEOUT` 可调）。
pub const INSTALL_RESULT_TIMEOUT_SECS: i64 = 6 * 3600;

/// 本通道错误码（复用身份/数据通道判定纪律：分支看 status + code，
/// 未知 code 一律不可重试；协议 §7）。
pub mod install_error_codes {
    pub const COMMAND_INVALID: &str = "COMMAND_INVALID";
    pub const VERSION_UNSUPPORTED: &str = "VERSION_UNSUPPORTED";
    pub const SESSION_UNKNOWN: &str = "SESSION_UNKNOWN";
    pub const SESSION_REVOKED: &str = "SESSION_REVOKED";
    pub const COMMAND_UNKNOWN: &str = "COMMAND_UNKNOWN";
    pub const COMMAND_ALREADY_TERMINAL: &str = "COMMAND_ALREADY_TERMINAL";
    pub const PROGRESS_CONFLICT: &str = "PROGRESS_CONFLICT";
    pub const SESSION_EXPIRED: &str = "SESSION_EXPIRED";
    pub const INSTALL_SLOT_OCCUPIED: &str = "INSTALL_SLOT_OCCUPIED";
}

// ---------------------------------------------------------------------------
// 闭集枚举
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallCommandKind {
    /// 0.1.0 唯一定义值（`runner_update` 为 132 线预留，本协议不定义其语义）。
    HarnessInstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallPhase {
    Download,
    Verify,
    Install,
    Configure,
    Validate,
}

impl InstallPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallPhase::Download => "download",
            InstallPhase::Verify => "verify",
            InstallPhase::Install => "install",
            InstallPhase::Configure => "configure",
            InstallPhase::Validate => "validate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallProgressStatus {
    Started,
    Done,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallOutcome {
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallCredentialKind {
    #[serde(rename = "cpk_api_key")]
    CpkApiKey,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    Http,
    Sse,
}

/// reason_code 注册表（协议 §5.4 闭集；新增值随协议修订演进）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallReasonCode {
    HashMismatch,
    PathOutsideRoot,
    CredentialUnavailable,
    InstallFailed,
    ConfigureFailed,
    ValidateFailed,
}

impl InstallReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallReasonCode::HashMismatch => "hash_mismatch",
            InstallReasonCode::PathOutsideRoot => "path_outside_root",
            InstallReasonCode::CredentialUnavailable => "credential_unavailable",
            InstallReasonCode::InstallFailed => "install_failed",
            InstallReasonCode::ConfigureFailed => "configure_failed",
            InstallReasonCode::ValidateFailed => "validate_failed",
        }
    }

    /// 注册表的 phase 约束（协议 §5.4）；failed 结果必须落在这组配对内。
    pub fn allows_phase(self, phase: InstallPhase) -> bool {
        match self {
            InstallReasonCode::HashMismatch => phase == InstallPhase::Verify,
            InstallReasonCode::PathOutsideRoot => {
                phase == InstallPhase::Download || phase == InstallPhase::Verify
            }
            InstallReasonCode::CredentialUnavailable => phase == InstallPhase::Configure,
            InstallReasonCode::InstallFailed => phase == InstallPhase::Install,
            InstallReasonCode::ConfigureFailed => phase == InstallPhase::Configure,
            InstallReasonCode::ValidateFailed => phase == InstallPhase::Validate,
        }
    }
}

// ---------------------------------------------------------------------------
// offer payload（协议 §5.1）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallArtifact {
    pub artifact_id: String,
    pub version: String,
    /// https/http URI；**不得携带凭据类 query 参数**（协议 §5.1 规范——
    /// 本实现按保守口径拒绝任何 query 组件；带签名/令牌的带参 URL 须随
    /// 协议修订显式定义后方可出现）。
    pub download_url: String,
    /// 64 位小写十六进制，强制比对。
    pub sha256: String,
    /// int > 0。
    pub size_bytes: i64,
    /// 0.1.0 保留不校验（设计候选 O-2）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallTarget {
    /// Runner 本地 profile 映射键（同 DATA-001 语义）。
    pub harness_profile: String,
    /// 目标机绝对路径；必须位于 Runner 按 harness_profile 配置的声明根目录
    /// 之下（根目录护栏，Runner 端执行前校验——双侧校验的客户端侧）。
    pub install_dir: String,
    /// Harness MCP 配置文件路径（同根目录护栏约束）。
    pub config_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRegistration {
    /// 1..128 字符。
    pub server_name: String,
    /// https/http URI。
    pub url: String,
    /// 1..64 字符，仅字母数字与 `-`（HTTP header 名安全子集）。
    pub header_name: String,
    pub transport: McpTransport,
}

/// offer 线路上的凭据对象（协议 §5.1）。`value` 仅允许出现在本对象内——
/// 永不入日志/审计/ops 读面/错误消息/progress/result 回显/journal（TB-013；
/// journal 只落 §5.6.1 凭据脱敏视图：kind/key_id/fingerprint/value_length）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallCredential {
    pub kind: InstallCredentialKind,
    /// ≤ 8 KiB；`kind=none` 时为空串且不得含任何机密。
    pub value: String,
    pub key_id: String,
    /// sha256 前 16 位（小写十六进制）；`kind=none` 时为空串。
    pub fingerprint: String,
}

/// journal/审计凭据脱敏视图（协议 §5.6.1）：value 以占位呈现，非明文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallCredentialRedacted {
    pub kind: InstallCredentialKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    pub value_length: usize,
}

impl InstallCredential {
    /// §5.6.1 凭据脱敏视图（journal / 审计 / 日志统一用这一形态）。
    pub fn redacted(&self) -> InstallCredentialRedacted {
        InstallCredentialRedacted {
            kind: self.kind,
            key_id: (!self.key_id.is_empty()).then(|| self.key_id.clone()),
            fingerprint: (!self.fingerprint.is_empty()).then(|| self.fingerprint.clone()),
            value_length: self.value.len(),
        }
    }
}

/// 字段化验证步骤白名单（协议 §5.1）：无 shell 语义，argv 直传给安装产物内
/// 由 `artifact_id + harness_profile` 经 Runner 本地映射确定的主可执行文件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallValidate {
    /// ≤ 8 项，每项 ≤ 64 字符，仅字母数字 `-_.`；不经 shell、不经解释器、
    /// 不经 PATH 查找；绑定目标只能是本次安装的产物。
    pub version_command_args: Vec<String>,
    /// 期望退出码（值域 ≥ 0；评审残留观察 1 的 schema 化处置）。
    pub expect_exit_code: i64,
}

/// poll offer（协议 §5.1；`commands[]` 至多一条）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallOffer {
    pub command_id: Uuid,
    pub command_kind: InstallCommandKind,
    pub artifact: InstallArtifact,
    pub target: InstallTarget,
    pub mcp_registration: McpRegistration,
    pub credential: InstallCredential,
    pub validate: InstallValidate,
    /// 命令创建时间（RFC 3339 UTC）。
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// 重试链溯源（新命令引用被重试命令）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries_command_id: Option<Uuid>,
}

// ---------------------------------------------------------------------------
// poll / receipt / progress / result（协议 §5.2–§5.4）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstallPollPayload {
    #[serde(default = "default_install_wait_ms")]
    pub wait_ms: u64,
}

fn default_install_wait_ms() -> u64 {
    0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallPollResult {
    #[serde(default)]
    pub commands: Vec<InstallOffer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstallReceiptPayload {
    pub command_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallReceiptDisposition {
    Accepted,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallReceiptResult {
    pub command_id: Uuid,
    pub receipt: InstallReceiptDisposition,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstallProgressPayload {
    /// Runner 铸造；幂等键（payload hash 比对，冲突 409）。
    pub progress_id: Uuid,
    pub command_id: Uuid,
    pub phase: InstallPhase,
    pub status: InstallProgressStatus,
    /// ≤256 字符；不得包含凭据值/配置文件内容/下载响应体（redaction 纪律）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallFactDisposition {
    Accepted,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallProgressResult {
    pub progress_id: Uuid,
    pub disposition: InstallFactDisposition,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InstallResultPayload {
    /// Runner 铸造；幂等键。
    pub result_id: Uuid,
    pub command_id: Uuid,
    pub outcome: InstallOutcome,
    /// failed 必填；succeeded 可省。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<InstallPhase>,
    /// failed 必填（闭集注册表）；succeeded 必须省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<InstallReasonCode>,
    /// succeeded 时回填实际版本。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    /// ≤256 字符；同 progress redaction 纪律。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InstallResultResponse {
    pub result_id: Uuid,
    pub disposition: InstallFactDisposition,
}

/// 信封别名：本通道全部请求共用身份通道信封结构。
pub type InstallRequestEnvelope<T> = RunnerRequestEnvelope<T>;

// ---------------------------------------------------------------------------
// 白名单校验（§5.1；服务端与客户端双侧共用）
// ---------------------------------------------------------------------------

/// 单个 validate 参数的字符白名单：仅字母数字与 `-_.`（同时排除路径分隔符、
/// 重定向、管道等任何 shell 元字符——无 shell 语义的字符级锁死）。
fn is_allowlist_arg(arg: &str) -> bool {
    !arg.is_empty()
        && arg.chars().count() <= 64
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// HTTP header 名安全子集：仅字母数字与 `-`，1..64 字符。
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// 64 位小写十六进制。
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// 16 位小写十六进制指纹。
fn is_fingerprint_hex(value: &str) -> bool {
    value.len() == 16
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// https/http URI 且**不含 query 组件**（§5.1 download_url 禁凭据类 query——
/// 保守口径：0.1.0 拒绝任何 `?`；带签名/令牌的带参 URL 须随协议修订引入）。
pub fn is_plain_http_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && !value.contains('?')
        && !value.contains('#')
        && url::Url::parse(value).is_ok()
}

/// offer 全字段白名单校验（§5.1 字段封闭 + 格式约束）。SEM 铸造时同检
/// （违例拒绝入队）；Runner 收到 offer 后执行前再检（双侧校验）。
/// 返回 Err(detail) 时 detail 为静态约束描述（不含任何 payload 内容回显，
/// redaction 纪律）。
pub fn validate_offer_shape(offer: &InstallOffer) -> Result<(), String> {
    let artifact = &offer.artifact;
    if artifact.artifact_id.is_empty() || artifact.artifact_id.chars().count() > 128 {
        return Err("payload.artifact.artifact_id must be 1..128 characters".into());
    }
    if artifact.version.is_empty() || artifact.version.chars().count() > 128 {
        return Err("payload.artifact.version must be 1..128 characters".into());
    }
    if !is_plain_http_url(&artifact.download_url) {
        return Err(
            "payload.artifact.download_url must be an http/https URI without query or fragment"
                .into(),
        );
    }
    if !is_sha256_hex(&artifact.sha256) {
        return Err("payload.artifact.sha256 must be 64 lowercase hex characters".into());
    }
    if artifact.size_bytes <= 0 {
        return Err("payload.artifact.size_bytes must be > 0".into());
    }

    let target = &offer.target;
    if target.harness_profile.is_empty() || target.harness_profile.chars().count() > 128 {
        return Err("payload.target.harness_profile must be 1..128 characters".into());
    }
    if target.install_dir.is_empty() {
        return Err("payload.target.install_dir must be an absolute path".into());
    }
    if target.config_path.is_empty() {
        return Err("payload.target.config_path must be an absolute path".into());
    }

    let mcp = &offer.mcp_registration;
    if mcp.server_name.is_empty() || mcp.server_name.chars().count() > 128 {
        return Err("payload.mcp_registration.server_name must be 1..128 characters".into());
    }
    if !is_plain_http_url(&mcp.url) {
        return Err(
            "payload.mcp_registration.url must be an http/https URI without query or fragment"
                .into(),
        );
    }
    if !is_valid_header_name(&mcp.header_name) {
        return Err(
            "payload.mcp_registration.header_name must be 1..64 alphanumeric/hyphen characters"
                .into(),
        );
    }

    let credential = &offer.credential;
    if credential.value.len() > CREDENTIAL_VALUE_MAX_BYTES {
        return Err("payload.credential.value exceeds 8 KiB".into());
    }
    match credential.kind {
        InstallCredentialKind::CpkApiKey => {
            if credential.value.is_empty() {
                return Err(
                    "payload.credential.value must be non-empty for kind=cpk_api_key".into(),
                );
            }
            if credential.key_id.is_empty() || credential.key_id.chars().count() > 128 {
                return Err("payload.credential.key_id must be 1..128 characters".into());
            }
            if !is_fingerprint_hex(&credential.fingerprint) {
                return Err(
                    "payload.credential.fingerprint must be 16 lowercase hex characters".into(),
                );
            }
        }
        InstallCredentialKind::None => {
            // kind=none 时 value 为空串且不得含任何机密（协议 §5.1）。
            if !credential.value.is_empty() {
                return Err("payload.credential.value must be empty for kind=none".into());
            }
        }
    }

    let validate = &offer.validate;
    if validate.version_command_args.len() > 8 {
        return Err("payload.validate.version_command_args must have at most 8 items".into());
    }
    for (index, arg) in validate.version_command_args.iter().enumerate() {
        if !is_allowlist_arg(arg) {
            // 不回显 arg 内容（redaction 纪律；违例字符不进错误消息）。
            return Err(format!(
                "payload.validate.version_command_args[{index}] violates the allowlist \
                 (1..64 characters of [A-Za-z0-9-_.])"
            ));
        }
    }
    if validate.expect_exit_code < 0 {
        return Err("payload.validate.expect_exit_code must be >= 0".into());
    }
    Ok(())
}

/// progress/result detail redaction 形状校验（长度上限；凭据值扫描由 SEM 端
/// 用存储密文解密比对、Runner 端用本地持有的值比对——见各端实现）。
pub fn validate_detail_shape(detail: Option<&str>) -> Result<(), String> {
    if let Some(detail) = detail {
        if detail.chars().count() > INSTALL_DETAIL_MAX_CHARS {
            return Err("payload.detail exceeds 256 characters".into());
        }
    }
    Ok(())
}

/// poll wait 边界校验（同 DATA-001 口径）。
pub fn validate_install_poll_wait(wait_ms: u64) -> Result<(), String> {
    if wait_ms <= INSTALL_POLL_WAIT_MAX_MS {
        Ok(())
    } else {
        Err(format!(
            "wait_ms must be within [0, {INSTALL_POLL_WAIT_MAX_MS}]"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_offer() -> InstallOffer {
        InstallOffer {
            command_id: Uuid::new_v4(),
            command_kind: InstallCommandKind::HarnessInstall,
            artifact: InstallArtifact {
                artifact_id: "opencode-cli-windows-x64".into(),
                version: "2.5.0".into(),
                download_url: "https://frontend.internal/download/opencode-cli-windows-x64-2.5.0"
                    .into(),
                sha256: "a".repeat(64),
                size_bytes: 1024,
                signature: None,
            },
            target: InstallTarget {
                harness_profile: "opencode".into(),
                install_dir: "C:\\Tools\\opencode-2.5.0".into(),
                config_path: "C:\\Users\\op\\.config\\opencode\\opencode.json".into(),
            },
            mcp_registration: McpRegistration {
                server_name: "ai-pm".into(),
                url: "http://10.1.1.20:18090/mcp".into(),
                header_name: "Authorization".into(),
                transport: McpTransport::Http,
            },
            credential: InstallCredential {
                kind: InstallCredentialKind::CpkApiKey,
                value: "cpk_test_value".into(),
                key_id: "key-1".into(),
                fingerprint: "0123456789abcdef".into(),
            },
            validate: InstallValidate {
                version_command_args: vec!["--version".into()],
                expect_exit_code: 0,
            },
            created_at: chrono::Utc::now(),
            retries_command_id: None,
        }
    }

    #[test]
    fn valid_offer_passes() {
        assert!(validate_offer_shape(&base_offer()).is_ok());
    }

    #[test]
    fn shell_metacharacters_are_rejected() {
        let mut offer = base_offer();
        offer.validate.version_command_args = vec!["a;b".into()];
        assert!(validate_offer_shape(&offer).is_err());
        offer.validate.version_command_args = vec!["a|b".into()];
        assert!(validate_offer_shape(&offer).is_err());
        offer.validate.version_command_args = vec!["a>b".into()];
        assert!(validate_offer_shape(&offer).is_err());
        offer.validate.version_command_args = vec!["path/seg".into()];
        assert!(validate_offer_shape(&offer).is_err());
        offer.validate.version_command_args = vec!["path\\seg".into()];
        assert!(validate_offer_shape(&offer).is_err());
        // 白名单允许集内的字符合法。
        offer.validate.version_command_args = vec!["--log-level".into(), "debug_2.5".into()];
        assert!(validate_offer_shape(&offer).is_ok());
    }

    #[test]
    fn arg_count_and_length_bounds() {
        let mut offer = base_offer();
        offer.validate.version_command_args = (0..9).map(|i| format!("arg{i}")).collect();
        assert!(validate_offer_shape(&offer).is_err());
        offer.validate.version_command_args = vec!["x".repeat(65)];
        assert!(validate_offer_shape(&offer).is_err());
        offer.validate.version_command_args = vec![String::new()];
        assert!(validate_offer_shape(&offer).is_err());
    }

    #[test]
    fn download_url_query_is_rejected() {
        let mut offer = base_offer();
        offer.artifact.download_url = "https://frontend.internal/download/x?token=secret".into();
        assert!(validate_offer_shape(&offer).is_err());
        offer.artifact.download_url = "ftp://frontend.internal/x".into();
        assert!(validate_offer_shape(&offer).is_err());
    }

    #[test]
    fn sha256_and_fingerprint_hex_discipline() {
        let mut offer = base_offer();
        offer.artifact.sha256 = "A".repeat(64);
        assert!(validate_offer_shape(&offer).is_err());
        offer.artifact.sha256 = "g".repeat(64);
        assert!(validate_offer_shape(&offer).is_err());
        offer.credential.fingerprint = "ABCDEF0123456789".into();
        assert!(validate_offer_shape(&offer).is_err());
    }

    #[test]
    fn credential_kind_discipline() {
        let mut offer = base_offer();
        offer.credential.kind = InstallCredentialKind::None;
        assert!(validate_offer_shape(&offer).is_err()); // value 非空
        offer.credential.value = String::new();
        offer.credential.key_id = String::new();
        offer.credential.fingerprint = String::new();
        assert!(validate_offer_shape(&offer).is_ok());
        // cpk_api_key 空 value 拒绝。
        offer.credential.kind = InstallCredentialKind::CpkApiKey;
        assert!(validate_offer_shape(&offer).is_err());
    }

    #[test]
    fn oversized_credential_rejected() {
        let mut offer = base_offer();
        offer.credential.value = "x".repeat(CREDENTIAL_VALUE_MAX_BYTES + 1);
        assert!(validate_offer_shape(&offer).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        let mut value = serde_json::to_value(base_offer()).unwrap();
        value["unexpected_top"] = serde_json::json!(1);
        assert!(serde_json::from_value::<InstallOffer>(value).is_err());
        let mut value = serde_json::to_value(base_offer()).unwrap();
        value["artifact"]["unexpected"] = serde_json::json!(1);
        assert!(serde_json::from_value::<InstallOffer>(value).is_err());
    }

    #[test]
    fn redacted_view_never_carries_value() {
        let offer = base_offer();
        let view = offer.credential.redacted();
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("cpk_test_value"));
        assert_eq!(view.value_length, "cpk_test_value".len());
        assert_eq!(view.fingerprint.as_deref(), Some("0123456789abcdef"));
    }

    #[test]
    fn reason_code_phase_pairs() {
        assert!(InstallReasonCode::HashMismatch.allows_phase(InstallPhase::Verify));
        assert!(!InstallReasonCode::HashMismatch.allows_phase(InstallPhase::Download));
        assert!(InstallReasonCode::PathOutsideRoot.allows_phase(InstallPhase::Download));
        assert!(InstallReasonCode::PathOutsideRoot.allows_phase(InstallPhase::Verify));
        assert!(!InstallReasonCode::PathOutsideRoot.allows_phase(InstallPhase::Install));
        assert!(InstallReasonCode::CredentialUnavailable.allows_phase(InstallPhase::Configure));
        assert!(!InstallReasonCode::CredentialUnavailable.allows_phase(InstallPhase::Validate));
    }
}
