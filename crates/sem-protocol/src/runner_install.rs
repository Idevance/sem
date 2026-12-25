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
/// 0.2.0：discovery 上报（自主上报 + `harness_discovery` 命令回报双用途）。
pub const MT_INSTALL_DISCOVERY: &str = "runner.install.discovery";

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
    /// 0.2.0：同 discovery_id 异 payload（协议 §5.9/§7）。
    pub const DISCOVERY_CONFLICT: &str = "DISCOVERY_CONFLICT";
}

/// 0.2.0：setup_ticket 兑换面错误码（承载形态随 TBD-S1 呈报，O-138-5 归
/// Owner 裁定；本实现落 SEM `/internal/harness/v1` 面，Ticket 即持有证明，
/// 无会话头）。未知/过期/已兑换统一 404 无存在性 oracle。
pub mod harness_setup_error_codes {
    pub const TICKET_UNKNOWN: &str = "TICKET_UNKNOWN";
}

// ---------------------------------------------------------------------------
// 闭集枚举
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallCommandKind {
    /// 0.1.0 定义值（`runner_update` 为 132 线预留，本协议不定义其语义）。
    HarnessInstall,
    /// 0.2.0：固定引导提示词命令（§5.7）。
    HarnessGuidance,
    /// 0.2.0：Harness 盘点命令（§5.8）。
    HarnessDiscovery,
}

impl InstallCommandKind {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallCommandKind::HarnessInstall => "harness_install",
            InstallCommandKind::HarnessGuidance => "harness_guidance",
            InstallCommandKind::HarnessDiscovery => "harness_discovery",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallPhase {
    Download,
    Verify,
    Install,
    Configure,
    Validate,
    // 0.2.0 guidance phase 词表（§5.4）：probe → dispatch → guide → verify。
    // verify 与 harness_install 的 verify 同词位（wire token 相同）。
    Probe,
    Dispatch,
    Guide,
}

impl InstallPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallPhase::Download => "download",
            InstallPhase::Verify => "verify",
            InstallPhase::Install => "install",
            InstallPhase::Configure => "configure",
            InstallPhase::Validate => "validate",
            InstallPhase::Probe => "probe",
            InstallPhase::Dispatch => "dispatch",
            InstallPhase::Guide => "guide",
        }
    }

    /// kind × phase 词表细分（协议 §5.4 0.2.0）：harness_install 只允许
    /// 五相位原词表；harness_guidance 只允许 probe/dispatch/guide/verify；
    /// harness_discovery 不产生 progress（不可 failed、无相位事实要求，
    /// 但 probe/dispatch/guide/verify 事实按 guidance 词表受理其结果）。
    pub fn allowed_for_kind(self, kind: InstallCommandKind) -> bool {
        match kind {
            InstallCommandKind::HarnessInstall => matches!(
                self,
                InstallPhase::Download
                    | InstallPhase::Verify
                    | InstallPhase::Install
                    | InstallPhase::Configure
                    | InstallPhase::Validate
            ),
            InstallCommandKind::HarnessGuidance | InstallCommandKind::HarnessDiscovery => matches!(
                self,
                InstallPhase::Probe
                    | InstallPhase::Dispatch
                    | InstallPhase::Guide
                    | InstallPhase::Verify
            ),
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
    /// download 相位失败归类（DEV-TASK-135 修复轮 F-1②）。**provisional
    /// 实现级增量**：协议 0.2.0 闭集尚无 download 相位失败码（hash_mismatch
    /// 仅配 verify），此前 download 失败被误标 hash_mismatch@download——
    /// 注册表配对违规（评审 DEV-REVIEW-142 F-1，MAJOR）。本码在 SEM +
    /// window + linux 三端同一修复分支集中注册、同发；协议增量提案
    /// （reason_code 注册表新增 `download_failed` @ download，minor 演进）
    /// 随分支注记文件 `docs/install-channel-fix-round-notes.md` 呈报
    /// Owner，**协议记录本身零改动**。批准前不得视作协议已批准语义。
    DownloadFailed,
    CredentialUnavailable,
    InstallFailed,
    ConfigureFailed,
    ValidateFailed,
    // 0.2.0 guidance reason_code（协议 §5.4 注册表）。
    HarnessNotDetected,
    NoGuidanceChannel,
    TemplateHashMismatch,
    GuidanceNotCompleted,
    TicketRedeemFailed,
}

impl InstallReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            InstallReasonCode::HashMismatch => "hash_mismatch",
            InstallReasonCode::PathOutsideRoot => "path_outside_root",
            InstallReasonCode::DownloadFailed => "download_failed",
            InstallReasonCode::CredentialUnavailable => "credential_unavailable",
            InstallReasonCode::InstallFailed => "install_failed",
            InstallReasonCode::ConfigureFailed => "configure_failed",
            InstallReasonCode::ValidateFailed => "validate_failed",
            InstallReasonCode::HarnessNotDetected => "harness_not_detected",
            InstallReasonCode::NoGuidanceChannel => "no_guidance_channel",
            InstallReasonCode::TemplateHashMismatch => "template_hash_mismatch",
            InstallReasonCode::GuidanceNotCompleted => "guidance_not_completed",
            InstallReasonCode::TicketRedeemFailed => "ticket_redeem_failed",
        }
    }

    /// 注册表的 phase 约束（协议 §5.4）；failed 结果必须落在这组配对内。
    pub fn allows_phase(self, phase: InstallPhase) -> bool {
        match self {
            InstallReasonCode::HashMismatch => phase == InstallPhase::Verify,
            InstallReasonCode::PathOutsideRoot => {
                phase == InstallPhase::Download || phase == InstallPhase::Verify
            }
            InstallReasonCode::DownloadFailed => phase == InstallPhase::Download,
            InstallReasonCode::CredentialUnavailable => phase == InstallPhase::Configure,
            InstallReasonCode::InstallFailed => phase == InstallPhase::Install,
            InstallReasonCode::ConfigureFailed => phase == InstallPhase::Configure,
            InstallReasonCode::ValidateFailed => phase == InstallPhase::Validate,
            InstallReasonCode::HarnessNotDetected => phase == InstallPhase::Probe,
            InstallReasonCode::NoGuidanceChannel => phase == InstallPhase::Probe,
            InstallReasonCode::TemplateHashMismatch => phase == InstallPhase::Dispatch,
            InstallReasonCode::GuidanceNotCompleted => phase == InstallPhase::Verify,
            InstallReasonCode::TicketRedeemFailed => phase == InstallPhase::Verify,
        }
    }

    /// reason_code × command_kind 注册（§5.4：guidance 专属码只对 guidance
    /// 合法；0.1.0 六码只对 harness_install 合法；download_failed 为
    /// harness_install 专属 provisional 增量）。
    pub fn allows_kind(self, kind: InstallCommandKind) -> bool {
        match self {
            InstallReasonCode::HashMismatch
            | InstallReasonCode::PathOutsideRoot
            | InstallReasonCode::DownloadFailed
            | InstallReasonCode::CredentialUnavailable
            | InstallReasonCode::InstallFailed
            | InstallReasonCode::ConfigureFailed
            | InstallReasonCode::ValidateFailed => kind == InstallCommandKind::HarnessInstall,
            InstallReasonCode::HarnessNotDetected
            | InstallReasonCode::NoGuidanceChannel
            | InstallReasonCode::TemplateHashMismatch
            | InstallReasonCode::GuidanceNotCompleted
            | InstallReasonCode::TicketRedeemFailed => kind == InstallCommandKind::HarnessGuidance,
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
// guidance / discovery offer（0.2.0，协议 §5.7 / §5.8）
// ---------------------------------------------------------------------------

/// template_body 上限（协议 §5.7：≤ 32 KiB）。
pub const TEMPLATE_BODY_MAX_BYTES: usize = 32 * 1024;
/// setup_ticket 值上限（协议 §5.7：≤ 512 字符）。
pub const SETUP_TICKET_MAX_CHARS: usize = 512;
/// 占位符词表封闭（协议 §5.7；扩展须协议修订）。
pub const GUIDANCE_PLACEHOLDERS: [&str; 3] = [
    "{{platform_base_url}}",
    "{{setup_ticket}}",
    "{{server_name}}",
];

/// 替换后产物中仍残留的已注册占位符（按封闭集顺序；空 = 自检通过）。
///
/// 自检语义（INSTALL-001 0.2.1「无残留占位符」；DEV-TASK-145 T-3 收窄，
/// Owner 2026-12-25 裁决 ③）：逐个扫描占位符封闭集的具体 `{{name}}` 形态，
/// 不再拒绝一切双括号——含 JSON 示例（相邻闭括号 `}}`）的模板不再误拒
/// （DEV-TASK-135 真机 v2 形态注册成功但铸不出）。词表外形态（如
/// `{{unknown}}`）不属本谓词：模板登记层已拒绝一切词表外/未闭合
/// `{{...}}`；残余漏检面 = 未知形态占位符（如实登记的边界）。
pub fn leftover_registered_placeholders(body: &str) -> Vec<&'static str> {
    GUIDANCE_PLACEHOLDERS
        .iter()
        .copied()
        .filter(|token| body.contains(*token))
        .collect()
}

/// guidance 命令 target（协议 §5.7）：**不含 install_dir/config_path**——
/// 落盘位置由 harness 自行决定，Runner 不指定。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuidanceTarget {
    pub harness_profile: String,
}

/// guidance 命令 payload 的 guidance 对象（协议 §5.7 字段封闭清单）。
/// SEM 铸造时完成占位符替换并自检——命令内 body 为**替换后全文**。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuidanceFields {
    pub template_id: String,
    pub template_version: String,
    /// 64 位小写十六进制；Runner 注入前强制比对（template_hash_mismatch）。
    pub template_sha256: String,
    /// ≤ 32 KiB；零业务内容、零凭据（`cpk_` 不经提示词通道）。
    pub template_body: String,
    /// https/http URI，禁凭据类 query 参数（同 §5.1 download_url 约束）。
    pub platform_base_url: String,
    pub server_name: String,
    /// ≤ 512 字符；凭据级 redaction 对象适用（值永不入日志/审计/journal）。
    pub setup_ticket: String,
}

/// guidance offer（协议 §5.7；**无 credential 字段**——凭据不经本命令、
/// 不经 Runner、不经提示词通道流通）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuidanceOffer {
    pub command_id: Uuid,
    pub command_kind: InstallCommandKind,
    pub target: GuidanceTarget,
    pub guidance: GuidanceFields,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries_command_id: Option<Uuid>,
}

/// discovery 命令 target（协议 §5.8）：`harness_profile` 或 `"*"` 全量盘点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryTarget {
    /// `"*"` 表示全量盘点（协议 §5.8）。
    pub harness_profile: String,
}

/// discovery 命令 offer（协议 §5.8；无凭据字段）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryOffer {
    pub command_id: Uuid,
    pub command_kind: InstallCommandKind,
    pub target: DiscoveryTarget,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries_command_id: Option<Uuid>,
}

/// poll 响应 `commands[]` 元素（0.2.0 起按 `command_kind` 三形并存；共用
/// 封套、状态机、单槽、redaction 纪律与全部不变量——协议 §5.7 开篇）。
/// `deny_unknown_fields` 在每个变体结构内全层级生效。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum InstallCommand {
    HarnessInstall(InstallOffer),
    HarnessGuidance(GuidanceOffer),
    HarnessDiscovery(DiscoveryOffer),
}

impl InstallCommand {
    pub fn command_id(&self) -> Uuid {
        match self {
            InstallCommand::HarnessInstall(offer) => offer.command_id,
            InstallCommand::HarnessGuidance(offer) => offer.command_id,
            InstallCommand::HarnessDiscovery(offer) => offer.command_id,
        }
    }

    pub fn command_kind(&self) -> InstallCommandKind {
        match self {
            InstallCommand::HarnessInstall(_) => InstallCommandKind::HarnessInstall,
            InstallCommand::HarnessGuidance(_) => InstallCommandKind::HarnessGuidance,
            InstallCommand::HarnessDiscovery(_) => InstallCommandKind::HarnessDiscovery,
        }
    }
}

// 手写 Deserialize：先按 command_kind 分派再落到变体结构（各变体自身
// deny_unknown_fields），避免 untagged 尝试序掩盖真实违例原因。
impl<'de> serde::Deserialize<'de> for InstallCommand {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let kind = value
            .get("command_kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| serde::de::Error::custom("missing command_kind"))?;
        match kind {
            "harness_install" => {
                serde_json::from_value::<InstallOffer>(value).map(InstallCommand::HarnessInstall)
            }
            "harness_guidance" => {
                serde_json::from_value::<GuidanceOffer>(value).map(InstallCommand::HarnessGuidance)
            }
            "harness_discovery" => serde_json::from_value::<DiscoveryOffer>(value)
                .map(InstallCommand::HarnessDiscovery),
            other => Err(serde::de::Error::custom(format!(
                "unknown command_kind: {other}"
            ))),
        }
        .map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// discovery 上报（0.2.0，协议 §5.9）
// ---------------------------------------------------------------------------

/// tool_id 闭集词表（0.2.0；扩展随协议修订）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryToolId {
    #[serde(rename = "opencode-cli")]
    OpencodeCli,
    #[serde(rename = "opencode-desktop")]
    OpencodeDesktop,
    #[serde(rename = "z-code")]
    ZCode,
    #[serde(rename = "deepseek-harness")]
    DeepseekHarness,
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "trae")]
    Trae,
    #[serde(rename = "workbuddy")]
    Workbuddy,
}

impl DiscoveryToolId {
    pub fn as_str(self) -> &'static str {
        match self {
            DiscoveryToolId::OpencodeCli => "opencode-cli",
            DiscoveryToolId::OpencodeDesktop => "opencode-desktop",
            DiscoveryToolId::ZCode => "z-code",
            DiscoveryToolId::DeepseekHarness => "deepseek-harness",
            DiscoveryToolId::Codex => "codex",
            DiscoveryToolId::Trae => "trae",
            DiscoveryToolId::Workbuddy => "workbuddy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryOs {
    Windows,
    Linux,
}

impl DiscoveryOs {
    pub fn as_str(self) -> &'static str {
        match self {
            DiscoveryOs::Windows => "windows",
            DiscoveryOs::Linux => "linux",
        }
    }
}

/// detected 枚举（协议 §5.9）：`n/a` = 工具在该 OS 官方不支持（探测矩阵恒
/// no）；`unknown` 仅用于探测手段本身失效（如实上报，不推断补齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryDetected {
    #[serde(rename = "yes")]
    Yes,
    #[serde(rename = "no")]
    No,
    #[serde(rename = "n/a")]
    NotApplicable,
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryMethod {
    Exec,
    InstallTrace,
    ConfigPresent,
}

/// guidance_channel 枚举（协议 §5.9）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryGuidanceChannel {
    CliHeadless,
    Conditional,
    None,
    Unverified,
}

/// discovery 上报的单工具事实（协议 §5.9 tools[] 元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryToolReport {
    pub tool_id: DiscoveryToolId,
    pub os: DiscoveryOs,
    pub detected: DiscoveryDetected,
    pub method: Vec<DiscoveryMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_paths: Option<Vec<String>>,
    /// true|false|null——null = 检测受限，如实透传不推断（§5.9 规范）。
    pub mcp_registered: Option<bool>,
    /// ≤256 字符（如 `global_path_unverified` / `trust_state_not_visible`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicate_detail: Option<String>,
    pub guidance_channel: DiscoveryGuidanceChannel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryTrigger {
    EnrollFirstCheck,
    StartupFirstCheck,
    Command,
    ManualRetry,
}

/// discovery 端点请求 payload（协议 §5.9；本端点数据零凭据、零业务内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryReportPayload {
    /// Runner 铸造；幂等键（payload hash 比对，冲突 409 DISCOVERY_CONFLICT）。
    pub discovery_id: Uuid,
    pub trigger: DiscoveryTrigger,
    /// trigger=command 时必填，归属校验同 §6。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<Uuid>,
    pub sampled_at: chrono::DateTime<chrono::Utc>,
    pub tools: Vec<DiscoveryToolReport>,
    /// ≤256 字符；redaction 纪律同 §5.3。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscoveryReportResult {
    pub discovery_id: Uuid,
    pub disposition: InstallFactDisposition,
    /// trigger=command 且归属校验通过的首报把命令落 succeeded 终态（§5.8）；
    /// 自主上报为 null。重放 duplicate 时原样回显（幂等不改终态）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_state: Option<String>,
}

// ---------------------------------------------------------------------------
// setup_ticket 兑换（0.2.0；承载形态随 TBD-S1 呈报，O-138-5 归 Owner 裁定）
// ---------------------------------------------------------------------------

/// 兑换请求（Ticket 即持有证明；无会话、无其他凭据字段——字段封闭）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupTicketRedeemPayload {
    /// 一次性票据原值（≤512 字符）；兑换成功即吊销。
    pub ticket: String,
}

/// 兑换响应：MCP 注册信息 + cpk_ 凭据（TB-013 偏差①：平台引导安装端点响应
/// 体，OC-138-4 已批准；本响应体永不落 SEM 日志/审计——审计只记 ticket
/// 指纹）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupTicketRedeemResult {
    pub server_name: String,
    pub url: String,
    pub header_name: String,
    pub transport: McpTransport,
    pub credential: InstallCredential,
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
    /// 0.2.0 起三 kind 并存；仍至多一条（单槽跨 kind 共用，协议 §5.7）。
    #[serde(default)]
    pub commands: Vec<InstallCommand>,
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

/// guidance offer 全字段白名单校验（§5.7 字段封闭 + 格式约束；SEM 铸造时
/// 与 Runner 注入前双侧共用）。setup_ticket redaction 纪律：本函数的 Err
/// detail 不回显 ticket 值。
pub fn validate_guidance_shape(offer: &GuidanceOffer) -> Result<(), String> {
    let target = &offer.target;
    if target.harness_profile.is_empty() || target.harness_profile.chars().count() > 128 {
        return Err("payload.target.harness_profile must be 1..128 characters".into());
    }
    let guidance = &offer.guidance;
    if guidance.template_id.is_empty() || guidance.template_id.chars().count() > 128 {
        return Err("payload.guidance.template_id must be 1..128 characters".into());
    }
    if guidance.template_version.is_empty() || guidance.template_version.chars().count() > 32 {
        return Err("payload.guidance.template_version must be 1..32 characters".into());
    }
    if !is_sha256_hex(&guidance.template_sha256) {
        return Err("payload.guidance.template_sha256 must be 64 lowercase hex characters".into());
    }
    if guidance.template_body.is_empty() || guidance.template_body.len() > TEMPLATE_BODY_MAX_BYTES {
        return Err("payload.guidance.template_body must be 1..32768 bytes".into());
    }
    // 占位符替换完整性（DEV-TASK-135 修复轮 F-7②引入；DEV-TASK-145 T-3 收窄：
    // 与铸造自检同口径——按封闭集逐名扫描 `{{name}}` 残留并报出占位符名，
    // 不再拒绝一切双括号，含 JSON 示例（相邻闭括号）的模板不再误拒）：
    // 铸造产物必须是替换后全文，任何已注册占位符不得残留在命令里。
    // 双 Runner 客户端镜像校验须随此口径对齐（runner 仓另行处置）。
    let leftover = leftover_registered_placeholders(&guidance.template_body);
    if !leftover.is_empty() {
        return Err(format!(
            "payload.guidance.template_body must carry the fully replaced product body; \
             unreplaced registered placeholder(s): {}",
            leftover.join(", ")
        ));
    }
    if !is_plain_http_url(&guidance.platform_base_url) {
        return Err(
            "payload.guidance.platform_base_url must be an http/https URI without query or \
             fragment"
                .into(),
        );
    }
    if guidance.server_name.is_empty() || guidance.server_name.chars().count() > 128 {
        return Err("payload.guidance.server_name must be 1..128 characters".into());
    }
    // TB-013：cpk_ 凭据不经提示词通道——template_body 不得出现 cpk_ 前缀值。
    if guidance.template_body.contains("cpk_") {
        return Err(
            "payload.guidance.template_body must not carry credential values (TB-013)".into(),
        );
    }
    if guidance.setup_ticket.is_empty() || guidance.setup_ticket.len() > SETUP_TICKET_MAX_CHARS {
        return Err("payload.guidance.setup_ticket must be 1..512 characters".into());
    }
    Ok(())
}

/// discovery offer 校验（§5.8）：harness_profile 1..128 或 `"*"` 全量盘点。
pub fn validate_discovery_shape(offer: &DiscoveryOffer) -> Result<(), String> {
    let profile = offer.target.harness_profile.as_str();
    if profile == "*" {
        return Ok(());
    }
    if profile.is_empty() || profile.chars().count() > 128 {
        return Err("payload.target.harness_profile must be 1..128 characters or \"*\"".into());
    }
    Ok(())
}

/// discovery 上报校验（§5.9）：tool_id 闭集（serde 层强制）、method 重复项
/// 拒绝、mcp_registered 三态透传（null 合法）、文本字段长度上限。
pub fn validate_discovery_report_shape(report: &DiscoveryReportPayload) -> Result<(), String> {
    if report.tools.is_empty() {
        return Err("payload.tools must not be empty".into());
    }
    if report.tools.len() > 32 {
        return Err("payload.tools exceeds 32 entries".into());
    }
    let mut seen = std::collections::HashSet::new();
    for tool in &report.tools {
        if !seen.insert(tool.tool_id) {
            return Err("payload.tools contains duplicate tool_id entries".into());
        }
        if tool.method.len() > 3 {
            return Err("payload.tools[].method exceeds 3 entries".into());
        }
        if let Some(version) = tool.version.as_deref() {
            if version.is_empty() || version.chars().count() > 128 {
                return Err("payload.tools[].version must be 1..128 characters".into());
            }
        }
        if let Some(paths) = tool.config_paths.as_deref() {
            if paths.len() > 16 {
                return Err("payload.tools[].config_paths exceeds 16 entries".into());
            }
            for path in paths {
                if path.is_empty() || path.chars().count() > 512 {
                    return Err(
                        "payload.tools[].config_paths entries must be 1..512 characters".into(),
                    );
                }
            }
        }
        if let Some(detail) = tool.predicate_detail.as_deref() {
            if detail.chars().count() > INSTALL_DETAIL_MAX_CHARS {
                return Err("payload.tools[].predicate_detail exceeds 256 characters".into());
            }
        }
    }
    validate_detail_shape(report.detail.as_deref())?;
    // trigger=command 必带 command_id（§5.9）。
    if report.trigger == DiscoveryTrigger::Command && report.command_id.is_none() {
        return Err("payload.command_id is required when trigger=command".into());
    }
    Ok(())
}

/// kind × result 形状校验（§5.4 + §5.8）：failed 必带 phase+reason_code 且
/// (reason_code, phase, kind) 三元配对合法；succeeded 必省 reason_code；
/// `harness_discovery` 不可 failed（§5.8 无 reason_code 通道）。
pub fn validate_result_shape_for_kind(
    kind: InstallCommandKind,
    payload: &InstallResultPayload,
) -> Result<(), String> {
    match payload.outcome {
        InstallOutcome::Succeeded => {
            if payload.reason_code.is_some() {
                return Err("payload.reason_code must be absent for succeeded".into());
            }
            Ok(())
        }
        InstallOutcome::Failed => {
            if kind == InstallCommandKind::HarnessDiscovery {
                return Err(
                    "harness_discovery commands cannot fail (protocol §5.8); report \
                     detected=unknown and land succeeded"
                        .into(),
                );
            }
            let Some(phase) = payload.phase else {
                return Err("payload.phase is required for failed".into());
            };
            let Some(reason_code) = payload.reason_code else {
                return Err("payload.reason_code is required for failed".into());
            };
            if !reason_code.allows_kind(kind) {
                return Err("payload.reason_code is not registered for this command kind".into());
            }
            if !reason_code.allows_phase(phase) {
                return Err("payload.reason_code is not registered for the reported phase".into());
            }
            if !phase.allowed_for_kind(kind) {
                return Err("payload.phase is outside the phase vocabulary for this kind".into());
            }
            Ok(())
        }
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
        // hash_mismatch 永不配 download：download 失败归类 provisional
        // download_failed（DEV-TASK-135 修复轮 F-1②，三端同发）。
        assert!(!InstallReasonCode::HashMismatch.allows_phase(InstallPhase::Download));
        assert!(InstallReasonCode::DownloadFailed.allows_phase(InstallPhase::Download));
        assert!(!InstallReasonCode::DownloadFailed.allows_phase(InstallPhase::Verify));
        assert!(InstallReasonCode::DownloadFailed.allows_kind(InstallCommandKind::HarnessInstall));
        assert!(!InstallReasonCode::DownloadFailed.allows_kind(InstallCommandKind::HarnessGuidance));
        assert!(InstallReasonCode::PathOutsideRoot.allows_phase(InstallPhase::Download));
        assert!(InstallReasonCode::PathOutsideRoot.allows_phase(InstallPhase::Verify));
        assert!(!InstallReasonCode::PathOutsideRoot.allows_phase(InstallPhase::Install));
        assert!(InstallReasonCode::CredentialUnavailable.allows_phase(InstallPhase::Configure));
        assert!(!InstallReasonCode::CredentialUnavailable.allows_phase(InstallPhase::Validate));
    }
}
