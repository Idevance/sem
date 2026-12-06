//! Identity use cases：注册码签发/撤销/兑换、challenge 认证、在线轮换、丢钥恢复。
//!
//! 事务边界由 adapter 持有（`&mut dyn IdentityTx`）；本模块只做裁决与编排，
//! 所有状态竞争错误都是确定性的（见 [`sem_domain::IdentityError`]）。

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use sem_domain::{
    challenge_usable, clamp_enrollment_ttl, enrollment_redeemable, ChallengePurpose,
    ComputerStatus, EnrollmentFact, IdentityError, KeyStatus, KeyVersion, RunnerStatus,
    RECOVERY_QUIESCE_SECONDS,
};
use sem_protocol::canonical::canonical_json;
use sem_protocol::{
    format_enrollment_code, format_rotation_credential, parse_enrollment_code,
    parse_rotation_credential, AuthChallengeResult, AuthVerifyResult, ChallengeEnvelope,
    IdentityAssertion, RotationTranscriptFields, SemKeyRotationNotice, SemKeyRotationNoticeFields,
    ServiceSignature, ALGORITHM_ED25519, ASSERTION_AUDIENCE, ASSERTION_TTL_SECONDS,
    CHALLENGE_TTL_SECONDS, RUNNER_METADATA_MAX_BYTES,
};
use uuid::Uuid;

use crate::identity_ports::{
    audit_actions, AuditEventRow, ChallengeRow, ComputerRow, EnrollmentRow, IdGenerator,
    IdempotentRedeemRow, IdempotentRotationRow, IdentityPorts, IdentityTx, KeyRow,
    RotationCredentialRow, RunnerRotationStatusRow, RunnerRow, SemRotationNoticeRow,
};

// ---------------------------------------------------------------------------
// 命令与结果
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct IssueEnrollmentCommand {
    pub display_name: String,
    pub operator: String,
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct IssuedEnrollment {
    pub computer_id: Uuid,
    pub enrollment_code_id: Uuid,
    /// 明文注册码，只在此返回一次；调用方不得记录。
    pub code: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RevokeEnrollmentCommand {
    pub enrollment_code_id: Uuid,
    pub operator: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RedeemCommand {
    pub request_id: Uuid,
    pub computer_id: Uuid,
    pub enrollment_code: String,
    pub public_key: Vec<u8>,
    pub algorithm: String,
    pub runner_metadata: serde_json::Value,
    /// 传输通道标记（"https" / "internal-http"）；进审计、不进幂等指纹。
    pub transport: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RedeemOutcome {
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    pub enrolled_at: DateTime<Utc>,
    pub replay: bool,
}

#[derive(Debug, Clone)]
pub struct ChallengeCommand {
    pub computer_id: Uuid,
    pub purpose: ChallengePurpose,
    /// 请求 Host 头（绑定进 transcript 与 challenge 信封签名）。
    pub authority: String,
}

#[derive(Debug, Clone)]
pub struct VerifyCommand {
    pub challenge_id: Uuid,
    /// base64url 回显 nonce。
    pub nonce: String,
    pub signature: Vec<u8>,
    pub authority: String,
}

#[derive(Debug, Clone)]
pub struct RotateCommand {
    pub request_id: Uuid,
    pub computer_id: Uuid,
    pub challenge_id: Uuid,
    pub nonce: String,
    pub new_public_key: Vec<u8>,
    pub new_key_version: u64,
    pub signature: Vec<u8>,
    pub authority: String,
    /// 一次性换钥凭证（`runner.key.rotation_request` 签发）。最终公钥切换
    /// 仍只发生在本事务；凭证是旧钥签名之外的**额外**授权条件，一次性消费。
    pub rotation_credential: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RotateOutcome {
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub new_key_version: u64,
    pub rotated_at: DateTime<Utc>,
    pub replay: bool,
}

/// Runner 主动换钥第一步：旧钥签名授权 → SEM 签发一次性换钥凭证。
#[derive(Debug, Clone)]
pub struct IssueRotationCredentialCommand {
    pub request_id: Uuid,
    pub computer_id: Uuid,
    pub challenge_id: Uuid,
    pub nonce: String,
    /// 回显字段（同时经 challenge envelope 进入签名），SEM 交叉核对。
    pub runner_id: Uuid,
    pub current_key_version: u64,
    pub new_public_key: Vec<u8>,
    pub new_key_version: u64,
    pub signature: Vec<u8>,
    pub authority: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RotationCredentialIssued {
    pub request_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    /// 一次性凭证明文（`<request_id>.<base64url 32B>`）；只在本结果出现一次。
    pub rotation_credential: String,
    pub expires_at: DateTime<Utc>,
    /// true = 同 request_id 重新申请，旧凭证已作废并被本凭证取代。
    pub superseded: bool,
}

/// 换钥凭证有效期（秒）。与注册码同默认值；服务端策略，不经请求指定。
pub const ROTATION_CREDENTIAL_TTL_SECONDS: i64 = 600;

// ---------------------------------------------------------------------------
// SEM Service Key 轮换（SEM 主动换钥；通知经 verify 响应 pull 投递）
// ---------------------------------------------------------------------------

/// 管理员 announce：登记一次 SEM Service Key 轮换（新钥材料来自
/// `ServiceIdentityKey::generate_at` 产出的 staged 密钥文件）。
/// 通知的 per-Runner 实例化与签名发生在服务端投递时（旧钥签署能力由
/// 服务进程持有，本命令不触碰私钥）。
#[derive(Debug, Clone)]
pub struct AnnounceSemKeyRotationCommand {
    /// 当前 active 信任锚的 key_id（来自磁盘上的旧密钥文件；仅标签）。
    pub old_key_id: String,
    /// staged 新钥的 key_id。
    pub new_key_id: String,
    /// staged 新钥的 32 字节公钥。
    pub new_public_key: [u8; 32],
    pub operator: String,
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnnounceSemKeyRotationOutcome {
    pub notice_id: Uuid,
    pub service_key_version: u64,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CloseSemKeyRotationCommand {
    pub notice_id: Uuid,
    pub operator: String,
    /// 关闭理由（审计原文）：如 `all_runners_acked_and_server_switched`。
    pub reason: Option<String>,
}

/// Runner ack：确认已验证旧钥签名的轮换通知并暂存新 SEM 公钥。
#[derive(Debug, Clone)]
pub struct AcceptSemKeyRotationCommand {
    pub request_id: Uuid,
    pub notice_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    /// 通知 nonce 回显（base64url）。
    pub nonce: String,
    /// 当前 active Runner 私钥对 ack transcript 的签名。
    pub signature: Vec<u8>,
    pub authority: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SemRotationAckOutcome {
    pub notice_id: Uuid,
    pub runner_id: Uuid,
    pub acked_at: DateTime<Utc>,
    pub replay: bool,
}

#[derive(Debug, Clone)]
pub struct RecoverKeyCommand {
    pub computer_id: Uuid,
    pub new_public_key: Vec<u8>,
    pub operator: String,
    pub reason: String,
    /// 操作员提供的「主机/进程隔离证据」引用。**SEM 不验证该引用**：
    /// V1 没有独立的进程隔离证据来源，此字段只是强制的审批留痕，在审计中
    /// 以 `operator_evidence`（未验证）归档，与 `sem_observed`（SEM 自身
    /// 观测）分开。传入非空字符串不代表隔离已成立。
    pub process_isolation_evidence_ref: String,
    /// 操作员提供的「执行台账对账记录」引用。同样是**未验证**的留痕；
    /// 身份恢复不释放任何执行槽位，对账结论由执行控制层负责。
    pub execution_ledger_reconciliation_ref: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecoverOutcome {
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub new_key_version: u64,
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

fn unix_seconds(t: DateTime<Utc>) -> u64 {
    u64::try_from(t.timestamp()).unwrap_or_default()
}

fn validate_public_key(algorithm: &str, public_key: &[u8]) -> Result<[u8; 32], IdentityError> {
    if algorithm != ALGORITHM_ED25519 {
        return Err(IdentityError::AlgorithmUnsupported);
    }
    let bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| IdentityError::PublicKeyInvalid)?;
    Ok(bytes)
}

fn decode_nonce(nonce_b64url: &str) -> Result<[u8; 32], IdentityError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(nonce_b64url)
        .map_err(|_| IdentityError::NonceMismatch)?;
    let nonce: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::NonceMismatch)?;
    Ok(nonce)
}

/// 幂等指纹：命令的确定性序列化（BTreeMap 键序），同 payload 必同哈希。
fn payload_fingerprint(value: &serde_json::Value) -> [u8; 32] {
    let bytes =
        serde_json::to_vec(value).expect("fingerprint value serializes (no canonical guard here)");
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&sha256_bytes(&bytes));
    hash
}

/// 独立于 ports 的 SHA-256（指纹用；注册码哈希仍走 `CodeHasher` port）。
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// 审计行构造（参数多的痛点集中在这一个组装点；字段语义见 [`AuditEventRow`]）。
#[allow(clippy::too_many_arguments)]
fn audit(
    ids: &dyn IdGenerator,
    now: DateTime<Utc>,
    action: &'static str,
    computer_id: Option<Uuid>,
    runner_id: Option<Uuid>,
    enrollment_code_id: Option<Uuid>,
    key_version: Option<u64>,
    operator: Option<&str>,
    detail: serde_json::Value,
) -> AuditEventRow {
    AuditEventRow {
        event_id: ids.new_id(),
        occurred_at: now,
        action,
        computer_id,
        runner_id,
        enrollment_code_id,
        key_version,
        operator: operator.map(str::to_string),
        detail,
    }
}

// ---------------------------------------------------------------------------
// 注册码签发（受保护：仅 admin CLI）
// ---------------------------------------------------------------------------

pub async fn issue_enrollment(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: IssueEnrollmentCommand,
) -> Result<IssuedEnrollment, IdentityError> {
    let now = ports.db_now();
    let ttl = clamp_enrollment_ttl(cmd.ttl_seconds)?;
    let computer_id = ports.ids.new_id();
    let random = ports.random.random_32();
    let hash = ports.hasher.hash(&random);
    let enrollment_code_id = ports.ids.new_id();
    let expires_at = now + chrono::Duration::seconds(ttl);

    tx.computer_insert(ComputerRow {
        computer_id,
        status: ComputerStatus::Active,
        display_name: cmd.display_name.clone(),
        created_at: now,
        retired_at: None,
    })
    .await?;
    tx.enrollment_insert(EnrollmentRow {
        enrollment_code_id,
        computer_id,
        random_code_hash: hash,
        created_by: cmd.operator.clone(),
        created_at: now,
        expires_at,
        consumed_at: None,
        revoked_at: None,
    })
    .await?;
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::COMPUTER_CREATED,
        Some(computer_id),
        None,
        None,
        None,
        Some(&cmd.operator),
        serde_json::json!({ "display_name": cmd.display_name }),
    ))
    .await?;
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::ENROLLMENT_ISSUED,
        Some(computer_id),
        None,
        Some(enrollment_code_id),
        None,
        Some(&cmd.operator),
        serde_json::json!({ "expires_at": expires_at }),
    ))
    .await?;

    let code = format_enrollment_code(computer_id, &random);
    Ok(IssuedEnrollment {
        computer_id,
        enrollment_code_id,
        code,
        expires_at,
    })
}

pub async fn revoke_enrollment(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: RevokeEnrollmentCommand,
) -> Result<(), IdentityError> {
    let now = ports.db_now();
    let row = tx
        .enrollment_get(cmd.enrollment_code_id)
        .await?
        .ok_or(IdentityError::CodeUnknown)?;
    if row.revoked_at.is_some() {
        return Err(IdentityError::CodeRevoked);
    }
    if row.consumed_at.is_some() {
        return Err(IdentityError::CodeAlreadyConsumed);
    }
    let revoked = tx
        .enrollment_revoke(
            cmd.enrollment_code_id,
            &cmd.operator,
            cmd.reason.as_deref(),
            now,
        )
        .await?;
    if !revoked {
        return Err(IdentityError::CodeAlreadyConsumed);
    }
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::ENROLLMENT_REVOKED,
        Some(row.computer_id),
        None,
        Some(cmd.enrollment_code_id),
        None,
        Some(&cmd.operator),
        serde_json::json!({ "reason": cmd.reason }),
    ))
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// redeem（Runner 首次注册）
// ---------------------------------------------------------------------------

fn redeem_fingerprint(cmd: &RedeemCommand) -> serde_json::Value {
    serde_json::json!({
        "kind": "redeem",
        "request_id": cmd.request_id.to_string(),
        "computer_id": cmd.computer_id.to_string(),
        "enrollment_code": cmd.enrollment_code,
        "public_key": STANDARD.encode(&cmd.public_key),
        "algorithm": cmd.algorithm,
        "runner_metadata": cmd.runner_metadata,
    })
}

pub async fn redeem(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: RedeemCommand,
) -> Result<RedeemOutcome, IdentityError> {
    let now = ports.db_now();

    // 1. 注册码格式与归属。
    let (code_computer_id, random) = parse_enrollment_code(&cmd.enrollment_code)?;
    if code_computer_id != cmd.computer_id {
        return Err(IdentityError::CodeComputerMismatch);
    }
    let new_public_key = validate_public_key(&cmd.algorithm, &cmd.public_key)?;
    let metadata_bytes =
        serde_json::to_vec(&cmd.runner_metadata).map_err(|_| IdentityError::MetadataTooLarge)?;
    if metadata_bytes.len() > RUNNER_METADATA_MAX_BYTES {
        return Err(IdentityError::MetadataTooLarge);
    }

    let fingerprint = payload_fingerprint(&redeem_fingerprint(&cmd));

    // 2. 幂等锚点：成功过的 request_id 直接回原结果。
    if let Some(prior) = tx.enrollment_request_get(cmd.request_id).await? {
        return redeem_replay(prior, fingerprint);
    }

    // 3. 定位注册码并裁决状态（FOR UPDATE：并发兑换在同一码上串行化，
    //    输家确定性得到 CodeAlreadyConsumed，而非竞态相关的其他错误）。
    let hash = ports.hasher.hash(&random);
    let enrollment = tx
        .enrollment_lock_by_code_hash(hash)
        .await?
        .ok_or(IdentityError::CodeUnknown)?;
    // 并发相同重试的竞态：幂等预检查在锁外，赢家可能在检查之后才提交。
    // 输家拿到码行锁后发现已消费时，必须重查幂等行——同 request_id +
    // 同 payload 收敛为原始回执，而不是把丢失响应的重试打成错误。
    if enrollment.consumed_at.is_some() {
        if let Some(prior) = tx.enrollment_request_get(cmd.request_id).await? {
            return redeem_replay(prior, fingerprint);
        }
        return Err(IdentityError::CodeAlreadyConsumed);
    }
    let fact = EnrollmentFact {
        expires_at: enrollment.expires_at,
        consumed_at: enrollment.consumed_at,
        revoked_at: enrollment.revoked_at,
    };
    enrollment_redeemable(&fact, now)?;

    let computer = tx
        .computer_get(enrollment.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }

    // 4. 建 Runner + 初始公钥 + 消费注册码（同一事务）。
    let runner_id = ports.ids.new_id();
    tx.runner_insert(RunnerRow {
        runner_id,
        computer_id: enrollment.computer_id,
        status: RunnerStatus::Active,
        current_key_version: KeyVersion::FIRST.0,
        created_at: now,
        last_authenticated_at: None,
        metadata: cmd.runner_metadata.clone(),
    })
    .await?;
    tx.key_insert_active(KeyRow {
        runner_id,
        key_version: KeyVersion::FIRST.0,
        algorithm: ALGORITHM_ED25519.to_string(),
        public_key: new_public_key,
        status: KeyStatus::Active,
        created_at: now,
        activated_at: now,
        revoked_at: None,
    })
    .await?;
    let consumed = tx
        .enrollment_consume(enrollment.enrollment_code_id, runner_id, now)
        .await?;
    if !consumed {
        return Err(IdentityError::CodeAlreadyConsumed);
    }

    // 5. 幂等锚点落库；并发同 request_id 冲突时回读比较。
    let idem_row = IdempotentRedeemRow {
        request_id: cmd.request_id,
        enrollment_code_id: enrollment.enrollment_code_id,
        computer_id: enrollment.computer_id,
        runner_id,
        key_version: KeyVersion::FIRST.0,
        enrolled_at: now,
        payload_hash: fingerprint,
    };
    if let Err(IdentityError::StoreConflict(_)) = tx.enrollment_request_insert(idem_row).await {
        let prior = tx
            .enrollment_request_get(cmd.request_id)
            .await?
            .ok_or_else(|| IdentityError::StoreConflict("request id row vanished".into()))?;
        return if prior.payload_hash == fingerprint {
            Ok(RedeemOutcome {
                computer_id: prior.computer_id,
                runner_id: prior.runner_id,
                key_version: prior.key_version,
                enrolled_at: prior.enrolled_at,
                replay: true,
            })
        } else {
            Err(IdentityError::PayloadConflict)
        };
    }

    // 6. 审计。
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::ENROLLMENT_REDEEMED,
        Some(enrollment.computer_id),
        Some(runner_id),
        Some(enrollment.enrollment_code_id),
        Some(KeyVersion::FIRST.0),
        None,
        serde_json::json!({ "request_id": cmd.request_id.to_string(), "transport": cmd.transport }),
    ))
    .await?;
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::RUNNER_ENROLLED,
        Some(enrollment.computer_id),
        Some(runner_id),
        None,
        Some(KeyVersion::FIRST.0),
        None,
        serde_json::json!({ "request_id": cmd.request_id.to_string() }),
    ))
    .await?;

    Ok(RedeemOutcome {
        computer_id: enrollment.computer_id,
        runner_id,
        key_version: KeyVersion::FIRST.0,
        enrolled_at: now,
        replay: false,
    })
}

// ---------------------------------------------------------------------------
// challenge 签发
// ---------------------------------------------------------------------------

fn envelope_from_row(row: &ChallengeRow) -> Result<ChallengeEnvelope, IdentityError> {
    Ok(ChallengeEnvelope {
        challenge_id: row.challenge_id,
        purpose: match row.purpose {
            ChallengePurpose::Authenticate => sem_protocol::ChallengePurpose::Authenticate,
            ChallengePurpose::KeyRotation => sem_protocol::ChallengePurpose::KeyRotation,
        },
        computer_id: row.computer_id,
        runner_id: row.runner_id,
        key_version: row.key_version,
        nonce: String::new(), // 由调用方回填（行内只有哈希）。
        issued_at: unix_seconds(row.issued_at),
        expires_at: unix_seconds(row.expires_at),
    })
}

pub async fn issue_challenge(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: ChallengeCommand,
) -> Result<AuthChallengeResult, IdentityError> {
    let now = ports.db_now();
    let computer = tx
        .computer_get(cmd.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }
    let runner = tx
        .runner_lock_active_by_computer(cmd.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    let key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;

    let challenge_id = ports.ids.new_id();
    let nonce_bytes = ports.random.random_32();
    let expires_at = now + chrono::Duration::seconds(CHALLENGE_TTL_SECONDS as i64);
    let envelope = ChallengeEnvelope {
        challenge_id,
        purpose: match cmd.purpose {
            ChallengePurpose::Authenticate => sem_protocol::ChallengePurpose::Authenticate,
            ChallengePurpose::KeyRotation => sem_protocol::ChallengePurpose::KeyRotation,
        },
        computer_id: cmd.computer_id,
        runner_id: runner.runner_id,
        key_version: key.key_version,
        nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
        issued_at: unix_seconds(now),
        expires_at: unix_seconds(expires_at),
    };

    tx.challenge_insert(ChallengeRow {
        challenge_id,
        runner_id: runner.runner_id,
        computer_id: cmd.computer_id,
        purpose: cmd.purpose,
        nonce_hash: ports.hasher.hash(&nonce_bytes),
        key_version: key.key_version,
        issued_at: now,
        expires_at,
        consumed_at: None,
    })
    .await?;

    // Challenge 信封由 SEM Service Identity Key 签名（防钓鱼校验面）。
    let message = sem_protocol::challenge_envelope_signed_bytes(&envelope, &cmd.authority)?;
    let signature = ports.signer.sign(&message)?;
    let canonical_transcript = {
        let transcript = sem_protocol::auth_transcript(&envelope, &cmd.authority, None);
        String::from_utf8(canonical_json(&transcript).map_err(|_| IdentityError::SignatureInvalid)?)
            .map_err(|_| IdentityError::SignatureInvalid)?
    };

    Ok(AuthChallengeResult {
        envelope,
        canonical_transcript,
        sem_service: ServiceSignature {
            key_id: ports.signer.key_id().to_string(),
            signature: STANDARD.encode(signature),
        },
    })
}

// ---------------------------------------------------------------------------
// proof-of-possession 认证
// ---------------------------------------------------------------------------

pub async fn verify_authentication(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: VerifyCommand,
) -> Result<AuthVerifyResult, IdentityError> {
    let now = ports.db_now();
    let row = tx
        .challenge_lock(cmd.challenge_id)
        .await?
        .ok_or(IdentityError::ChallengeUnknown)?;
    if row.purpose != ChallengePurpose::Authenticate {
        return Err(IdentityError::ChallengePurposeMismatch);
    }
    challenge_usable(
        &sem_domain::ChallengeFact {
            expires_at: row.expires_at,
            consumed_at: row.consumed_at,
        },
        now,
    )?;
    let nonce = decode_nonce(&cmd.nonce)?;
    if ports.hasher.hash(&nonce) != row.nonce_hash {
        return Err(IdentityError::NonceMismatch);
    }

    // FOR UPDATE 锁定 runner：与轮换/恢复线性化——签名验证所用的
    // key version 在本事务内不可能被并发切换或撤销。
    let runner = tx
        .runner_lock_active_by_computer(row.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if runner.runner_id != row.runner_id {
        return Err(IdentityError::RunnerUnknown);
    }
    let key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if key.key_version != row.key_version {
        return Err(IdentityError::StaleKeyVersion {
            expected: row.key_version,
            got: key.key_version,
        });
    }

    // 用当前 active 公钥验证 transcript 签名；旧 key version 不能认证。
    let envelope = ChallengeEnvelope {
        nonce: cmd.nonce.clone(),
        ..envelope_from_row(&row)?
    };
    let message = sem_protocol::auth_signed_bytes(&envelope, &cmd.authority, None)?;
    let signature: [u8; 64] = cmd
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::SignatureInvalid)?;
    ports
        .verifier
        .verify(&key.public_key, &message, &signature)?;

    // 原子消费 nonce：并发重放恰一个成功。
    let consumed = tx.challenge_consume(cmd.challenge_id, now).await?;
    if !consumed {
        return Err(IdentityError::ChallengeAlreadyUsed);
    }
    tx.runner_touch_authenticated(runner.runner_id, now).await?;
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::RUNNER_AUTHENTICATED,
        Some(row.computer_id),
        Some(runner.runner_id),
        None,
        Some(key.key_version),
        None,
        serde_json::json!({ "challenge_id": row.challenge_id.to_string() }),
    ))
    .await?;

    // SEM Service Key 轮换通知投递（pull）：随本响应携带该 Runner 的通知
    // 实例（首次投递时实例化并落账"已发送"）。V1 没有 SEM→Runner 推送
    // 通道（WSS 未实现，见 AGENTS 规则 2 与数据通道决策），这是复用现有
    // Runner→SEM HTTP 通道的最小投递方式；执行消息系统不在本域内。
    // 通知由当前 signer（= 旧 Service Identity Key，切换前不变）签名。
    let sem_key_rotation = match tx.sem_rotation_notice_get_open().await? {
        Some(notice) if now < notice.expires_at => {
            let prior = tx
                .sem_rotation_runner_notice_get(notice.notice_id, runner.runner_id)
                .await?;
            let instance = match prior {
                Some(instance) => instance,
                None => {
                    let nonce_bytes = ports.random.random_32();
                    let instance = tx
                        .sem_rotation_runner_notice_get_or_create(
                            notice.notice_id,
                            runner.runner_id,
                            row.computer_id,
                            nonce_bytes,
                            ports.hasher.hash(&nonce_bytes),
                            now,
                        )
                        .await?;
                    tx.audit_insert(audit(
                        ports.ids.as_ref(),
                        now,
                        audit_actions::SEM_ROTATION_NOTICE_DELIVERED,
                        Some(row.computer_id),
                        Some(runner.runner_id),
                        None,
                        Some(key.key_version),
                        None,
                        serde_json::json!({
                            "notice_id": notice.notice_id.to_string(),
                            "service_key_version": notice.service_key_version,
                            // pull 投递的如实边界：记录"已随响应发送"，
                            // 不等价于 Runner 已收到或已接受。
                            "delivery": "included_in_auth_verify_response",
                        }),
                    ))
                    .await?;
                    instance
                }
            };
            let notice_fields = SemKeyRotationNoticeFields {
                notice_id: notice.notice_id,
                computer_id: row.computer_id,
                runner_id: runner.runner_id,
                old_key_id: ports.signer.key_id(),
                new_key_id: &notice.new_key_id,
                new_public_key: &STANDARD.encode(notice.new_public_key),
                service_key_version: notice.service_key_version,
                nonce: &URL_SAFE_NO_PAD.encode(instance.nonce),
                issued_at: unix_seconds(instance.issued_at),
                expires_at: unix_seconds(notice.expires_at),
            };
            let message = sem_protocol::sem_key_rotation_notice_signed_bytes(&notice_fields)?;
            let signature = ports.signer.sign(&message)?;
            Some(SemKeyRotationNotice {
                notice_id: notice.notice_id,
                old_key_id: ports.signer.key_id().to_string(),
                new_key_id: notice.new_key_id,
                new_public_key: STANDARD.encode(notice.new_public_key),
                service_key_version: notice.service_key_version,
                nonce: URL_SAFE_NO_PAD.encode(instance.nonce),
                issued_at: unix_seconds(instance.issued_at),
                expires_at: unix_seconds(notice.expires_at),
                sem_service: ServiceSignature {
                    key_id: ports.signer.key_id().to_string(),
                    signature: STANDARD.encode(signature),
                },
            })
        }
        _ => None,
    };

    let authenticated_at = unix_seconds(now);
    let assertion = IdentityAssertion {
        assertion_id: ports.ids.new_id(),
        audience: ASSERTION_AUDIENCE.to_string(),
        computer_id: row.computer_id,
        runner_id: runner.runner_id,
        key_version: key.key_version,
        authenticated_at,
        expires_at: authenticated_at + ASSERTION_TTL_SECONDS,
    };
    let assertion_message = sem_protocol::identity_assertion_signed_bytes(&assertion)?;
    let assertion_signature = ports.signer.sign(&assertion_message)?;
    let assertion_canonical = String::from_utf8(
        canonical_json(&sem_protocol::identity_assertion_transcript(&assertion))
            .map_err(|_| IdentityError::SignatureInvalid)?,
    )
    .map_err(|_| IdentityError::SignatureInvalid)?;

    Ok(AuthVerifyResult {
        computer_id: row.computer_id,
        runner_id: runner.runner_id,
        key_version: key.key_version,
        authenticated_at: now,
        assertion_canonical,
        sem_service: ServiceSignature {
            key_id: ports.signer.key_id().to_string(),
            signature: STANDARD.encode(assertion_signature),
        },
        sem_key_rotation,
    })
}

// ---------------------------------------------------------------------------
// 在线密钥轮换
// ---------------------------------------------------------------------------

fn rotation_fingerprint(cmd: &RotateCommand) -> serde_json::Value {
    serde_json::json!({
        "kind": "key_rotation",
        "request_id": cmd.request_id.to_string(),
        "computer_id": cmd.computer_id.to_string(),
        "challenge_id": cmd.challenge_id.to_string(),
        "nonce": cmd.nonce,
        "new_public_key": STANDARD.encode(&cmd.new_public_key),
        "new_key_version": cmd.new_key_version,
        "authority": cmd.authority,
        "signature": STANDARD.encode(&cmd.signature),
        "rotation_credential": cmd.rotation_credential,
    })
}

/// 幂等回执（redeem）：payload 一致才返回原结果。
fn redeem_replay(
    prior: IdempotentRedeemRow,
    fingerprint: [u8; 32],
) -> Result<RedeemOutcome, IdentityError> {
    if prior.payload_hash != fingerprint {
        return Err(IdentityError::PayloadConflict);
    }
    Ok(RedeemOutcome {
        computer_id: prior.computer_id,
        runner_id: prior.runner_id,
        key_version: prior.key_version,
        enrolled_at: prior.enrolled_at,
        replay: true,
    })
}

/// 幂等回执（rotation）：payload 一致才返回原结果。runner 行提供
/// computer_id（rotation 幂等行只存 runner_id）。
async fn rotation_replay_outcome(
    tx: &mut dyn IdentityTx,
    prior: IdempotentRotationRow,
    fingerprint: [u8; 32],
) -> Result<RotateOutcome, IdentityError> {
    if prior.payload_hash != fingerprint {
        return Err(IdentityError::PayloadConflict);
    }
    let runner = tx
        .runner_get(prior.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    Ok(RotateOutcome {
        computer_id: runner.computer_id,
        runner_id: prior.runner_id,
        new_key_version: prior.to_key_version,
        rotated_at: prior.rotated_at,
        replay: true,
    })
}

/// Runner 主动换钥第一步：验证旧钥签名的换钥请求，签发一次性换钥凭证。
///
/// 本用例**不切换公钥**：唯一的切换事务仍是 [`rotate_key`]。凭证复用注册码
/// 机制的最小必要部分（SHA-256 只存哈希、一次性条件消费、TTL），但落在
/// 独立存储——结构性不可能被 redeem 当作首次注册码。同 request_id 重新
/// 申请会作废旧凭证并签发新凭证（supersede，旧的从此不可用）。
pub async fn issue_rotation_credential(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: IssueRotationCredentialCommand,
) -> Result<RotationCredentialIssued, IdentityError> {
    let now = ports.db_now();
    let new_public_key = validate_public_key(ALGORITHM_ED25519, &cmd.new_public_key)?;

    let computer = tx
        .computer_get(cmd.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }

    // 锁序与 rotate_key 一致（challenge → [credential] → runner）。
    let challenge = tx
        .challenge_lock(cmd.challenge_id)
        .await?
        .ok_or(IdentityError::ChallengeUnknown)?;
    if challenge.purpose != ChallengePurpose::KeyRotation {
        return Err(IdentityError::ChallengePurposeMismatch);
    }
    if challenge.computer_id != cmd.computer_id {
        return Err(IdentityError::SignatureInvalid);
    }
    challenge_usable(
        &sem_domain::ChallengeFact {
            expires_at: challenge.expires_at,
            consumed_at: challenge.consumed_at,
        },
        now,
    )?;
    let nonce = decode_nonce(&cmd.nonce)?;
    if ports.hasher.hash(&nonce) != challenge.nonce_hash {
        return Err(IdentityError::NonceMismatch);
    }

    let runner = tx
        .runner_lock_active_by_computer(challenge.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    // 回显 runner_id / current_key_version 必须与 challenge envelope（签名已
    // 覆盖它们）一致；不一致 = transcript 与声明身份不符，fail-closed。
    if runner.runner_id != challenge.runner_id
        || runner.runner_id != cmd.runner_id
        || cmd.current_key_version != challenge.key_version
    {
        return Err(IdentityError::SignatureInvalid);
    }

    let current_key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if current_key.key_version != challenge.key_version {
        return Err(IdentityError::StaleKeyVersion {
            expected: challenge.key_version,
            got: current_key.key_version,
        });
    }
    KeyVersion(runner.current_key_version).expects_successor(KeyVersion(cmd.new_key_version))?;

    // 旧钥（当前 active 公钥）对 rotation transcript 签名授权换钥请求。
    // transcript 与 rotate_key 完全同形（跨语言向量共用 runner_key_rotation）。
    let envelope = ChallengeEnvelope {
        nonce: cmd.nonce.clone(),
        ..envelope_from_row(&challenge)?
    };
    let rotation_fields = RotationTranscriptFields {
        request_id: cmd.request_id,
        new_public_key: STANDARD.encode(new_public_key),
        new_key_version: cmd.new_key_version,
    };
    let message =
        sem_protocol::auth_signed_bytes(&envelope, &cmd.authority, Some(&rotation_fields))?;
    let signature: [u8; 64] = cmd
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::SignatureInvalid)?;
    ports
        .verifier
        .verify(&current_key.public_key, &message, &signature)?;

    // 签发一次性凭证（不消费 challenge：最终切换时由 rotate_key 消费自己的
    // challenge；两段各自一次性）。同 request_id 的未决旧凭证先作废。
    let random = ports.random.random_32();
    let expires_at = now + chrono::Duration::seconds(ROTATION_CREDENTIAL_TTL_SECONDS);
    let row = RotationCredentialRow {
        credential_id: ports.ids.new_id(),
        request_id: cmd.request_id,
        runner_id: runner.runner_id,
        computer_id: challenge.computer_id,
        random_code_hash: ports.hasher.hash(&random),
        new_public_key_hash: ports.hasher.hash(&new_public_key),
        from_key_version: runner.current_key_version,
        to_key_version: cmd.new_key_version,
        created_at: now,
        expires_at,
        consumed_at: None,
        superseded_at: None,
    };
    let superseded_count = tx.rotation_credential_issue(row, now).await?;
    let superseded = superseded_count > 0;
    if superseded {
        tx.audit_insert(audit(
            ports.ids.as_ref(),
            now,
            audit_actions::RUNNER_ROTATION_CREDENTIAL_SUPERSEDED,
            Some(challenge.computer_id),
            Some(runner.runner_id),
            None,
            Some(runner.current_key_version),
            None,
            serde_json::json!({ "request_id": cmd.request_id.to_string() }),
        ))
        .await?;
    }
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::RUNNER_ROTATION_CREDENTIAL_ISSUED,
        Some(challenge.computer_id),
        Some(runner.runner_id),
        None,
        Some(runner.current_key_version),
        None,
        serde_json::json!({
            "request_id": cmd.request_id.to_string(),
            "to_key_version": cmd.new_key_version,
            "expires_at": expires_at,
        }),
    ))
    .await?;

    Ok(RotationCredentialIssued {
        request_id: cmd.request_id,
        computer_id: challenge.computer_id,
        runner_id: runner.runner_id,
        rotation_credential: format_rotation_credential(cmd.request_id, &random),
        expires_at,
        superseded,
    })
}

pub async fn rotate_key(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: RotateCommand,
) -> Result<RotateOutcome, IdentityError> {
    let now = ports.db_now();
    let new_public_key = validate_public_key(ALGORITHM_ED25519, &cmd.new_public_key)?;
    let fingerprint = payload_fingerprint(&rotation_fingerprint(&cmd));

    // 幂等锚点：响应丢失后同 request_id 重试回原结果。
    if let Some(prior) = tx.rotation_request_get(cmd.request_id).await? {
        return rotation_replay_outcome(tx, prior, fingerprint).await;
    }

    let computer = tx
        .computer_get(cmd.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }

    // 锁序与 verify_authentication 一致（challenge → runner），消除
    // verify/rotate 并发死锁窗口；并发轮换仍在 runner 行锁上串行化。
    let challenge = tx
        .challenge_lock(cmd.challenge_id)
        .await?
        .ok_or(IdentityError::ChallengeUnknown)?;
    if challenge.purpose != ChallengePurpose::KeyRotation {
        return Err(IdentityError::ChallengePurposeMismatch);
    }
    if challenge.computer_id != cmd.computer_id {
        return Err(IdentityError::SignatureInvalid);
    }
    // 并发相同重试的竞态：幂等预检查在锁外，赢家可能在检查之后才提交。
    // 输家拿到 challenge 行锁后发现已消费时，必须重查幂等行——同
    // request_id + 同 payload 收敛为原始回执，而不是把丢失响应的重试
    // 打成 CHALLENGE_ALREADY_USED。
    if challenge.consumed_at.is_some() {
        if let Some(prior) = tx.rotation_request_get(cmd.request_id).await? {
            return rotation_replay_outcome(tx, prior, fingerprint).await;
        }
        return Err(IdentityError::ChallengeAlreadyUsed);
    }
    challenge_usable(
        &sem_domain::ChallengeFact {
            expires_at: challenge.expires_at,
            consumed_at: challenge.consumed_at,
        },
        now,
    )?;
    let nonce = decode_nonce(&cmd.nonce)?;
    if ports.hasher.hash(&nonce) != challenge.nonce_hash {
        return Err(IdentityError::NonceMismatch);
    }

    let runner = tx
        .runner_lock_active_by_computer(challenge.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if runner.runner_id != challenge.runner_id {
        return Err(IdentityError::SignatureInvalid);
    }

    let current_key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if current_key.key_version != challenge.key_version {
        return Err(IdentityError::StaleKeyVersion {
            expected: challenge.key_version,
            got: current_key.key_version,
        });
    }
    // 目标版本必须恰为 current+1（防回退/分叉）。
    KeyVersion(runner.current_key_version).expects_successor(KeyVersion(cmd.new_key_version))?;

    // 旧钥（当前 active 公钥）对 rotation transcript 签名授权新钥。
    let envelope = ChallengeEnvelope {
        nonce: cmd.nonce.clone(),
        ..envelope_from_row(&challenge)?
    };
    let rotation_fields = RotationTranscriptFields {
        request_id: cmd.request_id,
        new_public_key: STANDARD.encode(new_public_key),
        new_key_version: cmd.new_key_version,
    };
    let message =
        sem_protocol::auth_signed_bytes(&envelope, &cmd.authority, Some(&rotation_fields))?;
    let signature: [u8; 64] = cmd
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::SignatureInvalid)?;
    ports
        .verifier
        .verify(&current_key.public_key, &message, &signature)?;

    // 一次性换钥凭证：旧钥签名（主授权）之后的**额外**授权条件。格式、
    // 请求绑定与存储存在性（锁序 challenge → runner → credential，无环：
    // 凭证锁只在持有 runner 锁之后申请）。凭证绑定本次请求 + 新公钥 +
    // 版本对，且只能由签发它的 runner 在其当前版本上消费。
    let (credential_request_id, credential_random) =
        parse_rotation_credential(&cmd.rotation_credential)?;
    if credential_request_id != cmd.request_id {
        return Err(IdentityError::RotationCredentialInvalid);
    }
    let credential = tx
        .rotation_credential_lock_by_random_hash(ports.hasher.hash(&credential_random))
        .await?
        .ok_or(IdentityError::RotationCredentialInvalid)?;
    if credential.request_id != cmd.request_id
        || credential.runner_id != challenge.runner_id
        || credential.computer_id != challenge.computer_id
        || credential.new_public_key_hash != ports.hasher.hash(&new_public_key)
        || credential.to_key_version != cmd.new_key_version
        || credential.from_key_version != challenge.key_version
    {
        return Err(IdentityError::RotationCredentialInvalid);
    }
    if credential.superseded_at.is_some() {
        return Err(IdentityError::RotationCredentialSuperseded);
    }
    if credential.consumed_at.is_some() {
        // challenge 未消费而凭证已消费：切换事务从未提交（同一事务内两者
        // 一起落库），属于跨请求错用，确定性拒绝。
        return Err(IdentityError::RotationCredentialConsumed);
    }
    if now >= credential.expires_at {
        return Err(IdentityError::RotationCredentialExpired);
    }

    // 提交前原子消费凭证与 challenge（并发重放 fail-closed）。
    let credential_consumed = tx
        .rotation_credential_consume(credential.credential_id, now)
        .await?;
    if !credential_consumed {
        return Err(IdentityError::RotationCredentialConsumed);
    }
    let consumed = tx.challenge_consume(cmd.challenge_id, now).await?;
    if !consumed {
        return Err(IdentityError::ChallengeAlreadyUsed);
    }

    // 原子切换：先撤旧（partial unique 只允许一把 active key，语句级约束
    // 决定了必须先撤后插；同事务内回滚安全），ComputerId 不变。
    let next_version = KeyVersion(runner.current_key_version).next()?;
    tx.key_revoke(runner.runner_id, runner.current_key_version, now)
        .await?;
    tx.key_insert_active(KeyRow {
        runner_id: runner.runner_id,
        key_version: next_version.0,
        algorithm: ALGORITHM_ED25519.to_string(),
        public_key: new_public_key,
        status: KeyStatus::Active,
        created_at: now,
        activated_at: now,
        revoked_at: None,
    })
    .await?;
    tx.runner_set_key_version(runner.runner_id, next_version.0)
        .await?;

    let idem_row = IdempotentRotationRow {
        request_id: cmd.request_id,
        runner_id: runner.runner_id,
        from_key_version: runner.current_key_version,
        to_key_version: next_version.0,
        rotated_at: now,
        new_public_key_hash: ports.hasher.hash(&new_public_key),
        payload_hash: fingerprint,
    };
    if let Err(IdentityError::StoreConflict(_)) = tx.rotation_request_insert(idem_row).await {
        let prior = tx
            .rotation_request_get(cmd.request_id)
            .await?
            .ok_or_else(|| IdentityError::StoreConflict("request id row vanished".into()))?;
        return if prior.payload_hash == fingerprint {
            Ok(RotateOutcome {
                computer_id: cmd.computer_id,
                runner_id: prior.runner_id,
                new_key_version: prior.to_key_version,
                rotated_at: prior.rotated_at,
                replay: true,
            })
        } else {
            Err(IdentityError::PayloadConflict)
        };
    }

    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::RUNNER_KEY_ROTATED,
        Some(cmd.computer_id),
        Some(runner.runner_id),
        None,
        Some(next_version.0),
        None,
        serde_json::json!({
            "request_id": cmd.request_id.to_string(),
            "from_key_version": runner.current_key_version,
            "to_key_version": next_version.0,
            "authorized_by": "runner_initiated_rotation_credential",
            "rotation_credential_id": credential.credential_id.to_string(),
        }),
    ))
    .await?;

    Ok(RotateOutcome {
        computer_id: cmd.computer_id,
        runner_id: runner.runner_id,
        new_key_version: next_version.0,
        rotated_at: now,
        replay: false,
    })
}

// ---------------------------------------------------------------------------
// 丢钥恢复（管理员授权，仅 admin CLI）
// ---------------------------------------------------------------------------

pub async fn recover_key(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: RecoverKeyCommand,
) -> Result<RecoverOutcome, IdentityError> {
    let now = ports.db_now();
    let new_public_key = validate_public_key(ALGORITHM_ED25519, &cmd.new_public_key)?;
    if cmd.reason.trim().is_empty() {
        return Err(IdentityError::StoreConflict("reason required".into()));
    }
    if cmd.process_isolation_evidence_ref.trim().is_empty() {
        return Err(IdentityError::StoreConflict(
            "process isolation evidence reference required".into(),
        ));
    }
    if cmd.execution_ledger_reconciliation_ref.trim().is_empty() {
        return Err(IdentityError::StoreConflict(
            "execution ledger reconciliation reference required".into(),
        ));
    }

    let computer = tx
        .computer_get(cmd.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }
    let runner = tx
        .runner_lock_active_by_computer(cmd.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    let current_key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    let next_version = KeyVersion(current_key.key_version).next()?;

    // 活跃度静默门（fail-closed，只依赖 SEM 自身的认证账本，不依赖操作员
    // 字符串）：窗口内有过成功认证 → 旧密钥仍在被使用，此时换钥会产生
    // 新旧持钥者并存的不确定状态，拒绝恢复。丢钥场景下旧 runner 无法再
    // 认证，窗口会自然过期。不提供绕过开关。
    //
    // 如实边界：静默满窗口 **不等于** 旧进程已退出或旧主机已被隔离——旧
    // 进程可以存活但静默（被防火墙丢弃、网络分区、或只是暂时没有请求）。
    // 本门只排除"仍在成功认证"这一种可观测情形，不是隔离证明，也不能被
    // 当作隔离证明引用；真正的隔离证据在 V1 没有系统内来源。
    if let Some(last_authenticated_at) = runner.last_authenticated_at {
        let since = now - last_authenticated_at;
        if since.num_seconds() < RECOVERY_QUIESCE_SECONDS {
            return Err(IdentityError::RecoveryRunnerRecentlyActive {
                seconds_ago_secs: since.num_seconds().max(0),
                quiesce_secs: RECOVERY_QUIESCE_SECONDS,
            });
        }
    }
    let quiesce_observation = if runner.last_authenticated_at.is_some() {
        "no_successful_authentication_within_window"
    } else {
        "never_authenticated"
    };

    // SEM 自身账本快照：恢复绝不释放执行槽位（release 是唯一合法路径），
    // 这里只读取 pending 数量供审计比对操作员的对账证据。V1 没有
    // execution ↔ runner 绑定，该计数是全库范围、无法归属到本 runner，
    // 审计中必须如实标注作用域（见 identity_ports 的端口说明）。
    let pending_executions = tx.accepted_executions_pending_release().await?;

    // 恢复同样先撤旧再插新（partial unique 语句级约束；同事务回滚安全）。
    tx.key_revoke(runner.runner_id, current_key.key_version, now)
        .await?;
    tx.key_insert_active(KeyRow {
        runner_id: runner.runner_id,
        key_version: next_version.0,
        algorithm: ALGORITHM_ED25519.to_string(),
        public_key: new_public_key,
        status: KeyStatus::Active,
        created_at: now,
        activated_at: now,
        revoked_at: None,
    })
    .await?;
    tx.runner_set_key_version(runner.runner_id, next_version.0)
        .await?;

    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::RUNNER_KEY_RECOVERED,
        Some(cmd.computer_id),
        Some(runner.runner_id),
        None,
        Some(next_version.0),
        Some(&cmd.operator),
        serde_json::json!({
            "reason": cmd.reason,
            "from_key_version": current_key.key_version,
            "to_key_version": next_version.0,
            // 本次操作只是身份密钥恢复（Identity Recovery）；它与执行恢复
            // （Execution Recovery）是两个独立状态转换——这里不释放任何
            // 执行槽位、不改任何执行状态，也不授权第二个执行者。
            "recovery_scope": {
                "kind": "identity_key_recovery_only",
                "runner_id": runner.runner_id.to_string(),
                "execution_slots_released": 0,
                "execution_state_changed": false,
            },
            // SEM 自身账本观测的事实（可信来源：本库）。静默窗口只是
            // "窗口内无成功认证"，不是进程隔离证明。
            "sem_observed": {
                "last_authenticated_at": runner.last_authenticated_at,
                "quiesce_window_seconds": RECOVERY_QUIESCE_SECONDS,
                "quiesce_observation": quiesce_observation,
                // 身份恢复在定义上不建立进程隔离，恒为 false。
                "process_isolation_established": false,
                "accepted_executions_pending_release": pending_executions,
                "accepted_executions_scope": "database_wide_unscoped",
                "runner_execution_binding_available": false,
                // SEM 无法独立验证外部提供的证据字符串，如实标注。
                "operator_evidence_independently_verified": false,
            },
            // 操作员提供的外部证据（SEM 未验证，仅归档可追溯）。
            "operator_evidence": {
                "process_isolation_evidence_ref": cmd.process_isolation_evidence_ref,
                "execution_ledger_reconciliation_ref": cmd.execution_ledger_reconciliation_ref,
                "verification": "unverified_operator_reference",
            },
        }),
    ))
    .await?;

    Ok(RecoverOutcome {
        computer_id: cmd.computer_id,
        runner_id: runner.runner_id,
        new_key_version: next_version.0,
    })
}

// ---------------------------------------------------------------------------
// SEM Service Key 轮换（管理员 announce/close；Runner ack）
// ---------------------------------------------------------------------------

/// 登记（announce）一次 SEM Service Key 轮换。本用例不签名、不切换：
/// 新钥材料来自 staged 密钥文件；服务进程继续用旧钥签署一切（包括后续
/// 的每 Runner 通知实例），旧钥签署能力在通知投递与验证阶段不会提前丢失。
/// 同一时间至多一个开放通知（数据库 partial unique 兜底）。
pub async fn announce_sem_key_rotation(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: AnnounceSemKeyRotationCommand,
) -> Result<AnnounceSemKeyRotationOutcome, IdentityError> {
    let now = ports.db_now();
    let ttl = clamp_enrollment_ttl(cmd.ttl_seconds)?;
    if cmd.old_key_id != ports.signer.key_id() {
        return Err(IdentityError::ServiceKeyMismatch);
    }
    if tx.sem_rotation_notice_get_open().await?.is_some() {
        return Err(IdentityError::StoreConflict(
            "an open SEM key rotation notice already exists; close it before announcing \
             the next rotation"
                .into(),
        ));
    }
    let service_key_version = tx.sem_rotation_notice_max_version().await? + 1;
    let notice_id = ports.ids.new_id();
    let expires_at = now + chrono::Duration::seconds(ttl);
    tx.sem_rotation_notice_insert(SemRotationNoticeRow {
        notice_id,
        old_key_id: cmd.old_key_id.clone(),
        new_key_id: cmd.new_key_id.clone(),
        new_public_key: cmd.new_public_key,
        service_key_version,
        issued_at: now,
        expires_at,
        closed_at: None,
    })
    .await?;
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::SEM_KEY_ROTATION_NOTICE_ISSUED,
        None,
        None,
        None,
        None,
        Some(&cmd.operator),
        serde_json::json!({
            "notice_id": notice_id.to_string(),
            "old_key_id": cmd.old_key_id,
            "new_key_id": cmd.new_key_id,
            "new_public_key_sha256": hex(&ports.hasher.hash(&cmd.new_public_key)),
            "service_key_version": service_key_version,
            "expires_at": expires_at,
            "delivery": "pull_via_auth_verify_response",
        }),
    ))
    .await?;
    Ok(AnnounceSemKeyRotationOutcome {
        notice_id,
        service_key_version,
        expires_at,
    })
}

/// 关闭轮换通知（操作员裁决点）。通知关闭后不再投递；未完成更新的
/// Runner 保持明确状态（无通知实例或实例未 ack，由 status 如实呈现）。
pub async fn close_sem_key_rotation(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: CloseSemKeyRotationCommand,
) -> Result<(), IdentityError> {
    let now = ports.db_now();
    let notice = tx
        .sem_rotation_notice_get(cmd.notice_id)
        .await?
        .ok_or(IdentityError::SemRotationUnknown)?;
    if notice.closed_at.is_some() {
        return Err(IdentityError::SemRotationClosed);
    }
    let closed = tx
        .sem_rotation_notice_close(cmd.notice_id, &cmd.operator, cmd.reason.as_deref(), now)
        .await?;
    if !closed {
        return Err(IdentityError::SemRotationClosed);
    }
    tx.audit_insert(audit(
        ports.ids.as_ref(),
        now,
        audit_actions::SEM_KEY_ROTATION_NOTICE_CLOSED,
        None,
        None,
        None,
        None,
        Some(&cmd.operator),
        serde_json::json!({
            "notice_id": cmd.notice_id.to_string(),
            "service_key_version": notice.service_key_version,
            "reason": cmd.reason,
        }),
    ))
    .await?;
    Ok(())
}

/// Runner 签名 ack：确认已验证旧钥签名的轮换通知并暂存新 SEM 公钥。
/// SEM 用该 Runner **当前 active 公钥**验签；ack 按（通知, Runner）幂等。
pub async fn accept_sem_key_rotation(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: AcceptSemKeyRotationCommand,
) -> Result<SemRotationAckOutcome, IdentityError> {
    let now = ports.db_now();
    let notice = tx
        .sem_rotation_notice_get(cmd.notice_id)
        .await?
        .ok_or(IdentityError::SemRotationUnknown)?;
    if notice.closed_at.is_some() {
        return Err(IdentityError::SemRotationClosed);
    }
    if now >= notice.expires_at {
        return Err(IdentityError::SemRotationExpired);
    }

    let computer = tx
        .computer_get(cmd.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }
    let runner = tx
        .runner_lock_active_by_computer(cmd.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if runner.runner_id != cmd.runner_id {
        return Err(IdentityError::SignatureInvalid);
    }
    let instance = tx
        .sem_rotation_runner_notice_get(cmd.notice_id, runner.runner_id)
        .await?
        .ok_or(IdentityError::SemRotationUnknown)?;
    if instance.computer_id != cmd.computer_id {
        return Err(IdentityError::SignatureInvalid);
    }
    let nonce = decode_nonce(&cmd.nonce)?;
    if ports.hasher.hash(&nonce) != instance.nonce_hash {
        return Err(IdentityError::NonceMismatch);
    }

    // 用 Runner 当前 active 公钥验证 ack 签名（与 verify/rotate 同一信任
    // 基准：ack 不能由旧钥或其他 Runner 代签）。
    let key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    let ack_fields = sem_protocol::SemKeyRotationAckFields {
        notice_id: cmd.notice_id,
        computer_id: cmd.computer_id,
        runner_id: runner.runner_id,
        old_key_id: &notice.old_key_id,
        new_key_id: &notice.new_key_id,
        service_key_version: notice.service_key_version,
        nonce: &cmd.nonce,
        authority: &cmd.authority,
    };
    let message = sem_protocol::sem_key_rotation_ack_signed_bytes(&ack_fields)?;
    let signature: [u8; 64] = cmd
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| IdentityError::SignatureInvalid)?;
    ports
        .verifier
        .verify(&key.public_key, &message, &signature)?;

    let accepted = tx
        .sem_rotation_runner_notice_ack(cmd.notice_id, runner.runner_id, key.key_version, now)
        .await?;
    let (acked_at, replay) = if accepted {
        tx.audit_insert(audit(
            ports.ids.as_ref(),
            now,
            audit_actions::SEM_ROTATION_NOTICE_ACCEPTED,
            Some(cmd.computer_id),
            Some(runner.runner_id),
            None,
            Some(key.key_version),
            None,
            serde_json::json!({
                "notice_id": cmd.notice_id.to_string(),
                "service_key_version": notice.service_key_version,
                "new_key_id": notice.new_key_id,
                "runner_key_version": key.key_version,
            }),
        ))
        .await?;
        (now, false)
    } else {
        let prior = tx
            .sem_rotation_runner_notice_get(cmd.notice_id, runner.runner_id)
            .await?
            .ok_or(IdentityError::SemRotationUnknown)?;
        (
            prior.acked_at.ok_or(IdentityError::SemRotationUnknown)?,
            true,
        )
    };

    Ok(SemRotationAckOutcome {
        notice_id: cmd.notice_id,
        runner_id: runner.runner_id,
        acked_at,
        replay,
    })
}

/// 操作员状态视图：本次轮换中每台 Computer 的 active Runner 状态。
pub async fn sem_key_rotation_status(
    tx: &mut dyn IdentityTx,
    notice_id: Uuid,
) -> Result<(SemRotationNoticeRow, Vec<RunnerRotationStatusRow>), IdentityError> {
    let notice = tx
        .sem_rotation_notice_get(notice_id)
        .await?
        .ok_or(IdentityError::SemRotationUnknown)?;
    let runners = tx.sem_rotation_runner_notice_list(notice_id).await?;
    Ok((notice, runners))
}

/// 审计 detail 用的小写 hex（SHA-256 指纹展示）。
fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// 应用层单测：内存 tx + 决定性假密码学
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_ports::{
        Clock, CodeHasher, IdGenerator, IdentityTx, RandomSource, RunnerKeyVerifier,
        SemRotationRunnerNoticeRow, ServiceKeySigner,
    };
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FixedClock(DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    struct SeqIds(Mutex<u64>);
    impl IdGenerator for SeqIds {
        fn new_id(&self) -> Uuid {
            let n = {
                let mut guard = self.0.lock().unwrap();
                *guard += 1;
                *guard
            };
            let mut b = [0xABu8; 16];
            b[..8].copy_from_slice(&n.to_be_bytes());
            Uuid::from_bytes(b)
        }
    }

    /// 每次调用递增的"随机"源：多次签发（注册码/凭证/nonce）得到不同值，
    /// 避免唯一哈希冲突；值本身仍确定性可复现。
    struct TestRandom(Mutex<u8>);
    impl RandomSource for TestRandom {
        fn random_32(&self) -> [u8; 32] {
            let mut guard = self.0.lock().unwrap();
            let value = *guard;
            *guard = guard.wrapping_add(1);
            [value; 32]
        }
    }

    fn test_hash(data: &[u8]) -> [u8; 32] {
        sha256_bytes(data)
    }

    struct TestHasher;
    impl CodeHasher for TestHasher {
        fn hash(&self, data: &[u8]) -> [u8; 32] {
            test_hash(data)
        }
    }

    /// 假验签：签名 = hash(msg || pk)（决定性、可区分密钥，真密码学在
    /// sem-infrastructure 集成测试覆盖）。
    #[derive(Default)]
    struct TestVerifier;
    impl RunnerKeyVerifier for TestVerifier {
        fn verify(
            &self,
            public_key: &[u8; 32],
            message: &[u8],
            signature: &[u8; 64],
        ) -> Result<(), IdentityError> {
            let mut input = message.to_vec();
            input.extend_from_slice(public_key);
            let expected = test_hash(&input);
            let sig32 = test_hash(&expected);
            if signature[..32] == sig32[..] {
                Ok(())
            } else {
                Err(IdentityError::SignatureInvalid)
            }
        }
    }

    fn test_sign(message: &[u8], key_id: &str) -> [u8; 64] {
        let mut input = message.to_vec();
        input.extend_from_slice(key_id.as_bytes());
        let h = test_hash(&input);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&h);
        sig[32..].copy_from_slice(&h);
        sig
    }

    struct TestSigner(&'static str);
    impl ServiceKeySigner for TestSigner {
        fn key_id(&self) -> &str {
            self.0
        }
        fn sign(&self, message: &[u8]) -> Result<[u8; 64], IdentityError> {
            Ok(test_sign(message, self.0))
        }
    }

    fn ports(now: DateTime<Utc>) -> IdentityPorts {
        IdentityPorts {
            clock: std::sync::Arc::new(FixedClock(now)),
            ids: std::sync::Arc::new(SeqIds(Mutex::new(0))),
            random: std::sync::Arc::new(TestRandom(Mutex::new(1))),
            hasher: std::sync::Arc::new(TestHasher),
            verifier: std::sync::Arc::new(TestVerifier),
            signer: std::sync::Arc::new(TestSigner("sem-identity-test")),
        }
    }

    // -- 内存 IdentityTx ------------------------------------------------------

    #[derive(Default)]
    struct MemTx {
        computers: HashMap<Uuid, ComputerRow>,
        enrollments: HashMap<Uuid, EnrollmentRow>,
        enrollment_by_hash: HashMap<[u8; 32], Uuid>,
        redeem_requests: HashMap<Uuid, IdempotentRedeemRow>,
        runners: HashMap<Uuid, RunnerRow>,
        keys: HashMap<(Uuid, u64), KeyRow>,
        challenges: HashMap<Uuid, ChallengeRow>,
        rotations: HashMap<Uuid, IdempotentRotationRow>,
        rotation_credentials: HashMap<Uuid, RotationCredentialRow>,
        rotation_credential_by_hash: HashMap<[u8; 32], Uuid>,
        sem_notices: HashMap<Uuid, SemRotationNoticeRow>,
        sem_runner_notices: HashMap<(Uuid, Uuid), SemRotationRunnerNoticeRow>,
        audit: Vec<AuditEventRow>,
        /// 模拟 platform 通道的 accepted 执行槽位数（恢复快照用）。
        accepted_executions: u64,
    }

    fn key_conflict() -> IdentityError {
        IdentityError::StoreConflict("unique".into())
    }

    #[async_trait::async_trait]
    impl IdentityTx for MemTx {
        async fn computer_get(&mut self, id: Uuid) -> Result<Option<ComputerRow>, IdentityError> {
            Ok(self.computers.get(&id).cloned())
        }
        async fn computer_insert(&mut self, row: ComputerRow) -> Result<(), IdentityError> {
            if self.computers.contains_key(&row.computer_id) {
                return Err(key_conflict());
            }
            self.computers.insert(row.computer_id, row);
            Ok(())
        }
        async fn enrollment_find_by_code_hash(
            &mut self,
            hash: [u8; 32],
        ) -> Result<Option<EnrollmentRow>, IdentityError> {
            Ok(self
                .enrollment_by_hash
                .get(&hash)
                .and_then(|id| self.enrollments.get(id))
                .cloned())
        }
        async fn enrollment_get(
            &mut self,
            id: Uuid,
        ) -> Result<Option<EnrollmentRow>, IdentityError> {
            Ok(self.enrollments.get(&id).cloned())
        }
        async fn enrollment_lock_by_code_hash(
            &mut self,
            hash: [u8; 32],
        ) -> Result<Option<EnrollmentRow>, IdentityError> {
            Ok(self
                .enrollment_by_hash
                .get(&hash)
                .and_then(|id| self.enrollments.get(id))
                .cloned())
        }
        async fn enrollment_insert(&mut self, row: EnrollmentRow) -> Result<(), IdentityError> {
            if self.enrollments.contains_key(&row.enrollment_code_id) {
                return Err(key_conflict());
            }
            self.enrollment_by_hash
                .insert(row.random_code_hash, row.enrollment_code_id);
            self.enrollments.insert(row.enrollment_code_id, row);
            Ok(())
        }
        async fn enrollment_consume(
            &mut self,
            id: Uuid,
            _runner_id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            let row = self
                .enrollments
                .get_mut(&id)
                .ok_or(IdentityError::CodeUnknown)?;
            if row.consumed_at.is_some() || row.revoked_at.is_some() || now >= row.expires_at {
                return Ok(false);
            }
            row.consumed_at = Some(now);
            Ok(true)
        }
        async fn enrollment_revoke(
            &mut self,
            id: Uuid,
            _operator: &str,
            _reason: Option<&str>,
            _now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            let row = self
                .enrollments
                .get_mut(&id)
                .ok_or(IdentityError::CodeUnknown)?;
            if row.consumed_at.is_some() || row.revoked_at.is_some() {
                return Ok(false);
            }
            row.revoked_at = Some(_now);
            Ok(true)
        }
        async fn enrollment_request_get(
            &mut self,
            id: Uuid,
        ) -> Result<Option<IdempotentRedeemRow>, IdentityError> {
            Ok(self.redeem_requests.get(&id).cloned())
        }
        async fn enrollment_request_insert(
            &mut self,
            row: IdempotentRedeemRow,
        ) -> Result<(), IdentityError> {
            if self.redeem_requests.contains_key(&row.request_id) {
                return Err(key_conflict());
            }
            self.redeem_requests.insert(row.request_id, row);
            Ok(())
        }
        async fn runner_insert(&mut self, row: RunnerRow) -> Result<(), IdentityError> {
            if self
                .runners
                .values()
                .any(|r| r.computer_id == row.computer_id && r.status == RunnerStatus::Active)
            {
                return Err(IdentityError::ComputerOccupied);
            }
            self.runners.insert(row.runner_id, row);
            Ok(())
        }
        async fn runner_lock_active_by_computer(
            &mut self,
            computer_id: Uuid,
        ) -> Result<Option<RunnerRow>, IdentityError> {
            Ok(self
                .runners
                .values()
                .find(|r| r.computer_id == computer_id && r.status == RunnerStatus::Active)
                .cloned())
        }
        async fn runner_get(&mut self, id: Uuid) -> Result<Option<RunnerRow>, IdentityError> {
            Ok(self.runners.get(&id).cloned())
        }
        async fn runner_touch_authenticated(
            &mut self,
            id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<(), IdentityError> {
            if let Some(r) = self.runners.get_mut(&id) {
                r.last_authenticated_at = Some(now);
            }
            Ok(())
        }
        async fn runner_set_key_version(
            &mut self,
            id: Uuid,
            version: u64,
        ) -> Result<(), IdentityError> {
            if let Some(r) = self.runners.get_mut(&id) {
                r.current_key_version = version;
            }
            Ok(())
        }
        async fn key_get_active(
            &mut self,
            runner_id: Uuid,
        ) -> Result<Option<KeyRow>, IdentityError> {
            Ok(self
                .keys
                .iter()
                .find(|((rid, _), k)| *rid == runner_id && k.status == KeyStatus::Active)
                .map(|((_, _), k)| k.clone()))
        }
        async fn key_insert_active(&mut self, row: KeyRow) -> Result<(), IdentityError> {
            if self.keys.contains_key(&(row.runner_id, row.key_version)) {
                return Err(key_conflict());
            }
            self.keys.insert((row.runner_id, row.key_version), row);
            Ok(())
        }
        async fn key_revoke(
            &mut self,
            runner_id: Uuid,
            version: u64,
            now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            if let Some(k) = self.keys.get_mut(&(runner_id, version)) {
                if k.status == KeyStatus::Revoked {
                    return Ok(false);
                }
                k.status = KeyStatus::Revoked;
                k.revoked_at = Some(now);
                return Ok(true);
            }
            Ok(false)
        }
        async fn challenge_insert(&mut self, row: ChallengeRow) -> Result<(), IdentityError> {
            if self.challenges.contains_key(&row.challenge_id) {
                return Err(key_conflict());
            }
            self.challenges.insert(row.challenge_id, row);
            Ok(())
        }
        async fn challenge_lock(
            &mut self,
            id: Uuid,
        ) -> Result<Option<ChallengeRow>, IdentityError> {
            Ok(self.challenges.get(&id).cloned())
        }
        async fn challenge_consume(
            &mut self,
            id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            match self.challenges.get_mut(&id) {
                Some(c) if c.consumed_at.is_none() => {
                    c.consumed_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
        async fn rotation_request_get(
            &mut self,
            id: Uuid,
        ) -> Result<Option<IdempotentRotationRow>, IdentityError> {
            Ok(self.rotations.get(&id).cloned())
        }
        async fn rotation_request_insert(
            &mut self,
            row: IdempotentRotationRow,
        ) -> Result<(), IdentityError> {
            if self.rotations.contains_key(&row.request_id) {
                return Err(key_conflict());
            }
            self.rotations.insert(row.request_id, row);
            Ok(())
        }
        async fn rotation_credential_lock_by_random_hash(
            &mut self,
            hash: [u8; 32],
        ) -> Result<Option<RotationCredentialRow>, IdentityError> {
            Ok(self
                .rotation_credential_by_hash
                .get(&hash)
                .and_then(|id| self.rotation_credentials.get(id))
                .cloned())
        }
        async fn rotation_credential_issue(
            &mut self,
            row: RotationCredentialRow,
            now: DateTime<Utc>,
        ) -> Result<u64, IdentityError> {
            let mut superseded = 0u64;
            for existing in self.rotation_credentials.values_mut() {
                if existing.request_id == row.request_id
                    && existing.consumed_at.is_none()
                    && existing.superseded_at.is_none()
                {
                    existing.superseded_at = Some(now);
                    superseded += 1;
                }
            }
            if self
                .rotation_credential_by_hash
                .contains_key(&row.random_code_hash)
            {
                return Err(key_conflict());
            }
            self.rotation_credential_by_hash
                .insert(row.random_code_hash, row.credential_id);
            self.rotation_credentials.insert(row.credential_id, row);
            Ok(superseded)
        }
        async fn rotation_credential_consume(
            &mut self,
            id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            match self.rotation_credentials.get_mut(&id) {
                Some(c) if c.consumed_at.is_none() && c.superseded_at.is_none() => {
                    c.consumed_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
        async fn sem_rotation_notice_get_open(
            &mut self,
        ) -> Result<Option<SemRotationNoticeRow>, IdentityError> {
            Ok(self
                .sem_notices
                .values()
                .find(|n| n.closed_at.is_none())
                .cloned())
        }
        async fn sem_rotation_notice_insert(
            &mut self,
            row: SemRotationNoticeRow,
        ) -> Result<(), IdentityError> {
            if self.sem_notices.contains_key(&row.notice_id) {
                return Err(key_conflict());
            }
            self.sem_notices.insert(row.notice_id, row);
            Ok(())
        }
        async fn sem_rotation_notice_get(
            &mut self,
            notice_id: Uuid,
        ) -> Result<Option<SemRotationNoticeRow>, IdentityError> {
            Ok(self.sem_notices.get(&notice_id).cloned())
        }
        async fn sem_rotation_notice_max_version(&mut self) -> Result<u64, IdentityError> {
            Ok(self
                .sem_notices
                .values()
                .map(|n| n.service_key_version)
                .max()
                .unwrap_or(0))
        }
        async fn sem_rotation_notice_close(
            &mut self,
            notice_id: Uuid,
            _operator: &str,
            _reason: Option<&str>,
            now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            match self.sem_notices.get_mut(&notice_id) {
                Some(n) if n.closed_at.is_none() => {
                    n.closed_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
        async fn sem_rotation_runner_notice_get_or_create(
            &mut self,
            notice_id: Uuid,
            runner_id: Uuid,
            computer_id: Uuid,
            nonce: [u8; 32],
            nonce_hash: [u8; 32],
            now: DateTime<Utc>,
        ) -> Result<SemRotationRunnerNoticeRow, IdentityError> {
            if let Some(existing) = self.sem_runner_notices.get(&(notice_id, runner_id)) {
                return Ok(existing.clone());
            }
            let row = SemRotationRunnerNoticeRow {
                notice_id,
                runner_id,
                computer_id,
                nonce,
                nonce_hash,
                issued_at: now,
                acked_at: None,
                ack_key_version: None,
            };
            self.sem_runner_notices
                .insert((notice_id, runner_id), row.clone());
            Ok(row)
        }
        async fn sem_rotation_runner_notice_ack(
            &mut self,
            notice_id: Uuid,
            runner_id: Uuid,
            ack_key_version: u64,
            now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            match self.sem_runner_notices.get_mut(&(notice_id, runner_id)) {
                Some(row) if row.acked_at.is_none() => {
                    row.acked_at = Some(now);
                    row.ack_key_version = Some(ack_key_version);
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
        async fn sem_rotation_runner_notice_get(
            &mut self,
            notice_id: Uuid,
            runner_id: Uuid,
        ) -> Result<Option<SemRotationRunnerNoticeRow>, IdentityError> {
            Ok(self
                .sem_runner_notices
                .get(&(notice_id, runner_id))
                .cloned())
        }
        async fn sem_rotation_runner_notice_list(
            &mut self,
            notice_id: Uuid,
        ) -> Result<Vec<RunnerRotationStatusRow>, IdentityError> {
            let mut rows: Vec<RunnerRotationStatusRow> = self
                .runners
                .values()
                .filter(|r| r.status == RunnerStatus::Active)
                .map(|r| RunnerRotationStatusRow {
                    computer_id: r.computer_id,
                    runner_id: r.runner_id,
                    notice: self
                        .sem_runner_notices
                        .get(&(notice_id, r.runner_id))
                        .cloned(),
                })
                .collect();
            rows.sort_by_key(|r| r.runner_id);
            Ok(rows)
        }
        async fn audit_insert(&mut self, row: AuditEventRow) -> Result<(), IdentityError> {
            self.audit.push(row);
            Ok(())
        }
        async fn accepted_executions_pending_release(&mut self) -> Result<u64, IdentityError> {
            Ok(self.accepted_executions)
        }
    }

    // 注意：MemTx 的 map_insert! 展开依赖 key_of 只对 EnrollmentRow 成立——
    // KeyRow/ChallengeRow 直接用 contains_key 判冲（上面已显式实现）。

    fn issue(tx: &mut MemTx, ports: &IdentityPorts) -> IssuedEnrollment {
        let out = futures_block(issue_enrollment(
            tx,
            ports,
            IssueEnrollmentCommand {
                display_name: "lab-1".into(),
                operator: "op-1".into(),
                ttl_seconds: None,
            },
        ));
        out.expect("issue")
    }

    // 极简 block-on（测试内避免 tokio 依赖）。
    fn futures_block<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = Box::pin(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => return v,
                std::task::Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    fn redeem_cmd(code: &str, computer_id: Uuid, pk: u8, request_id: Uuid) -> RedeemCommand {
        RedeemCommand {
            request_id,
            computer_id,
            enrollment_code: code.to_string(),
            public_key: vec![pk; 32],
            algorithm: "ed25519".into(),
            runner_metadata: serde_json::json!({ "runner_version": "0.1.0" }),
            transport: "test".into(),
        }
    }

    #[test]
    fn redeem_happy_path_and_idempotent_replay() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let issued = issue(&mut tx, &p);

        let cmd = redeem_cmd(&issued.code, issued.computer_id, 0xAA, Uuid::new_v4());
        let out = futures_block(redeem(&mut tx, &p, cmd.clone())).expect("redeem");
        assert_eq!(out.key_version, 1);
        assert!(!out.replay);
        assert_eq!(out.computer_id, issued.computer_id);

        // 同 request_id 同 payload → replay echo。
        let replay = futures_block(redeem(&mut tx, &p, cmd.clone())).expect("replay");
        assert!(replay.replay);
        assert_eq!(replay.runner_id, out.runner_id);

        // 同 request_id 不同 payload → 冲突。
        let mut other = cmd.clone();
        other.public_key = vec![0xBB; 32];
        assert_eq!(
            futures_block(redeem(&mut tx, &p, other)),
            Err(IdentityError::PayloadConflict)
        );
    }

    #[test]
    fn redeem_state_errors_are_distinct() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let issued = issue(&mut tx, &p);

        // computer_id 不匹配。
        assert_eq!(
            futures_block(redeem(
                &mut tx,
                &p,
                redeem_cmd(&issued.code, Uuid::new_v4(), 1, Uuid::new_v4())
            )),
            Err(IdentityError::CodeComputerMismatch)
        );
        // 畸形码。
        assert_eq!(
            futures_block(redeem(
                &mut tx,
                &p,
                redeem_cmd("zzz", issued.computer_id, 1, Uuid::new_v4())
            )),
            Err(IdentityError::CodeMalformed)
        );
        // 未知码（同形 UUID + 合法 b64）。
        let unknown_id = Uuid::new_v4();
        let unknown_code = format_enrollment_code(unknown_id, &[9u8; 32]);
        assert_eq!(
            futures_block(redeem(
                &mut tx,
                &p,
                redeem_cmd(
                    &unknown_code,
                    unknown_code.split('.').next().unwrap().parse().unwrap(),
                    1,
                    Uuid::new_v4()
                )
            )),
            Err(IdentityError::CodeUnknown)
        );
        // 错误算法 / 错误公钥长度。
        let mut bad_alg = redeem_cmd(&issued.code, issued.computer_id, 1, Uuid::new_v4());
        bad_alg.algorithm = "rsa".into();
        assert_eq!(
            futures_block(redeem(&mut tx, &p, bad_alg)),
            Err(IdentityError::AlgorithmUnsupported)
        );
        let mut bad_pk = redeem_cmd(&issued.code, issued.computer_id, 1, Uuid::new_v4());
        bad_pk.public_key = vec![1; 31];
        assert_eq!(
            futures_block(redeem(&mut tx, &p, bad_pk)),
            Err(IdentityError::PublicKeyInvalid)
        );
    }

    #[test]
    fn redeem_one_computer_one_runner_and_single_consumption() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let issued = issue(&mut tx, &p);

        let first = futures_block(redeem(
            &mut tx,
            &p,
            redeem_cmd(&issued.code, issued.computer_id, 1, Uuid::new_v4()),
        ))
        .expect("first");
        // 第二个 request_id 抢同一码：已消费。
        assert_eq!(
            futures_block(redeem(
                &mut tx,
                &p,
                redeem_cmd(&issued.code, issued.computer_id, 2, Uuid::new_v4())
            )),
            Err(IdentityError::CodeAlreadyConsumed)
        );
        // 同一 Computer 的第二个注册码（直接注入同机 enrollment）：一机一有效 Runner。
        let second_random = [5u8; 32];
        let second_code = format_enrollment_code(issued.computer_id, &second_random);
        let now = p.clock.now();
        futures_block(tx.enrollment_insert(EnrollmentRow {
            enrollment_code_id: p.ids.new_id(),
            computer_id: issued.computer_id,
            random_code_hash: test_hash(&second_random),
            created_by: "op".into(),
            created_at: now,
            expires_at: now + chrono::Duration::seconds(600),
            consumed_at: None,
            revoked_at: None,
        }))
        .expect("seed second enrollment");
        assert_eq!(
            futures_block(redeem(
                &mut tx,
                &p,
                redeem_cmd(&second_code, issued.computer_id, 3, Uuid::new_v4())
            )),
            Err(IdentityError::ComputerOccupied)
        );
        assert_eq!(tx.runners.len(), 1);
        assert_eq!(
            tx.keys
                .values()
                .filter(|k| k.status == KeyStatus::Active)
                .count(),
            1
        );
        let _ = first;
    }

    #[test]
    fn revoked_enrollment_cannot_redeem() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let issued = issue(&mut tx, &p);
        futures_block(revoke_enrollment(
            &mut tx,
            &p,
            RevokeEnrollmentCommand {
                enrollment_code_id: issued.enrollment_code_id,
                operator: "op".into(),
                reason: Some("lost".into()),
            },
        ))
        .expect("revoke");
        assert_eq!(
            futures_block(redeem(
                &mut tx,
                &p,
                redeem_cmd(&issued.code, issued.computer_id, 1, Uuid::new_v4())
            )),
            Err(IdentityError::CodeRevoked)
        );
    }

    /// 为 challenge/rotation 测试手搭一个已注册 Runner（绕过 redeem 的随机码）。
    fn seed_runner(tx: &mut MemTx, p: &IdentityPorts, computer_id: Uuid, pk: u8) -> Uuid {
        let now = p.clock.now();
        let runner_id = p.ids.new_id();
        futures_block(tx.computer_insert(ComputerRow {
            computer_id,
            status: ComputerStatus::Active,
            display_name: "c".into(),
            created_at: now,
            retired_at: None,
        }))
        .unwrap();
        futures_block(tx.runner_insert(RunnerRow {
            runner_id,
            computer_id,
            status: RunnerStatus::Active,
            current_key_version: 1,
            created_at: now,
            last_authenticated_at: None,
            metadata: serde_json::json!({}),
        }))
        .unwrap();
        futures_block(tx.key_insert_active(KeyRow {
            runner_id,
            key_version: 1,
            algorithm: "ed25519".into(),
            public_key: [pk; 32],
            status: KeyStatus::Active,
            created_at: now,
            activated_at: now,
            revoked_at: None,
        }))
        .unwrap();
        runner_id
    }

    fn challenge_of(issued: &AuthChallengeResult) -> ChallengeEnvelope {
        issued.envelope.clone()
    }

    fn sign_auth(envelope: &ChallengeEnvelope, authority: &str, pk: u8) -> Vec<u8> {
        let mut message =
            sem_protocol::auth_signed_bytes(envelope, authority, None).expect("bytes");
        // 与 TestVerifier 对齐：input = transcript || 32B 公钥。
        message.extend_from_slice(&[pk; 32]);
        let expected = test_hash(&message);
        let sig32 = test_hash(&expected);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&sig32);
        sig[32..].copy_from_slice(&sig32);
        sig.to_vec()
    }

    fn sign_rotation(
        envelope: &ChallengeEnvelope,
        authority: &str,
        rotation: &RotationTranscriptFields,
        pk: u8,
    ) -> Vec<u8> {
        let mut message =
            sem_protocol::auth_signed_bytes(envelope, authority, Some(rotation)).expect("bytes");
        message.extend_from_slice(&[pk; 32]);
        let expected = test_hash(&message);
        let sig32 = test_hash(&expected);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&sig32);
        sig[32..].copy_from_slice(&sig32);
        sig.to_vec()
    }

    /// 完整的换钥凭证签发辅助：challenge(key_rotation) → 旧钥签名请求 → 凭证。
    fn issue_credential(
        tx: &mut MemTx,
        p: &IdentityPorts,
        computer_id: Uuid,
        request_id: Uuid,
        new_pk: u8,
        new_version: u64,
        authority: &str,
    ) -> RotationCredentialIssued {
        let ch = futures_block(issue_challenge(
            tx,
            p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::KeyRotation,
                authority: authority.into(),
            },
        ))
        .expect("rot challenge");
        let envelope = ch.envelope.clone();
        let rotation = RotationTranscriptFields {
            request_id,
            new_public_key: STANDARD.encode([new_pk; 32]),
            new_key_version: new_version,
        };
        futures_block(issue_rotation_credential(
            tx,
            p,
            IssueRotationCredentialCommand {
                request_id,
                computer_id,
                challenge_id: envelope.challenge_id,
                nonce: envelope.nonce.clone(),
                runner_id: envelope.runner_id,
                current_key_version: envelope.key_version,
                new_public_key: vec![new_pk; 32],
                new_key_version: new_version,
                signature: sign_rotation(&envelope, authority, &rotation, 0x11),
                authority: authority.into(),
            },
        ))
        .expect("issue rotation credential")
    }

    #[test]
    fn authenticate_then_nonce_replay_fails() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        seed_runner(&mut tx, &p, computer_id, 0x11);
        let authority = "sem:8080";

        let issued = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::Authenticate,
                authority: authority.into(),
            },
        ))
        .expect("challenge");
        let envelope = challenge_of(&issued);
        let verify = VerifyCommand {
            challenge_id: envelope.challenge_id,
            nonce: envelope.nonce.clone(),
            signature: sign_auth(&envelope, authority, 0x11),
            authority: authority.into(),
        };
        let out =
            futures_block(verify_authentication(&mut tx, &p, verify.clone())).expect("verify");
        assert_eq!(out.key_version, 1);

        // nonce 已消费：重放拒绝。
        assert_eq!(
            futures_block(verify_authentication(&mut tx, &p, verify)),
            Err(IdentityError::ChallengeAlreadyUsed)
        );
    }

    #[test]
    fn authenticate_rejects_wrong_key_nonce_and_purpose() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        seed_runner(&mut tx, &p, computer_id, 0x11);
        let authority = "sem:8080";

        let issued = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::Authenticate,
                authority: authority.into(),
            },
        ))
        .expect("challenge");
        let envelope = challenge_of(&issued);

        // 错误私钥（不同 pk 的签名）。
        let wrong = VerifyCommand {
            challenge_id: envelope.challenge_id,
            nonce: envelope.nonce.clone(),
            signature: sign_auth(&envelope, authority, 0x22),
            authority: authority.into(),
        };
        assert_eq!(
            futures_block(verify_authentication(&mut tx, &p, wrong)),
            Err(IdentityError::SignatureInvalid)
        );
        // 错误 authority（transcript 被改）。
        let wrong_authority = VerifyCommand {
            challenge_id: envelope.challenge_id,
            nonce: envelope.nonce.clone(),
            signature: sign_auth(&envelope, "elsewhere", 0x11),
            authority: authority.into(),
        };
        assert_eq!(
            futures_block(verify_authentication(&mut tx, &p, wrong_authority)),
            Err(IdentityError::SignatureInvalid)
        );
        // 错误 nonce 回显。
        let wrong_nonce = VerifyCommand {
            challenge_id: envelope.challenge_id,
            nonce: URL_SAFE_NO_PAD.encode([7u8; 32]),
            signature: sign_auth(&envelope, authority, 0x11),
            authority: authority.into(),
        };
        assert_eq!(
            futures_block(verify_authentication(&mut tx, &p, wrong_nonce)),
            Err(IdentityError::NonceMismatch)
        );
        // purpose 不匹配（rotation challenge 不能用于认证）。
        let rot = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::KeyRotation,
                authority: authority.into(),
            },
        ))
        .expect("rot challenge");
        let rot_verify = VerifyCommand {
            challenge_id: rot.envelope.challenge_id,
            nonce: rot.envelope.nonce.clone(),
            signature: sign_auth(&rot.envelope, authority, 0x11),
            authority: authority.into(),
        };
        assert_eq!(
            futures_block(verify_authentication(&mut tx, &p, rot_verify)),
            Err(IdentityError::ChallengePurposeMismatch)
        );
    }

    #[test]
    fn rotation_happy_path_old_key_dies_new_key_auths() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        let runner_id = seed_runner(&mut tx, &p, computer_id, 0x11);
        let authority = "sem:8080";

        // 第一步：旧钥签名申请 → 一次性换钥凭证。
        let request_id = Uuid::new_v4();
        let issued = issue_credential(&mut tx, &p, computer_id, request_id, 0x33, 2, authority);
        assert!(!issued.superseded);
        assert_eq!(issued.runner_id, runner_id);

        // 第二步：凭证 + 新 challenge 完成切换（原子换钥）。
        let rot_ch = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::KeyRotation,
                authority: authority.into(),
            },
        ))
        .expect("rot challenge");
        let envelope = rot_ch.envelope.clone();
        let rotation = RotationTranscriptFields {
            request_id,
            new_public_key: STANDARD.encode([0x33u8; 32]),
            new_key_version: 2,
        };
        let cmd = RotateCommand {
            request_id,
            computer_id,
            challenge_id: envelope.challenge_id,
            nonce: envelope.nonce.clone(),
            new_public_key: vec![0x33; 32],
            new_key_version: 2,
            signature: sign_rotation(&envelope, authority, &rotation, 0x11),
            authority: authority.into(),
            rotation_credential: issued.rotation_credential,
        };
        let out = futures_block(rotate_key(&mut tx, &p, cmd.clone())).expect("rotate");
        assert_eq!(out.new_key_version, 2);
        assert!(!out.replay);

        // 旧 key revoked、新 key active、版本单调；RunnerId/ComputerId 不变。
        let runner = tx.runners.get(&runner_id).unwrap();
        assert_eq!(runner.current_key_version, 2);
        assert!(tx.keys.get(&(runner_id, 1)).unwrap().status == KeyStatus::Revoked);
        assert!(tx.keys.get(&(runner_id, 2)).unwrap().status == KeyStatus::Active);

        // 同 request_id 重试 → replay（凭证已消费不影响幂等回执）。
        let replay = futures_block(rotate_key(&mut tx, &p, cmd)).expect("replay");
        assert!(replay.replay);
        assert_eq!(replay.new_key_version, 2);

        // 新 challenge 只对 version 2 有效：旧版本 challenge 已不可用，
        // 新 challenge 发放到 version=2，用旧私钥（pk=0x11）签名 → 拒绝。
        let ch2 = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::Authenticate,
                authority: authority.into(),
            },
        ))
        .expect("challenge v2");
        assert_eq!(ch2.envelope.key_version, 2);
        let old_key_verify = VerifyCommand {
            challenge_id: ch2.envelope.challenge_id,
            nonce: ch2.envelope.nonce.clone(),
            signature: sign_auth(&ch2.envelope, authority, 0x11),
            authority: authority.into(),
        };
        assert_eq!(
            futures_block(verify_authentication(&mut tx, &p, old_key_verify)),
            Err(IdentityError::SignatureInvalid)
        );
    }

    #[test]
    fn rotation_rejects_stale_version_and_bad_signature() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        seed_runner(&mut tx, &p, computer_id, 0x11);
        let authority = "sem:8080";

        // new_key_version 跳号 → 申请阶段即拒绝（expects_successor）。
        let request_id = Uuid::new_v4();
        let ch = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::KeyRotation,
                authority: authority.into(),
            },
        ))
        .expect("rot challenge");
        let envelope = ch.envelope.clone();
        let rotation = RotationTranscriptFields {
            request_id,
            new_public_key: STANDARD.encode([0x33u8; 32]),
            new_key_version: 3,
        };
        assert_eq!(
            futures_block(issue_rotation_credential(
                &mut tx,
                &p,
                IssueRotationCredentialCommand {
                    request_id,
                    computer_id,
                    challenge_id: envelope.challenge_id,
                    nonce: envelope.nonce.clone(),
                    runner_id: envelope.runner_id,
                    current_key_version: envelope.key_version,
                    new_public_key: vec![0x33; 32],
                    new_key_version: 3,
                    signature: sign_rotation(&envelope, authority, &rotation, 0x11),
                    authority: authority.into(),
                },
            )),
            Err(IdentityError::StaleKeyVersion {
                expected: 2,
                got: 3
            })
        );

        // 合法凭证 + 正常版本号但错误签名 → 拒绝（challenge/凭证未消费）。
        let issued = issue_credential(&mut tx, &p, computer_id, Uuid::new_v4(), 0x33, 2, authority);
        let rot_ch = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::KeyRotation,
                authority: authority.into(),
            },
        ))
        .expect("rot challenge");
        let env2 = rot_ch.envelope.clone();
        let cmd = RotateCommand {
            request_id: issued.request_id,
            computer_id,
            challenge_id: env2.challenge_id,
            nonce: env2.nonce.clone(),
            new_public_key: vec![0x33; 32],
            new_key_version: 2,
            signature: vec![0; 64],
            authority: authority.into(),
            rotation_credential: issued.rotation_credential,
        };
        assert_eq!(
            futures_block(rotate_key(&mut tx, &p, cmd)),
            Err(IdentityError::SignatureInvalid)
        );
    }

    #[test]
    fn concurrent_rotation_from_same_version_is_serialized() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        seed_runner(&mut tx, &p, computer_id, 0x11);
        let authority = "sem:8080";

        // 两份凭证都基于 version 1；第一个轮换成功后第二个必须 stale。
        let issued1 =
            issue_credential(&mut tx, &p, computer_id, Uuid::new_v4(), 0x33, 2, authority);
        let issued2 =
            issue_credential(&mut tx, &p, computer_id, Uuid::new_v4(), 0x44, 2, authority);
        let ch1 = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::KeyRotation,
                authority: authority.into(),
            },
        ))
        .unwrap();
        let ch2 = futures_block(issue_challenge(
            &mut tx,
            &p,
            ChallengeCommand {
                computer_id,
                purpose: ChallengePurpose::KeyRotation,
                authority: authority.into(),
            },
        ))
        .unwrap();
        assert_eq!(ch1.envelope.key_version, 1);
        assert_eq!(ch2.envelope.key_version, 1);

        let r1 = RotationTranscriptFields {
            request_id: issued1.request_id,
            new_public_key: STANDARD.encode([0x33u8; 32]),
            new_key_version: 2,
        };
        let cmd1 = RotateCommand {
            request_id: issued1.request_id,
            computer_id,
            challenge_id: ch1.envelope.challenge_id,
            nonce: ch1.envelope.nonce.clone(),
            new_public_key: vec![0x33; 32],
            new_key_version: 2,
            signature: sign_rotation(&ch1.envelope, authority, &r1, 0x11),
            authority: authority.into(),
            rotation_credential: issued1.rotation_credential,
        };
        futures_block(rotate_key(&mut tx, &p, cmd1)).expect("first rotation");

        // 第二个（同一旧版本 1 的凭证）→ stale（并发轮换分叉被拒）。
        let r2 = RotationTranscriptFields {
            request_id: issued2.request_id,
            new_public_key: STANDARD.encode([0x44u8; 32]),
            new_key_version: 2,
        };
        let cmd2 = RotateCommand {
            request_id: issued2.request_id,
            computer_id,
            challenge_id: ch2.envelope.challenge_id,
            nonce: ch2.envelope.nonce.clone(),
            new_public_key: vec![0x44; 32],
            new_key_version: 2,
            signature: sign_rotation(&ch2.envelope, authority, &r2, 0x11),
            authority: authority.into(),
            rotation_credential: issued2.rotation_credential,
        };
        assert!(matches!(
            futures_block(rotate_key(&mut tx, &p, cmd2)),
            Err(IdentityError::StaleKeyVersion { .. })
        ));
    }

    #[test]
    fn recovery_preserves_computer_and_advances_version_with_audit() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        let runner_id = seed_runner(&mut tx, &p, computer_id, 0x11);

        let out = futures_block(recover_key(
            &mut tx,
            &p,
            RecoverKeyCommand {
                computer_id,
                new_public_key: vec![0x55; 32],
                operator: "admin-1".into(),
                reason: "private key lost".into(),
                process_isolation_evidence_ref: "incident/INC-104/host-isolation".into(),
                execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation"
                    .into(),
            },
        ))
        .expect("recover");
        assert_eq!(out.computer_id, computer_id, "ComputerId 不变");
        assert_eq!(out.runner_id, runner_id);
        assert_eq!(out.new_key_version, 2);
        assert!(tx.keys.get(&(runner_id, 1)).unwrap().status == KeyStatus::Revoked);
        assert!(tx.keys.get(&(runner_id, 2)).unwrap().status == KeyStatus::Active);
        assert!(
            tx.audit
                .iter()
                .any(|a| a.action == audit_actions::RUNNER_KEY_RECOVERED
                    && a.operator.as_deref() == Some("admin-1")),
            "恢复必须带审计"
        );

        // 空原因拒绝。
        assert!(futures_block(recover_key(
            &mut tx,
            &p,
            RecoverKeyCommand {
                computer_id,
                new_public_key: vec![0x66; 32],
                operator: "admin-1".into(),
                reason: "  ".into(),
                process_isolation_evidence_ref: "incident/INC-104/host-isolation".into(),
                execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation"
                    .into(),
            },
        ))
        .is_err());

        // 证据引用缺失时必须 fail-closed。注意：这里只校验"引用非空"，
        // 是审批留痕的完整性检查——SEM 不验证引用内容，非空也不代表隔离成立。
        let missing_evidence = RecoverKeyCommand {
            computer_id,
            new_public_key: vec![0x66; 32],
            operator: "admin-1".into(),
            reason: "lost key".into(),
            process_isolation_evidence_ref: "  ".into(),
            execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation".into(),
        };
        assert!(futures_block(recover_key(&mut tx, &p, missing_evidence)).is_err());
    }

    #[test]
    fn recovery_fails_closed_while_runner_recently_authenticated() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        let runner_id = seed_runner(&mut tx, &p, computer_id, 0x11);
        tx.runners
            .get_mut(&runner_id)
            .unwrap()
            .last_authenticated_at = Some(now - chrono::TimeDelta::seconds(60));

        let err = futures_block(recover_key(
            &mut tx,
            &p,
            RecoverKeyCommand {
                computer_id,
                new_public_key: vec![0x55; 32],
                operator: "admin-1".into(),
                reason: "private key lost".into(),
                process_isolation_evidence_ref: "incident/INC-104/host-isolation".into(),
                execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation"
                    .into(),
            },
        ))
        .expect_err("静默窗口内必须 fail-closed");
        assert!(
            matches!(
                err,
                IdentityError::RecoveryRunnerRecentlyActive { quiesce_secs, .. }
                    if quiesce_secs == RECOVERY_QUIESCE_SECONDS
            ),
            "必须是静默窗口拒绝：{err}"
        );
        // 拒绝路径不得有任何密钥状态变化。
        assert!(tx.keys.get(&(runner_id, 1)).unwrap().status == KeyStatus::Active);
        assert!(!tx.keys.contains_key(&(runner_id, 2)));
        assert!(
            !tx.audit
                .iter()
                .any(|a| a.action == audit_actions::RUNNER_KEY_RECOVERED),
            "被拒绝的恢复不得写审计成功事件"
        );
    }

    #[test]
    fn recovery_proceeds_after_quiesce_window() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        let runner_id = seed_runner(&mut tx, &p, computer_id, 0x11);
        tx.runners
            .get_mut(&runner_id)
            .unwrap()
            .last_authenticated_at =
            Some(now - chrono::TimeDelta::seconds(RECOVERY_QUIESCE_SECONDS + 60));

        let out = futures_block(recover_key(
            &mut tx,
            &p,
            RecoverKeyCommand {
                computer_id,
                new_public_key: vec![0x55; 32],
                operator: "admin-1".into(),
                reason: "private key lost".into(),
                process_isolation_evidence_ref: "incident/INC-104/host-isolation".into(),
                execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation"
                    .into(),
            },
        ))
        .expect("静默窗口外恢复必须成功");
        assert_eq!(out.new_key_version, 2);
    }

    #[test]
    fn recovery_audit_separates_sem_observed_from_operator_evidence() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        let runner_id = seed_runner(&mut tx, &p, computer_id, 0x11);
        tx.runners
            .get_mut(&runner_id)
            .unwrap()
            .last_authenticated_at =
            Some(now - chrono::TimeDelta::seconds(RECOVERY_QUIESCE_SECONDS + 120));
        tx.accepted_executions = 3;

        futures_block(recover_key(
            &mut tx,
            &p,
            RecoverKeyCommand {
                computer_id,
                new_public_key: vec![0x55; 32],
                operator: "admin-1".into(),
                reason: "private key lost".into(),
                process_isolation_evidence_ref: "incident/INC-104/host-isolation".into(),
                execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation"
                    .into(),
            },
        ))
        .expect("recover");

        let detail = &tx
            .audit
            .iter()
            .find(|a| a.action == audit_actions::RUNNER_KEY_RECOVERED)
            .expect("恢复必须带审计")
            .detail;
        // SEM 自身观测的事实。
        assert_eq!(
            detail["sem_observed"]["accepted_executions_pending_release"],
            serde_json::json!(3),
            "账本快照必须来自 SEM 自身观测"
        );
        assert_eq!(
            detail["sem_observed"]["operator_evidence_independently_verified"],
            serde_json::json!(false),
            "SEM 无法独立验证外部证据，必须如实标注"
        );
        assert!(detail["sem_observed"]["last_authenticated_at"].is_string());
        // 静默窗口只是活跃度观测，不是隔离证明：审计必须如实标注。
        assert_eq!(
            detail["sem_observed"]["process_isolation_established"],
            serde_json::json!(false),
            "身份恢复不建立进程隔离"
        );
        assert_eq!(
            detail["sem_observed"]["quiesce_observation"],
            serde_json::json!("no_successful_authentication_within_window")
        );
        assert_eq!(
            detail["sem_observed"]["accepted_executions_scope"],
            serde_json::json!("database_wide_unscoped"),
            "V1 无 execution↔runner 绑定，账本快照是全库范围"
        );
        assert_eq!(
            detail["sem_observed"]["runner_execution_binding_available"],
            serde_json::json!(false)
        );
        // 操作员证据单独归档，与 SEM 观测分离，并显式标注为未验证。
        assert_eq!(
            detail["operator_evidence"]["process_isolation_evidence_ref"],
            serde_json::json!("incident/INC-104/host-isolation")
        );
        assert_eq!(
            detail["operator_evidence"]["execution_ledger_reconciliation_ref"],
            serde_json::json!("incident/INC-104/ledger-reconciliation")
        );
        assert_eq!(
            detail["operator_evidence"]["verification"],
            serde_json::json!("unverified_operator_reference"),
            "操作员字符串不是独立验证证据"
        );
        // 身份恢复 ≠ 执行恢复：不释放执行槽位。
        assert_eq!(
            detail["recovery_scope"]["execution_slots_released"],
            serde_json::json!(0)
        );
        assert_eq!(
            detail["recovery_scope"]["execution_state_changed"],
            serde_json::json!(false)
        );
        // 恢复绝不释放执行槽位。
        assert_eq!(tx.accepted_executions, 3);
    }

    #[test]
    fn recovery_audit_marks_never_authenticated_runner() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        let runner_id = seed_runner(&mut tx, &p, computer_id, 0x11);
        assert!(
            tx.runners[&runner_id].last_authenticated_at.is_none(),
            "从未认证的 runner 无静默窗口可等待"
        );

        futures_block(recover_key(
            &mut tx,
            &p,
            RecoverKeyCommand {
                computer_id,
                new_public_key: vec![0x55; 32],
                operator: "admin-1".into(),
                reason: "private key lost".into(),
                process_isolation_evidence_ref: "incident/INC-105/first-use-loss".into(),
                execution_ledger_reconciliation_ref: "incident/INC-105/ledger".into(),
            },
        ))
        .expect("recover");

        let detail = &tx
            .audit
            .iter()
            .find(|a| a.action == audit_actions::RUNNER_KEY_RECOVERED)
            .expect("恢复必须带审计")
            .detail;
        assert_eq!(
            detail["sem_observed"]["last_authenticated_at"],
            serde_json::Value::Null
        );
        assert_eq!(
            detail["sem_observed"]["quiesce_observation"],
            serde_json::json!("never_authenticated")
        );
        assert_eq!(
            detail["sem_observed"]["process_isolation_established"],
            serde_json::json!(false),
            "从未认证同样不是隔离证明"
        );
    }

    #[test]
    fn challenge_purpose_wire_roundtrip() {
        let wire = serde_json::to_string(&sem_protocol::ChallengePurpose::KeyRotation).unwrap();
        assert_eq!(wire, "\"key_rotation\"");
        let wire2 = serde_json::to_string(&sem_protocol::ChallengePurpose::Authenticate).unwrap();
        assert_eq!(wire2, "\"authenticate\"");
    }
}
