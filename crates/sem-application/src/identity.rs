//! Identity use cases：注册码签发/撤销/兑换、Runner 生命周期、challenge 认证与在线轮换。
//!
//! 事务边界由 adapter 持有（`&mut dyn IdentityTx`）；本模块只做裁决与编排，
//! 所有状态竞争错误都是确定性的（见 [`sem_domain::IdentityError`]）。

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use sem_domain::{
    challenge_usable, clamp_enrollment_ttl, enrollment_redeemable, ChallengePurpose,
    ComputerStatus, EnrollmentFact, IdentityError, KeyStatus, KeyVersion, RunnerStatus,
    RUNNER_ACTIVITY_OBSERVATION_SECONDS,
};
use sem_protocol::canonical::canonical_json;
use sem_protocol::{
    format_enrollment_code, parse_enrollment_code, AuthChallengeResult, AuthVerifyResult,
    ChallengeEnvelope, IdentityAssertion, RotationTranscriptFields, ServiceSignature,
    ALGORITHM_ED25519, ASSERTION_AUDIENCE, ASSERTION_TTL_SECONDS, CHALLENGE_TTL_SECONDS,
    RUNNER_METADATA_MAX_BYTES,
};
use uuid::Uuid;

use crate::identity_ports::{
    audit_actions, AuditEventRow, ChallengeRow, ComputerRow, EnrollmentRow, IdGenerator,
    IdempotentRedeemRow, IdempotentRotationRow, IdentityPorts, IdentityTx, KeyRow, RunnerRow,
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

/// 撤销回执（ops 写面响应体来源；与审计事件同一事务产生）。
#[derive(Debug, Clone)]
pub struct EnrollmentRevocation {
    pub enrollment_code_id: Uuid,
    pub computer_id: Uuid,
    pub revoked_at: DateTime<Utc>,
}

/// 为既有 Computer 追加注册码（ops 写面 D-15 §4.1；CLI 无此路径——
/// `issue_enrollment` 总是新建 Computer 行）。资格：Computer 存在且 Active，
/// 且无 Active Runner（从未注册或旧 Runner 已撤销，即 B-same 态）；有活跃
/// Runner 时拒绝（`ComputerOccupied`），先显式撤销 Runner 再签发。
/// 未消费的历史码不受影响（不过期即仍可兑换）；并发签发允许共存。
#[derive(Debug, Clone)]
pub struct IssueEnrollmentForComputerCommand {
    pub computer_id: Uuid,
    pub operator: String,
    pub ttl_seconds: Option<i64>,
}

/// 数据通道会话管理撤销（草案 §6.2：admin `revoke-session`；R2-OD-02）。
#[derive(Debug, Clone)]
pub struct RevokeDataSessionCommand {
    pub session_id: Uuid,
    pub operator: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RevokeDataSessionOutcome {
    pub session_id: Uuid,
    pub runner_id: Uuid,
    /// true = 之前已撤销（幂等重放），本次无状态变化。
    pub already_revoked: bool,
    pub revoked_at: DateTime<Utc>,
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
}

#[derive(Debug, Clone, PartialEq)]
pub struct RotateOutcome {
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub new_key_version: u64,
    pub rotated_at: DateTime<Utc>,
    pub replay: bool,
}

#[derive(Debug, Clone)]
pub struct RevokeRunnerCommand {
    pub computer_id: Uuid,
    pub expected_runner_id: Uuid,
    pub operator: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RevokeRunnerOutcome {
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub revocation_event_id: Uuid,
    pub invalidated_enrollment_codes: u64,
    pub replay: bool,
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
) -> Result<EnrollmentRevocation, IdentityError> {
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
    Ok(EnrollmentRevocation {
        enrollment_code_id: cmd.enrollment_code_id,
        computer_id: row.computer_id,
        revoked_at: now,
    })
}

/// 为既有 Computer 追加注册码（见 [`IssueEnrollmentForComputerCommand`]）。
/// 审计只追加 `enrollment.issued`（Computer 行已存在，不再写 `computer.created`）。
pub async fn issue_enrollment_for_computer(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: IssueEnrollmentForComputerCommand,
) -> Result<IssuedEnrollment, IdentityError> {
    let now = ports.db_now();
    let ttl = clamp_enrollment_ttl(cmd.ttl_seconds)?;
    let computer = tx
        .computer_get(cmd.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }
    if tx
        .runner_lock_active_by_computer(cmd.computer_id)
        .await?
        .is_some()
    {
        return Err(IdentityError::ComputerOccupied);
    }
    let random = ports.random.random_32();
    let hash = ports.hasher.hash(&random);
    let enrollment_code_id = ports.ids.new_id();
    let expires_at = now + chrono::Duration::seconds(ttl);
    tx.enrollment_insert(EnrollmentRow {
        enrollment_code_id,
        computer_id: cmd.computer_id,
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
        audit_actions::ENROLLMENT_ISSUED,
        Some(cmd.computer_id),
        None,
        Some(enrollment_code_id),
        None,
        Some(&cmd.operator),
        serde_json::json!({ "expires_at": expires_at, "mode": "existing_computer" }),
    ))
    .await?;
    let code = format_enrollment_code(cmd.computer_id, &random);
    Ok(IssuedEnrollment {
        computer_id: cmd.computer_id,
        enrollment_code_id,
        code,
        expires_at,
    })
}

/// admin 撤销一条数据通道会话（R2-OD-02）。幂等：对已撤销会话返回
/// `already_revoked = true` 且不重复写审计。撤销即失效由数据通道会话
/// 中间件执行（`revoked_at` 检查，fail-closed）。
pub async fn revoke_data_session(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: RevokeDataSessionCommand,
) -> Result<RevokeDataSessionOutcome, IdentityError> {
    let now = ports.db_now();
    let row = tx
        .data_session_lock(cmd.session_id)
        .await?
        .ok_or(IdentityError::DataSessionUnknown)?;
    let (already_revoked, revoked_at) = match row.revoked_at {
        Some(at) => (true, at),
        None => {
            tx.data_session_set_revoked(cmd.session_id, now).await?;
            (false, now)
        }
    };
    if !already_revoked {
        tx.audit_insert(audit(
            ports.ids.as_ref(),
            now,
            audit_actions::DATA_SESSION_REVOKED,
            None,
            Some(row.runner_id),
            None,
            None,
            Some(&cmd.operator),
            serde_json::json!({ "session_id": cmd.session_id, "reason": cmd.reason }),
        ))
        .await?;
    }
    Ok(RevokeDataSessionOutcome {
        session_id: cmd.session_id,
        runner_id: row.runner_id,
        already_revoked,
        revoked_at,
    })
}

// Revoke exactly one Runner generation and invalidate all outstanding codes.
// The caller owns the transaction; any error must roll back every mutation.
pub async fn revoke_runner(
    tx: &mut dyn IdentityTx,
    ports: &IdentityPorts,
    cmd: RevokeRunnerCommand,
) -> Result<RevokeRunnerOutcome, IdentityError> {
    let now = ports.db_now();
    if cmd.reason.trim().is_empty() {
        return Err(IdentityError::StoreConflict("reason required".into()));
    }
    if cmd.operator.trim().is_empty() {
        return Err(IdentityError::StoreConflict("operator required".into()));
    }

    // Computer is the serialization anchor. NO KEY UPDATE remains compatible
    // with the FK KEY SHARE acquired by redeem's Runner insert.
    let computer = tx
        .computer_lock_for_revoke(cmd.computer_id)
        .await?
        .ok_or(IdentityError::ComputerUnknown)?;
    if computer.status != ComputerStatus::Active {
        return Err(IdentityError::ComputerRetired);
    }

    // Generation-scoped replay MUST precede every write, including code invalidation.
    if let Some(receipt) = tx
        .audit_find_runner_revoked(cmd.computer_id, cmd.expected_runner_id)
        .await?
    {
        let count = receipt.detail["invalidated_enrollment_codes"]["count"]
            .as_u64()
            .ok_or_else(|| IdentityError::StoreFailure("invalid revoke receipt count".into()))?;
        return Ok(RevokeRunnerOutcome {
            computer_id: cmd.computer_id,
            runner_id: cmd.expected_runner_id,
            revocation_event_id: receipt.event_id,
            invalidated_enrollment_codes: count,
            replay: true,
        });
    }

    // Redeem locks the code first, then inserts Runner. Keep this before Runner lock.
    let outstanding = tx
        .enrollment_lock_outstanding_for_computer(cmd.computer_id)
        .await?;
    let mut invalidated = Vec::new();
    for code in outstanding {
        if tx
            .enrollment_revoke(
                code.enrollment_code_id,
                &cmd.operator,
                Some(&cmd.reason),
                now,
            )
            .await?
        {
            invalidated.push(code.enrollment_code_id);
        }
    }
    invalidated.sort_unstable();

    let runner = tx
        .runner_lock_active_by_computer(cmd.computer_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if runner.runner_id != cmd.expected_runner_id {
        return Err(IdentityError::RunnerIdMismatch);
    }

    let current_key = tx
        .key_get_active(runner.runner_id)
        .await?
        .ok_or(IdentityError::RunnerUnknown)?;
    if current_key.key_version != runner.current_key_version {
        return Err(IdentityError::StoreConflict(
            "active key version does not match runner.current_key_version".into(),
        ));
    }
    if !tx
        .key_revoke(runner.runner_id, current_key.key_version, now)
        .await?
    {
        return Err(IdentityError::StoreConflict(
            "expected exactly one active runner key to revoke".into(),
        ));
    }
    if !tx.runner_revoke(runner.runner_id, now).await? {
        return Err(IdentityError::StoreConflict(
            "expected exactly one active runner generation to revoke".into(),
        ));
    }

    let quiesce_observation = match runner.last_authenticated_at {
        None => "never_authenticated",
        Some(last) if (now - last).num_seconds() < RUNNER_ACTIVITY_OBSERVATION_SECONDS => {
            "recently_authenticated"
        }
        Some(_) => "no_successful_authentication_within_window",
    };
    let parent = audit(
        ports.ids.as_ref(),
        now,
        audit_actions::RUNNER_REVOKED,
        Some(cmd.computer_id),
        Some(runner.runner_id),
        None,
        Some(current_key.key_version),
        Some(&cmd.operator),
        serde_json::json!({
            "reason": cmd.reason,
            "revoked_key_version": current_key.key_version,
            "invalidated_enrollment_codes": {
                "count": invalidated.len(),
                "audit_events": "one enrollment.revoked event per code actually revoked in this transaction"
            },
            "sem_observed": {
                "last_authenticated_at": runner.last_authenticated_at,
                "quiesce_observation": quiesce_observation,
                "expected_runner_id_supplied": true
            },
            "revoke_scope": {
                "kind": "identity_runner_revocation_only",
                "execution_slots_released": 0,
                "execution_state_changed": false,
                "process_stop_claimed": false
            }
        }),
    );
    let parent_event_id = parent.event_id;
    tx.audit_insert(parent).await?;

    for enrollment_code_id in &invalidated {
        tx.audit_insert(audit(
            ports.ids.as_ref(),
            now,
            audit_actions::ENROLLMENT_REVOKED,
            Some(cmd.computer_id),
            None,
            Some(*enrollment_code_id),
            None,
            Some(&cmd.operator),
            serde_json::json!({
                "reason": "runner_revocation",
                "triggering_runner_id": runner.runner_id.to_string(),
                "triggering_runner_revocation_event_id": parent_event_id.to_string(),
                "operator_reason": cmd.reason
            }),
        ))
        .await?;
    }

    Ok(RevokeRunnerOutcome {
        computer_id: cmd.computer_id,
        runner_id: runner.runner_id,
        revocation_event_id: parent_event_id,
        invalidated_enrollment_codes: invalidated.len() as u64,
        replay: false,
    })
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
            ChallengePurpose::DataSession => sem_protocol::ChallengePurpose::DataSession,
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
            ChallengePurpose::DataSession => sem_protocol::ChallengePurpose::DataSession,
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

    // 提交前原子消费 challenge（并发重放 fail-closed）。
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
// 应用层单测：内存 tx + 决定性假密码学
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_ports::{
        Clock, CodeHasher, DataSessionAdminRow, IdGenerator, IdentityTx, RandomSource,
        RunnerKeyVerifier, ServiceKeySigner,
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

    struct TestRandom(u8);
    impl RandomSource for TestRandom {
        fn random_32(&self) -> [u8; 32] {
            [self.0; 32]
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
            random: std::sync::Arc::new(TestRandom(1)),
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
        data_sessions: HashMap<Uuid, DataSessionAdminRow>,
        audit: Vec<AuditEventRow>,
    }

    fn key_conflict() -> IdentityError {
        IdentityError::StoreConflict("unique".into())
    }

    #[async_trait::async_trait]
    impl IdentityTx for MemTx {
        async fn computer_get(&mut self, id: Uuid) -> Result<Option<ComputerRow>, IdentityError> {
            Ok(self.computers.get(&id).cloned())
        }
        async fn computer_lock_for_revoke(
            &mut self,
            id: Uuid,
        ) -> Result<Option<ComputerRow>, IdentityError> {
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
        async fn enrollment_lock_outstanding_for_computer(
            &mut self,
            computer_id: Uuid,
        ) -> Result<Vec<EnrollmentRow>, IdentityError> {
            let mut rows: Vec<_> = self
                .enrollments
                .values()
                .filter(|row| {
                    row.computer_id == computer_id
                        && row.consumed_at.is_none()
                        && row.revoked_at.is_none()
                })
                .cloned()
                .collect();
            rows.sort_by_key(|row| row.enrollment_code_id);
            Ok(rows)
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
        async fn runner_revoke(
            &mut self,
            runner_id: Uuid,
            _now: DateTime<Utc>,
        ) -> Result<bool, IdentityError> {
            match self.runners.get_mut(&runner_id) {
                Some(runner) if runner.status == RunnerStatus::Active => {
                    runner.status = RunnerStatus::Revoked;
                    Ok(true)
                }
                _ => Ok(false),
            }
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
        async fn data_session_lock(
            &mut self,
            session_id: Uuid,
        ) -> Result<Option<DataSessionAdminRow>, IdentityError> {
            Ok(self.data_sessions.get(&session_id).cloned())
        }
        async fn data_session_set_revoked(
            &mut self,
            session_id: Uuid,
            now: DateTime<Utc>,
        ) -> Result<(), IdentityError> {
            if let Some(s) = self.data_sessions.get_mut(&session_id) {
                if s.revoked_at.is_none() {
                    s.revoked_at = Some(now);
                }
            }
            Ok(())
        }
        async fn audit_insert(&mut self, row: AuditEventRow) -> Result<(), IdentityError> {
            self.audit.push(row);
            Ok(())
        }
        async fn audit_find_runner_revoked(
            &mut self,
            computer_id: Uuid,
            runner_id: Uuid,
        ) -> Result<Option<AuditEventRow>, IdentityError> {
            Ok(self
                .audit
                .iter()
                .find(|row| {
                    row.action == audit_actions::RUNNER_REVOKED
                        && row.computer_id == Some(computer_id)
                        && row.runner_id == Some(runner_id)
                })
                .cloned())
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
        let request_id = Uuid::new_v4();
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
        };
        let out = futures_block(rotate_key(&mut tx, &p, cmd.clone())).expect("rotate");
        assert_eq!(out.new_key_version, 2);
        assert!(!out.replay);

        // 旧 key revoked、新 key active、版本单调。
        let runner = tx.runners.get(&runner_id).unwrap();
        assert_eq!(runner.current_key_version, 2);
        assert!(tx.keys.get(&(runner_id, 1)).unwrap().status == KeyStatus::Revoked);
        assert!(tx.keys.get(&(runner_id, 2)).unwrap().status == KeyStatus::Active);

        // 同 request_id 重试 → replay。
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

        // new_key_version 跳号 → stale。
        let mut cmd = RotateCommand {
            request_id: Uuid::new_v4(),
            computer_id,
            challenge_id: envelope.challenge_id,
            nonce: envelope.nonce.clone(),
            new_public_key: vec![0x33; 32],
            new_key_version: 3,
            signature: vec![0; 64],
            authority: authority.into(),
        };
        assert!(matches!(
            futures_block(rotate_key(&mut tx, &p, cmd.clone())),
            Err(IdentityError::StaleKeyVersion { .. })
        ));

        // 正常版本号但错误签名 → 拒绝（challenge 未消费）。
        cmd.new_key_version = 2;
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

        // 两个挑战都基于 version 1；第一个轮换成功后第二个必须 stale。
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
            request_id: Uuid::new_v4(),
            new_public_key: STANDARD.encode([0x33u8; 32]),
            new_key_version: 2,
        };
        let cmd1 = RotateCommand {
            request_id: r1.request_id,
            computer_id,
            challenge_id: ch1.envelope.challenge_id,
            nonce: ch1.envelope.nonce.clone(),
            new_public_key: vec![0x33; 32],
            new_key_version: 2,
            signature: sign_rotation(&ch1.envelope, authority, &r1, 0x11),
            authority: authority.into(),
        };
        futures_block(rotate_key(&mut tx, &p, cmd1)).expect("first rotation");

        // 第二个（同一旧版本 1）→ stale（并发轮换分叉被拒）。
        let r2 = RotationTranscriptFields {
            request_id: Uuid::new_v4(),
            new_public_key: STANDARD.encode([0x44u8; 32]),
            new_key_version: 2,
        };
        let cmd2 = RotateCommand {
            request_id: r2.request_id,
            computer_id,
            challenge_id: ch2.envelope.challenge_id,
            nonce: ch2.envelope.nonce.clone(),
            new_public_key: vec![0x44; 32],
            new_key_version: 2,
            signature: sign_rotation(&ch2.envelope, authority, &r2, 0x11),
            authority: authority.into(),
        };
        assert!(matches!(
            futures_block(rotate_key(&mut tx, &p, cmd2)),
            Err(IdentityError::StaleKeyVersion { .. })
        ));
    }

    #[test]
    fn runner_revoke_invalidates_codes_and_appends_parent_child_audit() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        let runner_id = seed_runner(&mut tx, &p, computer_id, 0x11);
        let code_random = [0x77; 32];
        let code_id = p.ids.new_id();
        futures_block(tx.enrollment_insert(EnrollmentRow {
            enrollment_code_id: code_id,
            computer_id,
            random_code_hash: test_hash(&code_random),
            created_by: "op".into(),
            created_at: now,
            expires_at: now + chrono::Duration::seconds(600),
            consumed_at: None,
            revoked_at: None,
        }))
        .unwrap();

        let out = futures_block(revoke_runner(
            &mut tx,
            &p,
            RevokeRunnerCommand {
                computer_id,
                expected_runner_id: runner_id,
                operator: "admin-1".into(),
                reason: "host identity lost".into(),
            },
        ))
        .expect("revoke");
        assert!(!out.replay);
        assert_eq!(out.invalidated_enrollment_codes, 1);
        assert_eq!(tx.runners[&runner_id].status, RunnerStatus::Revoked);
        assert_eq!(tx.keys[&(runner_id, 1)].status, KeyStatus::Revoked);
        assert!(tx.enrollments[&code_id].revoked_at.is_some());
        assert_eq!(
            tx.audit
                .iter()
                .filter(|e| e.action == audit_actions::RUNNER_REVOKED)
                .count(),
            1
        );
        let child = tx
            .audit
            .iter()
            .find(|e| e.enrollment_code_id == Some(code_id))
            .unwrap();
        assert_eq!(child.action, audit_actions::ENROLLMENT_REVOKED);
        assert_eq!(child.runner_id, None);
        assert_eq!(child.detail["reason"], "runner_revocation");
        assert_eq!(
            child.detail["triggering_runner_revocation_event_id"],
            out.revocation_event_id.to_string()
        );

        let replay = futures_block(revoke_runner(
            &mut tx,
            &p,
            RevokeRunnerCommand {
                computer_id,
                expected_runner_id: runner_id,
                operator: "admin-1".into(),
                reason: "delayed retry".into(),
            },
        ))
        .expect("receipt replay");
        assert!(replay.replay);
        assert_eq!(replay.revocation_event_id, out.revocation_event_id);
        assert_eq!(
            tx.audit
                .iter()
                .filter(|e| e.action == audit_actions::RUNNER_REVOKED)
                .count(),
            1
        );
        assert_eq!(
            tx.audit
                .iter()
                .filter(|e| e.action == audit_actions::ENROLLMENT_REVOKED)
                .count(),
            1
        );
    }

    #[test]
    fn runner_revoke_rejects_wrong_generation() {
        let now = Utc::now();
        let p = ports(now);
        let mut tx = MemTx::default();
        let computer_id = Uuid::new_v4();
        seed_runner(&mut tx, &p, computer_id, 0x11);
        let result = futures_block(revoke_runner(
            &mut tx,
            &p,
            RevokeRunnerCommand {
                computer_id,
                expected_runner_id: Uuid::new_v4(),
                operator: "admin-1".into(),
                reason: "wrong generation".into(),
            },
        ));
        assert_eq!(result, Err(IdentityError::RunnerIdMismatch));
    }

    #[test]
    fn challenge_purpose_wire_roundtrip() {
        let wire = serde_json::to_string(&sem_protocol::ChallengePurpose::KeyRotation).unwrap();
        assert_eq!(wire, "\"key_rotation\"");
        let wire2 = serde_json::to_string(&sem_protocol::ChallengePurpose::Authenticate).unwrap();
        assert_eq!(wire2, "\"authenticate\"");
    }
}
