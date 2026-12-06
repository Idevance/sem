//! Identity 域的 ports：事务内存储操作、时钟、ID/随机源、哈希、
//! Runner 公钥验签、SEM Service Identity Key 签名。
//!
//! 本 crate 不依赖 sqlx / HTTP：事务边界由 adapter（sem-infrastructure /
//! sem-server CLI）持有——adapter 打开 `PgIdentityTx`，调用
//! [`crate::identity`] 的 use case 函数，提交或回滚。

use async_trait::async_trait;
use chrono::{DateTime, SubsecRound, Utc};
use sem_domain::{ComputerStatus, RunnerStatus};
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

use sem_domain::IdentityError;

// ---------------------------------------------------------------------------
// 行结构（与应用层共用；infra 负责与 SQL 行互转）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ComputerRow {
    pub computer_id: Uuid,
    pub status: ComputerStatus,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct EnrollmentRow {
    pub enrollment_code_id: Uuid,
    pub computer_id: Uuid,
    pub random_code_hash: [u8; 32],
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct RunnerRow {
    pub runner_id: Uuid,
    pub computer_id: Uuid,
    pub status: RunnerStatus,
    pub current_key_version: u64,
    pub created_at: DateTime<Utc>,
    pub last_authenticated_at: Option<DateTime<Utc>>,
    pub metadata: Value,
}

#[derive(Debug, Clone)]
pub struct KeyRow {
    pub runner_id: Uuid,
    pub key_version: u64,
    pub algorithm: String,
    pub public_key: [u8; 32],
    pub status: sem_domain::KeyStatus,
    pub created_at: DateTime<Utc>,
    pub activated_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct ChallengeRow {
    pub challenge_id: Uuid,
    pub runner_id: Uuid,
    pub computer_id: Uuid,
    pub purpose: sem_domain::ChallengePurpose,
    pub nonce_hash: [u8; 32],
    pub key_version: u64,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// redeem 的幂等锚点行（只在成功后落库）。
#[derive(Debug, Clone)]
pub struct IdempotentRedeemRow {
    pub request_id: Uuid,
    pub enrollment_code_id: Uuid,
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub key_version: u64,
    pub enrolled_at: DateTime<Utc>,
    pub payload_hash: [u8; 32],
}

/// key rotation 的幂等锚点行（只在成功后落库）。
#[derive(Debug, Clone)]
pub struct IdempotentRotationRow {
    pub request_id: Uuid,
    pub runner_id: Uuid,
    pub from_key_version: u64,
    pub to_key_version: u64,
    pub rotated_at: DateTime<Utc>,
    pub new_public_key_hash: [u8; 32],
    pub payload_hash: [u8; 32],
}

/// Runner 主动换钥的一次性凭证行（明文只存在于签发响应；表内只有哈希）。
#[derive(Debug, Clone)]
pub struct RotationCredentialRow {
    pub credential_id: Uuid,
    pub request_id: Uuid,
    pub runner_id: Uuid,
    pub computer_id: Uuid,
    pub random_code_hash: [u8; 32],
    pub new_public_key_hash: [u8; 32],
    pub from_key_version: u64,
    pub to_key_version: u64,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub superseded_at: Option<DateTime<Utc>>,
}

/// SEM Service Key 轮换的全局通知行（announce 落行；closed 后不可复活）。
#[derive(Debug, Clone)]
pub struct SemRotationNoticeRow {
    pub notice_id: Uuid,
    pub old_key_id: String,
    pub new_key_id: String,
    pub new_public_key: [u8; 32],
    pub service_key_version: u64,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
}

/// SEM Service Key 轮换的 per-Runner 实例行（投递时实例化；nonce 明文保留
/// 以重复投递同一签名通知，`nonce_hash` 用于 ack 回显核对）。
#[derive(Debug, Clone)]
pub struct SemRotationRunnerNoticeRow {
    pub notice_id: Uuid,
    pub runner_id: Uuid,
    pub computer_id: Uuid,
    pub nonce: [u8; 32],
    pub nonce_hash: [u8; 32],
    pub issued_at: DateTime<Utc>,
    pub acked_at: Option<DateTime<Utc>>,
    pub ack_key_version: Option<u64>,
}

/// 操作员状态视图行：每台 Computer 的 active Runner 在本次轮换中的状态。
/// `notice = None` 是明确的"未完成更新"状态（从未投递），不得当作已接受。
#[derive(Debug, Clone)]
pub struct RunnerRotationStatusRow {
    pub computer_id: Uuid,
    pub runner_id: Uuid,
    pub notice: Option<SemRotationRunnerNoticeRow>,
}

/// 追加式身份审计事件。
#[derive(Debug, Clone)]
pub struct AuditEventRow {
    pub event_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub action: &'static str,
    pub computer_id: Option<Uuid>,
    pub runner_id: Option<Uuid>,
    pub enrollment_code_id: Option<Uuid>,
    pub key_version: Option<u64>,
    pub operator: Option<String>,
    pub detail: Value,
}

/// 审计动作枚举（写入唯一允许的取值集合）。
pub mod audit_actions {
    pub const COMPUTER_CREATED: &str = "computer.created";
    pub const ENROLLMENT_ISSUED: &str = "enrollment.issued";
    pub const ENROLLMENT_REVOKED: &str = "enrollment.revoked";
    pub const ENROLLMENT_REDEEMED: &str = "enrollment.redeemed";
    pub const RUNNER_ENROLLED: &str = "runner.enrolled";
    pub const RUNNER_AUTHENTICATED: &str = "runner.authenticated";
    pub const RUNNER_KEY_ROTATED: &str = "runner.key_rotated";
    pub const RUNNER_KEY_RECOVERED: &str = "runner.key_recovered";
    /// Runner 发起换钥：SEM 验证旧钥签名后签发一次性换钥凭证。
    pub const RUNNER_ROTATION_CREDENTIAL_ISSUED: &str = "runner.rotation_credential_issued";
    /// 同一换钥请求重新申请：旧凭证被作废（superseded），新凭证签发。
    pub const RUNNER_ROTATION_CREDENTIAL_SUPERSEDED: &str = "runner.rotation_credential_superseded";
    /// SEM 发起换钥：管理员 announce 落全局通知行（此时尚未投递）。
    pub const SEM_KEY_ROTATION_NOTICE_ISSUED: &str = "sem.key_rotation_notice_issued";
    /// 轮换通知已发送：随某 Runner 的 verify 响应首次投递该 Runner 的通知实例。
    pub const SEM_ROTATION_NOTICE_DELIVERED: &str = "sem.rotation_notice_delivered";
    /// 对方已接受：Runner 用当前 active 私钥签名的 ack 验证通过并落账。
    pub const SEM_ROTATION_NOTICE_ACCEPTED: &str = "sem.rotation_notice_accepted";
    /// 轮换关闭：操作员裁决点（全员确认后切换完成 / 过期 / 中止）。
    pub const SEM_KEY_ROTATION_NOTICE_CLOSED: &str = "sem.key_rotation_notice_closed";
}

// ---------------------------------------------------------------------------
// 非事务 ports
// ---------------------------------------------------------------------------

pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

pub trait IdGenerator: Send + Sync {
    fn new_id(&self) -> Uuid;
}

/// CSPRNG 随机字节源（注册码 random 分量 / challenge nonce）。
pub trait RandomSource: Send + Sync {
    fn random_32(&self) -> [u8; 32];
}

pub trait CodeHasher: Send + Sync {
    /// SHA-256；注册码 random 分量、nonce、幂等 payload 指纹共用。
    fn hash(&self, data: &[u8]) -> [u8; 32];
}

pub trait RunnerKeyVerifier: Send + Sync {
    /// Ed25519 verify；任何失败（长度/格式/签名不匹配）都返回 Err。
    fn verify(
        &self,
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), IdentityError>;
}

/// SEM Service Identity Key 的签名面。私钥只在 adapter 内部；
/// 实现必须保证私钥不进 Debug/日志/错误信息。
pub trait ServiceKeySigner: Send + Sync {
    fn key_id(&self) -> &str;
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], IdentityError>;
}

/// 用例依赖包（由 adapter 一次性装配）。
#[derive(Clone)]
pub struct IdentityPorts {
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdGenerator>,
    pub random: Arc<dyn RandomSource>,
    pub hasher: Arc<dyn CodeHasher>,
    pub verifier: Arc<dyn RunnerKeyVerifier>,
    pub signer: Arc<dyn ServiceKeySigner>,
}

impl IdentityPorts {
    /// Postgres `timestamptz` 的分辨率为微秒：写入时截断、回读时也只能到
    /// 微秒。用例内的时钟值必须先截断到同一精度，否则首次响应（内存值）
    /// 与幂等重放（数据库回读值）会出现纳秒级差异，破坏"重试返回原始
    /// 结果和时间戳"的约定。
    pub fn db_now(&self) -> DateTime<Utc> {
        self.clock.now().trunc_subsecs(6)
    }
}

// ---------------------------------------------------------------------------
// 事务内存储 port
// ---------------------------------------------------------------------------

/// 单个身份事务内的存储操作面。实现方（PostgreSQL）必须保证：
/// - `*_lock` 带 `FOR UPDATE` 语义（并发串行化锚点）；
/// - 唯一约束冲突映射为 [`IdentityError::StoreConflict`] 或
///   [`IdentityError::ComputerOccupied`]；
/// - 其余 SQL 失败映射为 [`IdentityError::StoreFailure`]，不泄漏 SQL 细节。
#[async_trait]
pub trait IdentityTx: Send {
    async fn computer_get(
        &mut self,
        computer_id: Uuid,
    ) -> Result<Option<ComputerRow>, IdentityError>;
    async fn computer_insert(&mut self, row: ComputerRow) -> Result<(), IdentityError>;

    async fn enrollment_find_by_code_hash(
        &mut self,
        random_code_hash: [u8; 32],
    ) -> Result<Option<EnrollmentRow>, IdentityError>;
    /// `FOR UPDATE` 版本：redeem 用它串行化同一注册码的并发兑换，
    /// 输家在锁上读到的必然是已消费/已撤销的最终状态（确定性错误）。
    async fn enrollment_lock_by_code_hash(
        &mut self,
        random_code_hash: [u8; 32],
    ) -> Result<Option<EnrollmentRow>, IdentityError>;
    async fn enrollment_get(
        &mut self,
        enrollment_code_id: Uuid,
    ) -> Result<Option<EnrollmentRow>, IdentityError>;
    async fn enrollment_insert(&mut self, row: EnrollmentRow) -> Result<(), IdentityError>;
    /// 条件消费：只在未消费/未撤销/未过期时置 consumed。返回 false = 状态竞争。
    async fn enrollment_consume(
        &mut self,
        enrollment_code_id: Uuid,
        runner_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;
    async fn enrollment_revoke(
        &mut self,
        enrollment_code_id: Uuid,
        operator: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;

    async fn enrollment_request_get(
        &mut self,
        request_id: Uuid,
    ) -> Result<Option<IdempotentRedeemRow>, IdentityError>;
    async fn enrollment_request_insert(
        &mut self,
        row: IdempotentRedeemRow,
    ) -> Result<(), IdentityError>;

    /// 唯一约束 `uq_runner_active_per_computer` 冲突 → `ComputerOccupied`。
    async fn runner_insert(&mut self, row: RunnerRow) -> Result<(), IdentityError>;
    /// `FOR UPDATE` 锁定该 computer 的 active runner（轮换串行化锚点）。
    async fn runner_lock_active_by_computer(
        &mut self,
        computer_id: Uuid,
    ) -> Result<Option<RunnerRow>, IdentityError>;
    async fn runner_get(&mut self, runner_id: Uuid) -> Result<Option<RunnerRow>, IdentityError>;
    async fn runner_touch_authenticated(
        &mut self,
        runner_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityError>;
    async fn runner_set_key_version(
        &mut self,
        runner_id: Uuid,
        key_version: u64,
    ) -> Result<(), IdentityError>;

    async fn key_get_active(&mut self, runner_id: Uuid) -> Result<Option<KeyRow>, IdentityError>;
    async fn key_insert_active(&mut self, row: KeyRow) -> Result<(), IdentityError>;
    async fn key_revoke(
        &mut self,
        runner_id: Uuid,
        key_version: u64,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;

    async fn challenge_insert(&mut self, row: ChallengeRow) -> Result<(), IdentityError>;
    async fn challenge_lock(
        &mut self,
        challenge_id: Uuid,
    ) -> Result<Option<ChallengeRow>, IdentityError>;
    /// 原子消费（`WHERE consumed_at IS NULL`）；false = 已被并发消费。
    async fn challenge_consume(
        &mut self,
        challenge_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;

    async fn rotation_request_get(
        &mut self,
        request_id: Uuid,
    ) -> Result<Option<IdempotentRotationRow>, IdentityError>;
    async fn rotation_request_insert(
        &mut self,
        row: IdempotentRotationRow,
    ) -> Result<(), IdentityError>;

    // -- Runner 主动换钥的一次性凭证（注册码机制的最小复用） -----------------

    /// `FOR UPDATE`：完成换钥时串行化同一凭证的并发消费。
    async fn rotation_credential_lock_by_random_hash(
        &mut self,
        random_code_hash: [u8; 32],
    ) -> Result<Option<RotationCredentialRow>, IdentityError>;
    /// 签发新凭证。同 request_id 的旧凭证若仍未消费/未取代，先作废
    /// （superseded_at）；返回被作废的凭证数（0 或 1）。
    async fn rotation_credential_issue(
        &mut self,
        row: RotationCredentialRow,
        now: DateTime<Utc>,
    ) -> Result<u64, IdentityError>;
    /// 条件消费（`WHERE consumed_at IS NULL AND superseded_at IS NULL`）；
    /// false = 已被并发消费或已取代。
    async fn rotation_credential_consume(
        &mut self,
        credential_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;

    // -- SEM Service Key 轮换通知账本 -----------------------------------------

    /// 当前开放（未关闭）的全局通知行；至多一个（数据库 partial unique 兜底）。
    async fn sem_rotation_notice_get_open(
        &mut self,
    ) -> Result<Option<SemRotationNoticeRow>, IdentityError>;
    async fn sem_rotation_notice_insert(
        &mut self,
        row: SemRotationNoticeRow,
    ) -> Result<(), IdentityError>;
    async fn sem_rotation_notice_get(
        &mut self,
        notice_id: Uuid,
    ) -> Result<Option<SemRotationNoticeRow>, IdentityError>;
    /// 历史最高 service_key_version（announce 单调递增的依据）；无行返回 0。
    async fn sem_rotation_notice_max_version(&mut self) -> Result<u64, IdentityError>;
    /// 条件关闭（`WHERE closed_at IS NULL`）；false = 已被并发关闭。
    async fn sem_rotation_notice_close(
        &mut self,
        notice_id: Uuid,
        operator: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;
    /// 取（或惰性实例化）该 Runner 的通知实例。实例化时生成一次性 nonce
    /// 并落 `issued_at = now`；已存在时原样返回（重复投递同一签名通知）。
    async fn sem_rotation_runner_notice_get_or_create(
        &mut self,
        notice_id: Uuid,
        runner_id: Uuid,
        computer_id: Uuid,
        nonce: [u8; 32],
        nonce_hash: [u8; 32],
        now: DateTime<Utc>,
    ) -> Result<SemRotationRunnerNoticeRow, IdentityError>;
    /// 条件落账 ack；false = 该 Runner 已 ack 过（幂等重放）。
    async fn sem_rotation_runner_notice_ack(
        &mut self,
        notice_id: Uuid,
        runner_id: Uuid,
        ack_key_version: u64,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;
    /// 已 ack 的原始时间（幂等回执用）。
    async fn sem_rotation_runner_notice_get(
        &mut self,
        notice_id: Uuid,
        runner_id: Uuid,
    ) -> Result<Option<SemRotationRunnerNoticeRow>, IdentityError>;
    /// 全部 active Runner 的通知/ack 状态一览（status 命令用）；
    /// `notice = None` 表示该 Runner 尚未拉取到通知（未完成更新的明确状态）。
    async fn sem_rotation_runner_notice_list(
        &mut self,
        notice_id: Uuid,
    ) -> Result<Vec<RunnerRotationStatusRow>, IdentityError>;

    async fn audit_insert(&mut self, row: AuditEventRow) -> Result<(), IdentityError>;

    /// 丢钥恢复的 SEM 自身账本观测：处于 `accepted`（尚未 release_requested）
    /// 的执行槽位数。恢复不释放这些槽位（那是 release 通道的职责），但必须
    /// 在审计事件中如实快照，供事后核对操作员的账本对账证据。
    /// 跨域读取（platform 通道表）仅此一个只读快照，避免身份域对执行域
    /// 产生写入耦合。
    ///
    /// **作用域如实声明**：V1 的 `execution.runner_id` / `binding_epoch`
    /// 尚未写入（派发通道延期 SEM 2.0），因此这个计数是**全库范围、无法
    /// 归属到被恢复的 runner** 的。它不是"该 runner 的未决执行数"，也不能
    /// 用来判定该 runner 是否仍持有执行槽位——那需要执行↔runner 绑定，
    /// 在 V1 中不存在。
    async fn accepted_executions_pending_release(&mut self) -> Result<u64, IdentityError>;
}
