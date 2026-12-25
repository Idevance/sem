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

/// 数据通道会话的管理视图（admin revoke 用；FOR UPDATE 锁定）。
#[derive(Debug, Clone)]
pub struct DataSessionAdminRow {
    pub session_id: Uuid,
    pub runner_id: Uuid,
    pub revoked_at: Option<DateTime<Utc>>,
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
    /// orphan Computer 删除（0015 扩展 action CHECK；DEV-TASK-145 T-2）。
    pub const COMPUTER_DELETED: &str = "computer.deleted";
    pub const ENROLLMENT_ISSUED: &str = "enrollment.issued";
    pub const ENROLLMENT_REVOKED: &str = "enrollment.revoked";
    pub const ENROLLMENT_REDEEMED: &str = "enrollment.redeemed";
    pub const RUNNER_ENROLLED: &str = "runner.enrolled";
    pub const RUNNER_AUTHENTICATED: &str = "runner.authenticated";
    pub const RUNNER_KEY_ROTATED: &str = "runner.key_rotated";
    pub const RUNNER_KEY_RECOVERED: &str = "runner.key_recovered";
    /// Runner 身份撤销（0006 扩展 action CHECK；协议 IVP-SEM-RUNNER-IDENTITY-001 §9）。
    pub const RUNNER_REVOKED: &str = "runner.revoked";
    /// 数据通道会话签发（0007 扩展 action CHECK；协议草案 §6）。
    pub const DATA_SESSION_ISSUED: &str = "data_session.issued";
    /// 数据通道会话管理撤销（0008 扩展 action CHECK；草案 §6.2 admin revoke）。
    pub const DATA_SESSION_REVOKED: &str = "data_session.revoked";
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
/// - 每个 lock 方法严格采用其方法注释指定的 PostgreSQL 行锁模式；
/// - redeem/rotation 的实体锁使用 `FOR UPDATE`，revoke 的 Computer 锚点使用
///   `FOR NO KEY UPDATE`，以兼容 Runner 插入时 FK 隐式取得的 `FOR KEY SHARE`；
/// - 唯一约束冲突映射为 [`IdentityError::StoreConflict`] 或
///   [`IdentityError::ComputerOccupied`]；
/// - 其余 SQL 失败映射为 [`IdentityError::StoreFailure`]，不泄漏 SQL 细节。
#[async_trait]
pub trait IdentityTx: Send {
    async fn computer_get(
        &mut self,
        computer_id: Uuid,
    ) -> Result<Option<ComputerRow>, IdentityError>;
    /// Revoke serialization anchor. PostgreSQL implementation MUST use FOR NO KEY UPDATE.
    async fn computer_lock_for_revoke(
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
    /// Lock all still-outstanding codes for a Computer in deterministic ID order.
    async fn enrollment_lock_outstanding_for_computer(
        &mut self,
        computer_id: Uuid,
    ) -> Result<Vec<EnrollmentRow>, IdentityError>;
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
    /// Compare-and-set active -> revoked; false means the expected state was not present.
    async fn runner_revoke(
        &mut self,
        runner_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError>;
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

    /// 数据通道会话管理（admin revoke-session）：FOR UPDATE 锁定 + 条件撤销。
    /// 撤销幂等：重复执行不改变结果，已撤销的行保持原 revoked_at。
    async fn data_session_lock(
        &mut self,
        session_id: Uuid,
    ) -> Result<Option<DataSessionAdminRow>, IdentityError>;
    async fn data_session_set_revoked(
        &mut self,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityError>;

    async fn audit_insert(&mut self, row: AuditEventRow) -> Result<(), IdentityError>;

    /// Read the immutable receipt for one exact ComputerId/RunnerId generation.
    async fn audit_find_runner_revoked(
        &mut self,
        computer_id: Uuid,
        runner_id: Uuid,
    ) -> Result<Option<AuditEventRow>, IdentityError>;
}
