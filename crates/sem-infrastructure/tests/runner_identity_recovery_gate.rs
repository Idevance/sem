//! 丢钥恢复的 SEM 自身前置条件闭环（PR #13/P2 整改，PR #15 范围）。
//!
//! 真 PostgreSQL 验证：
//! - runner 在静默窗口内有过认证 → 恢复 fail-closed，密钥状态不变；
//! - 静默窗口过后恢复成功，审计事件分离 SEM 观测与操作员证据；
//! - 恢复后旧密钥立即失效（恢复前签发的 challenge 与新 challenge 都不能
//!   再用旧钥认证）；
//! - 恢复绝不触碰 execution / release_log / inbox（数据库绊线触发器：任何
//!   写入都会让恢复事务失败），执行槽位与绑定逐字段不变；
//! - 并发认证 vs 恢复在 runner 行锁上串行化：二者永不同时成功；
//! - 恢复事务后段失败时不产生任何部分密钥更新。
//!
//! 如实边界：900 秒静默窗口只是"窗口内无成功认证"的活跃度观测，**不是**
//! 进程隔离证明。V1 没有独立的进程隔离证据来源；操作员提供的证据引用
//! 在本文件中被断言为"未验证"，审计必须如实标注。

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Duration;
use ed25519_dalek::{Signer, SigningKey};
use sem_application::identity::{
    issue_challenge, recover_key, verify_authentication, ChallengeCommand, RecoverKeyCommand,
    RecoverOutcome, VerifyCommand,
};
use sem_application::identity_ports::IdentityPorts;
use sem_domain::{ChallengePurpose, IdentityError, RECOVERY_QUIESCE_SECONDS};
use sem_infrastructure::identity::crypto::ServiceKeySignerAdapter;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_protocol::ChallengeEnvelope;
use sqlx::PgPool;
use uuid::Uuid;

const AUTHORITY: &str = "sem.internal:8080";

fn test_ports(service_key: Arc<ServiceIdentityKey>) -> IdentityPorts {
    IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(service_key)),
    }
}

fn service_key() -> Arc<ServiceIdentityKey> {
    let dir = std::env::temp_dir().join(format!(
        "sem-recovery-it-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
}

fn runner_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// SQL 直播种子：active computer + active runner（version 1 密钥）。
/// 恢复是 admin 路径，PoP 注册机制已由 enrollment/auth 测试覆盖；
/// 本文件聚焦恢复自身的前置条件与审计语义。
async fn seed_runner(pool: &PgPool) -> (uuid::Uuid, uuid::Uuid) {
    seed_runner_with(pool, runner_key(0x21).verifying_key().to_bytes()).await
}

async fn seed_runner_with(pool: &PgPool, public_key: [u8; 32]) -> (uuid::Uuid, uuid::Uuid) {
    let computer_id = Uuid::new_v4();
    let runner_id = Uuid::new_v4();
    sqlx::query("INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'recovery-gate-test')")
        .bind(computer_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runner (runner_id, computer_id, status, current_key_version) VALUES ($1, $2, 'active', 1)")
        .bind(runner_id)
        .bind(computer_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runner_public_key (runner_id, key_version, algorithm, public_key, status) VALUES ($1, 1, 'ed25519', $2, 'active')")
        .bind(runner_id)
        .bind(public_key)
        .execute(pool)
        .await
        .unwrap();
    (computer_id, runner_id)
}

async fn set_last_authenticated(pool: &PgPool, runner_id: uuid::Uuid, age: Option<Duration>) {
    match age {
        Some(age) => {
            sqlx::query(
                "UPDATE runner SET last_authenticated_at = now() - ($2 || ' seconds')::interval",
            )
            .bind(runner_id)
            .bind(age.num_seconds().to_string())
            .execute(pool)
            .await
            .unwrap();
        }
        None => {
            sqlx::query("UPDATE runner SET last_authenticated_at = NULL")
                .bind(runner_id)
                .execute(pool)
                .await
                .unwrap();
        }
    }
}

/// 让 runner 的最近一次认证落在静默窗口之外。
async fn make_quiescent(pool: &PgPool, runner_id: uuid::Uuid) {
    set_last_authenticated(
        pool,
        runner_id,
        Some(Duration::seconds(RECOVERY_QUIESCE_SECONDS + 60)),
    )
    .await;
}

async fn insert_accepted_execution(pool: &PgPool, execution_id: uuid::Uuid) {
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements) \
         VALUES ($1, 'accepted', 'text/plain', 'recovery-gate-test', 'default', '{}'::jsonb)",
    )
    .bind(execution_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn accepted_execution_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM execution WHERE infrastructure_state = 'accepted'")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// 当前密钥状态：(current_key_version, [(key_version, status)] 升序)。
async fn key_state(pool: &PgPool, runner_id: uuid::Uuid) -> (i64, Vec<(i64, String)>) {
    let current: i64 =
        sqlx::query_scalar("SELECT current_key_version FROM runner WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let keys = sqlx::query_as(
        "SELECT key_version, status FROM runner_public_key WHERE runner_id = $1 ORDER BY key_version",
    )
    .bind(runner_id)
    .fetch_all(pool)
    .await
    .unwrap();
    (current, keys)
}

/// 恢复用的新钥：由固定 seed 推导的真实 Ed25519 keypair（公钥必须是合法
/// 的验证点，才能在恢复后做真实 proof-of-possession）。
fn replacement_key() -> SigningKey {
    runner_key(0x55)
}

fn recovery_command(computer_id: uuid::Uuid) -> RecoverKeyCommand {
    RecoverKeyCommand {
        computer_id,
        new_public_key: replacement_key().verifying_key().to_bytes().to_vec(),
        operator: "admin-1".into(),
        reason: "private key lost".into(),
        process_isolation_evidence_ref: "incident/INC-104/host-isolation".into(),
        execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation".into(),
    }
}

async fn attempt_recover(
    pool: &PgPool,
    ports: &IdentityPorts,
    cmd: RecoverKeyCommand,
) -> Result<RecoverOutcome, IdentityError> {
    let mut tx = PgIdentityTx::begin(pool).await.unwrap();
    let result = recover_key(&mut tx, ports, cmd).await;
    match &result {
        Ok(_) => tx.commit().await.unwrap(),
        Err(_) => tx.rollback().await,
    }
    result
}

async fn issue_auth_challenge(
    pool: &PgPool,
    ports: &IdentityPorts,
    computer_id: uuid::Uuid,
) -> ChallengeEnvelope {
    let mut tx = PgIdentityTx::begin(pool).await.unwrap();
    let issued = issue_challenge(
        &mut tx,
        ports,
        ChallengeCommand {
            computer_id,
            purpose: ChallengePurpose::Authenticate,
            authority: AUTHORITY.into(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    issued.envelope
}

/// 用给定私钥对 challenge 做 proof-of-possession；提交或回滚后返回裁决。
async fn attempt_verify(
    pool: &PgPool,
    ports: &IdentityPorts,
    envelope: &ChallengeEnvelope,
    key: &SigningKey,
) -> Result<(), IdentityError> {
    let message = sem_protocol::auth_signed_bytes(envelope, AUTHORITY, None).unwrap();
    let mut tx = PgIdentityTx::begin(pool).await.unwrap();
    let result = verify_authentication(
        &mut tx,
        ports,
        VerifyCommand {
            challenge_id: envelope.challenge_id,
            nonce: envelope.nonce.clone(),
            signature: key.sign(&message).to_bytes().to_vec(),
            authority: AUTHORITY.into(),
        },
    )
    .await;
    match &result {
        Ok(_) => tx.commit().await.unwrap(),
        Err(_) => tx.rollback().await,
    }
    result.map(|_| ())
}

async fn recovered_audit_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event WHERE action = 'runner.key_recovered'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_fails_closed_within_quiesce_window(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    // 旧 runner 60 秒前还在认证 → 旧密钥仍在被使用。
    set_last_authenticated(&pool, runner_id, Some(Duration::seconds(60))).await;

    let ports = Arc::new(test_ports(service_key()));
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    let err = recover_key(&mut tx, &ports, recovery_command(computer_id))
        .await
        .expect_err("静默窗口内恢复必须 fail-closed");
    tx.rollback().await;

    assert!(
        matches!(
            err,
            IdentityError::RecoveryRunnerRecentlyActive { quiesce_secs, .. }
                if quiesce_secs == RECOVERY_QUIESCE_SECONDS
        ),
        "必须是静默窗口拒绝：{err}"
    );

    // 拒绝路径不得有任何密钥状态变化。
    assert_eq!(
        key_state(&pool, runner_id).await,
        (1, vec![(1, "active".to_string())])
    );
    assert_eq!(
        recovered_audit_count(&pool).await,
        0,
        "被拒绝的恢复不得写审计成功事件"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_proceeds_after_quiesce_and_snapshots_ledger(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    make_quiescent(&pool, runner_id).await;

    // 平台通道有 2 个未 release 的执行槽位。
    insert_accepted_execution(&pool, uuid::Uuid::new_v4()).await;
    insert_accepted_execution(&pool, uuid::Uuid::new_v4()).await;

    let ports = Arc::new(test_ports(service_key()));
    // 证据引用故意写成"看起来像已验证"的字符串：SEM 不得因此把它当作已验证。
    let mut cmd = recovery_command(computer_id);
    cmd.process_isolation_evidence_ref = "VERIFIED isolation=confirmed process_exited=true".into();
    cmd.execution_ledger_reconciliation_ref = "ledger: RECONCILED signed=coo".into();
    let outcome = attempt_recover(&pool, &ports, cmd)
        .await
        .expect("静默窗口外恢复必须成功");
    assert_eq!(outcome.new_key_version, 2);

    // 密钥状态：v1 撤销、v2 激活。
    assert_eq!(
        key_state(&pool, runner_id).await,
        (
            2,
            vec![(1, "revoked".to_string()), (2, "active".to_string())]
        )
    );

    // 审计事件：SEM 观测与操作员证据分离归因。
    let detail: serde_json::Value = sqlx::query_scalar(
        "SELECT detail FROM identity_audit_event WHERE action = 'runner.key_recovered'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        detail["sem_observed"]["accepted_executions_pending_release"],
        serde_json::json!(2),
        "账本快照必须来自 SEM 自身观测"
    );
    // V1 没有 execution ↔ runner 绑定：快照是全库范围，必须如实标注。
    assert_eq!(
        detail["sem_observed"]["accepted_executions_scope"],
        serde_json::json!("database_wide_unscoped")
    );
    assert_eq!(
        detail["sem_observed"]["runner_execution_binding_available"],
        serde_json::json!(false)
    );
    assert!(detail["sem_observed"]["last_authenticated_at"].is_string());
    assert_eq!(
        detail["sem_observed"]["quiesce_observation"],
        serde_json::json!("no_successful_authentication_within_window")
    );
    assert_eq!(
        detail["sem_observed"]["quiesce_window_seconds"],
        serde_json::json!(RECOVERY_QUIESCE_SECONDS)
    );
    // 静默窗口不是隔离证明。
    assert_eq!(
        detail["sem_observed"]["process_isolation_established"],
        serde_json::json!(false),
        "身份恢复不建立进程隔离，审计不得暗示隔离已成立"
    );
    // 操作员字符串不是独立验证证据——即使内容自称已验证。
    assert_eq!(
        detail["sem_observed"]["operator_evidence_independently_verified"],
        serde_json::json!(false),
        "SEM 无法独立验证外部证据，必须如实标注"
    );
    assert_eq!(
        detail["operator_evidence"]["process_isolation_evidence_ref"],
        serde_json::json!("VERIFIED isolation=confirmed process_exited=true")
    );
    assert_eq!(
        detail["operator_evidence"]["verification"],
        serde_json::json!("unverified_operator_reference")
    );
    // 身份恢复 ≠ 执行恢复。
    assert_eq!(
        detail["recovery_scope"]["kind"],
        serde_json::json!("identity_key_recovery_only")
    );
    assert_eq!(
        detail["recovery_scope"]["execution_slots_released"],
        serde_json::json!(0)
    );
    assert_eq!(
        detail["recovery_scope"]["execution_state_changed"],
        serde_json::json!(false)
    );

    // 恢复绝不释放执行槽位。
    assert_eq!(accepted_execution_count(&pool).await, 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_allowed_for_never_authenticated_runner(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    set_last_authenticated(&pool, runner_id, None).await;

    let ports = Arc::new(test_ports(service_key()));
    let outcome = attempt_recover(&pool, &ports, recovery_command(computer_id))
        .await
        .expect("从未认证的 runner 恢复必须成功");
    assert_eq!(outcome.new_key_version, 2);

    let detail: serde_json::Value = sqlx::query_scalar(
        "SELECT detail FROM identity_audit_event WHERE action = 'runner.key_recovered'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        detail["sem_observed"]["quiesce_observation"],
        serde_json::json!("never_authenticated")
    );
    assert_eq!(
        detail["sem_observed"]["last_authenticated_at"],
        serde_json::Value::Null
    );
    // "从未认证"同样不是隔离证明。
    assert_eq!(
        detail["sem_observed"]["process_isolation_established"],
        serde_json::json!(false)
    );
    assert_eq!(
        key_state(&pool, runner_id).await,
        (
            2,
            vec![(1, "revoked".to_string()), (2, "active".to_string())]
        )
    );
}

/// 旧密钥立即失效：
/// - 恢复前签发的 challenge（绑定 key_version 1）在恢复后用旧钥提交 →
///   STALE_KEY_VERSION（旧 Runner 无法再认证）；
/// - 恢复后新签发的 challenge（key_version 2）用旧钥签名 → SIGNATURE_INVALID；
/// - 新钥对同一新 challenge → 通过。
#[sqlx::test(migrations = "../../migrations")]
async fn recovery_invalidates_old_key_immediately(pool: PgPool) {
    let old = runner_key(0x21);
    let new = replacement_key();
    let (computer_id, runner_id) = seed_runner_with(&pool, old.verifying_key().to_bytes()).await;
    make_quiescent(&pool, runner_id).await;

    let ports = Arc::new(test_ports(service_key()));

    // 恢复前签发的 challenge。
    let pre_recovery = issue_auth_challenge(&pool, &ports, computer_id).await;
    assert_eq!(pre_recovery.key_version, 1);

    attempt_recover(&pool, &ports, recovery_command(computer_id))
        .await
        .expect("recover");

    // 旧 Runner 拿恢复前的 challenge 提交 → 版本已漂移。
    let err = attempt_verify(&pool, &ports, &pre_recovery, &old)
        .await
        .expect_err("恢复前的 challenge 不能再用旧钥认证");
    assert_eq!(
        err,
        IdentityError::StaleKeyVersion {
            expected: 1,
            got: 2
        }
    );

    // 新 challenge 绑定 key_version 2；旧钥签名无效。
    let for_old = issue_auth_challenge(&pool, &ports, computer_id).await;
    assert_eq!(for_old.key_version, 2);
    assert_eq!(
        attempt_verify(&pool, &ports, &for_old, &old).await,
        Err(IdentityError::SignatureInvalid),
        "旧密钥恢复后必须立即失效"
    );

    // 新钥可以认证。
    let for_new = issue_auth_challenge(&pool, &ports, computer_id).await;
    attempt_verify(&pool, &ports, &for_new, &new)
        .await
        .expect("新钥必须能通过 proof-of-possession");
    let last: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT last_authenticated_at FROM runner WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(last.is_some());
}

/// 恢复对执行面零写入：在 execution / release_log / inbox 上装绊线触发器
/// （任何 INSERT/UPDATE/DELETE 都抛错），恢复仍必须成功——证明恢复路径没有
/// 试图写这些表。已绑定执行的 runner_id / binding_epoch 逐字段不变：换钥
/// 既不释放旧执行，也不把旧执行的执行权限自动授予新钥。
#[sqlx::test(migrations = "../../migrations")]
async fn recovery_never_writes_execution_or_release_tables(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    make_quiescent(&pool, runner_id).await;

    // 一条"已绑定"的执行（V1 派发通道未实现，这里直接写入以模拟绑定态），
    // 一条未绑定的 accepted 执行。
    let bound_execution = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements, runner_id, binding_epoch) \
         VALUES ($1, 'accepted', 'text/plain', 'bound', 'default', '{}'::jsonb, $2, 3)",
    )
    .bind(bound_execution)
    .bind(runner_id)
    .execute(&pool)
    .await
    .unwrap();
    let unbound_execution = uuid::Uuid::new_v4();
    insert_accepted_execution(&pool, unbound_execution).await;

    type ExecutionRow = (
        Uuid,
        String,
        Option<i64>,
        Option<Uuid>,
        Option<Uuid>,
        chrono::DateTime<chrono::Utc>,
        i64,
    );
    async fn snapshot(pool: &PgPool, execution_id: Uuid) -> ExecutionRow {
        sqlx::query_as::<_, ExecutionRow>(
            "SELECT execution_id, infrastructure_state, binding_epoch, runner_id, release_id, \
             observed_at, version FROM execution WHERE execution_id = $1",
        )
        .bind(execution_id)
        .fetch_one(pool)
        .await
        .unwrap()
    }
    let bound_before = snapshot(&pool, bound_execution).await;
    let unbound_before = snapshot(&pool, unbound_execution).await;
    assert_eq!((bound_before.2, bound_before.3), (Some(3), Some(runner_id)));

    // 绊线：恢复期间任何对执行面表的写入都让事务失败。
    sqlx::query(
        "CREATE FUNCTION recovery_tripwire() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'identity recovery attempted a write on %', TG_TABLE_NAME; END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    for table in ["execution", "release_log", "inbox"] {
        sqlx::query(&format!(
            "CREATE TRIGGER recovery_tripwire_{table} \
             BEFORE INSERT OR UPDATE OR DELETE ON {table} \
             FOR EACH STATEMENT EXECUTE FUNCTION recovery_tripwire()"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }

    let ports = Arc::new(test_ports(service_key()));
    attempt_recover(&pool, &ports, recovery_command(computer_id))
        .await
        .expect("恢复不得触碰执行面表（绊线未触发）");

    for table in ["execution", "release_log", "inbox"] {
        sqlx::query(&format!(
            "DROP TRIGGER recovery_tripwire_{table} ON {table}"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("DROP FUNCTION recovery_tripwire()")
        .execute(&pool)
        .await
        .unwrap();

    // 执行行逐字段不变：状态、绑定、版本、release 均未动。
    assert_eq!(snapshot(&pool, bound_execution).await, bound_before);
    assert_eq!(snapshot(&pool, unbound_execution).await, unbound_before);
    let release_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM release_log")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(release_rows, 0, "恢复不得伪造 release 记录");
    assert_eq!(accepted_execution_count(&pool).await, 2);

    // 身份层：旧钥已撤销、新钥激活，runner_id 不变。
    let (computer, status, current): (Uuid, String, i64) = sqlx::query_as(
        "SELECT computer_id, status, current_key_version FROM runner WHERE runner_id = $1",
    )
    .bind(runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (computer, status.as_str(), current),
        (computer_id, "active", 2)
    );
}

/// 哪一侧在开赛前先让出（服务端 pg_sleep，确定性偏置，不依赖 tokio time）。
#[derive(Debug, Clone, Copy, PartialEq)]
enum Bias {
    /// 真正并发：两侧同时开赛，顺序不定。
    None,
    /// 认证侧晚出发 → 恢复先拿到 runner 行锁。
    VerifyDelayed,
    /// 恢复侧晚出发 → 认证先拿到 runner 行锁。
    RecoverDelayed,
}

async fn run_race(
    pool: &PgPool,
    ports: &IdentityPorts,
    iteration: u8,
    bias: Bias,
) -> (
    uuid::Uuid,
    uuid::Uuid,
    ChallengeEnvelope,
    Result<(), IdentityError>,
    Result<RecoverOutcome, IdentityError>,
) {
    let old = runner_key(0x40 + iteration);
    let (computer_id, runner_id) = seed_runner_with(pool, old.verifying_key().to_bytes()).await;
    make_quiescent(pool, runner_id).await;
    // 恢复前签发的 authenticate challenge（key_version 1）。
    let envelope = issue_auth_challenge(pool, ports, computer_id).await;

    let verify = async {
        if bias == Bias::VerifyDelayed {
            sqlx::query("SELECT pg_sleep(0.05)")
                .execute(pool)
                .await
                .unwrap();
        }
        attempt_verify(pool, ports, &envelope, &old).await
    };
    let recover = async {
        if bias == Bias::RecoverDelayed {
            sqlx::query("SELECT pg_sleep(0.05)")
                .execute(pool)
                .await
                .unwrap();
        }
        attempt_recover(pool, ports, recovery_command(computer_id)).await
    };
    let (verify, recover) = tokio::join!(verify, recover);
    (computer_id, runner_id, envelope, verify, recover)
}

/// 对一次竞争的结果做不变量断言，返回观察到的线性化顺序。
#[derive(Debug, PartialEq)]
enum Linearization {
    AuthenticationWon,
    RecoveryWon,
}

async fn assert_race_invariant(
    pool: &PgPool,
    runner_id: uuid::Uuid,
    envelope: ChallengeEnvelope,
    verify: Result<(), IdentityError>,
    recover: Result<RecoverOutcome, IdentityError>,
) -> Linearization {
    match (verify, recover) {
        (Ok(()), Err(IdentityError::RecoveryRunnerRecentlyActive { .. })) => {
            // 认证先提交 → 恢复看到新鲜的 last_authenticated_at → 静默门拒绝。
            assert_eq!(
                key_state(pool, runner_id).await,
                (1, vec![(1, "active".to_string())]),
                "认证赢：密钥状态必须不变"
            );
            Linearization::AuthenticationWon
        }
        (
            Err(IdentityError::StaleKeyVersion {
                expected: 1,
                got: 2,
            }),
            Ok(outcome),
        ) => {
            // 恢复先提交 → 认证看到 key version 漂移。
            assert_eq!(outcome.runner_id, runner_id);
            assert_eq!(
                key_state(pool, runner_id).await,
                (
                    2,
                    vec![(1, "revoked".to_string()), (2, "active".to_string())]
                ),
                "恢复赢：旧钥立即撤销"
            );
            // 被拒绝的认证不得消费 challenge（未产生认证副作用）。
            let consumed: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "SELECT consumed_at FROM runner_auth_challenge WHERE challenge_id = $1",
            )
            .bind(envelope.challenge_id)
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(consumed, None);
            Linearization::RecoveryWon
        }
        other => panic!("并发认证/恢复出现非法组合: {other:?}"),
    }
}

/// 并发认证 vs 恢复：两者都锁 runner 行，线性化后恰有一个成功——
/// 永远不会出现"两者都成功"（旧钥在恢复后仍能认证）或"两者都失败"。
/// 24 轮真并发只断言不变量；另用两次确定性偏置覆盖两种线性化顺序。
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_authentication_and_recovery_never_both_succeed(pool: PgPool) {
    let ports = Arc::new(test_ports(service_key()));

    for iteration in 0..24u8 {
        let (computer_id, runner_id, envelope, verify, recover) =
            run_race(&pool, &ports, iteration, Bias::None).await;
        let _ = computer_id;
        assert_race_invariant(&pool, runner_id, envelope, verify, recover).await;
    }

    // 偏置 1：恢复先提交。旧钥此后再也不能认证。
    let (computer_id, runner_id, envelope, verify, recover) =
        run_race(&pool, &ports, 0x70, Bias::VerifyDelayed).await;
    assert_eq!(
        assert_race_invariant(&pool, runner_id, envelope, verify, recover).await,
        Linearization::RecoveryWon,
        "认证侧晚出发时恢复必须先赢"
    );
    let old = runner_key(0x40 + 0x70);
    let fresh = issue_auth_challenge(&pool, &ports, computer_id).await;
    assert_eq!(
        attempt_verify(&pool, &ports, &fresh, &old).await,
        Err(IdentityError::SignatureInvalid),
        "恢复提交后旧钥不得再认证"
    );

    // 偏置 2：认证先提交。静默门必须拒绝恢复，密钥状态不变。
    let (_computer_id, runner_id, envelope, verify, recover) =
        run_race(&pool, &ports, 0x71, Bias::RecoverDelayed).await;
    assert_eq!(
        assert_race_invariant(&pool, runner_id, envelope, verify, recover).await,
        Linearization::AuthenticationWon,
        "恢复侧晚出发时认证必须先赢"
    );
}

/// 恢复事务后段失败（审计写入被拒）时不产生任何部分密钥更新。
/// 注入点在 key_revoke / key_insert_active / runner_set_key_version 之后，
/// 因此只有整个事务回滚才能让密钥状态保持不变。
#[sqlx::test(migrations = "../../migrations")]
async fn recovery_failure_leaves_no_partial_key_update(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    make_quiescent(&pool, runner_id).await;
    let ports = Arc::new(test_ports(service_key()));

    // 注入：恢复的审计事件写入失败。
    sqlx::query(
        "CREATE FUNCTION reject_recovery_audit() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'injected audit failure'; END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON identity_audit_event \
         FOR EACH ROW WHEN (NEW.action = 'runner.key_recovered') \
         EXECUTE FUNCTION reject_recovery_audit()",
    )
    .execute(&pool)
    .await
    .unwrap();

    let err = attempt_recover(&pool, &ports, recovery_command(computer_id))
        .await
        .expect_err("审计失败必须让恢复失败");
    assert!(
        matches!(err, IdentityError::StoreFailure(_)),
        "存储失败不得伪装成成功：{err}"
    );

    // 无部分密钥更新、无半截审计。
    assert_eq!(
        key_state(&pool, runner_id).await,
        (1, vec![(1, "active".to_string())]),
        "失败的事务不得留下已撤销的 v1 或半激活的 v2"
    );
    assert_eq!(recovered_audit_count(&pool).await, 0);

    // 移除注入后可重试成功（无残留状态）。
    sqlx::query("DROP TRIGGER reject_recovery_audit ON identity_audit_event")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION reject_recovery_audit()")
        .execute(&pool)
        .await
        .unwrap();
    let outcome = attempt_recover(&pool, &ports, recovery_command(computer_id))
        .await
        .expect("移除注入后恢复必须成功");
    assert_eq!(outcome.new_key_version, 2);
    assert_eq!(recovered_audit_count(&pool).await, 1);
}
