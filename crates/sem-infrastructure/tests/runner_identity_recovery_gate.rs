//! 丢钥恢复的 SEM 自身前置条件闭环（PR #13/P2 整改，PR #15 范围）。
//!
//! 真 PostgreSQL 验证：
//! - runner 在静默窗口内有过认证 → 恢复 fail-closed，密钥状态不变；
//! - 静默窗口过后恢复成功，审计事件分离 SEM 观测与操作员证据；
//! - 恢复绝不释放执行槽位（accepted 执行快照进审计，数量不变）；
//! - 从未认证过的 runner（丢钥于首次使用前）可直接恢复。

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Duration;
use sem_application::identity::{recover_key, RecoverKeyCommand};
use sem_application::identity_ports::IdentityPorts;
use sem_domain::{IdentityError, RECOVERY_QUIESCE_SECONDS};
use sem_infrastructure::identity::crypto::ServiceKeySignerAdapter;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sqlx::PgPool;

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

/// SQL 直播种子：active computer + active runner（version 1 密钥）。
/// 恢复是 admin 路径，PoP 注册机制已由 enrollment/auth 测试覆盖；
/// 本文件聚焦恢复自身的前置条件与审计语义。
async fn seed_runner(pool: &PgPool) -> (uuid::Uuid, uuid::Uuid) {
    let computer_id = uuid::Uuid::new_v4();
    let runner_id = uuid::Uuid::new_v4();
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
        .bind([0x21u8; 32])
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

fn recovery_command(computer_id: uuid::Uuid) -> RecoverKeyCommand {
    RecoverKeyCommand {
        computer_id,
        new_public_key: vec![0x55; 32],
        operator: "admin-1".into(),
        reason: "private key lost".into(),
        process_isolation_evidence_ref: "incident/INC-104/host-isolation".into(),
        execution_ledger_reconciliation_ref: "incident/INC-104/ledger-reconciliation".into(),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_fails_closed_within_quiesce_window(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    // 旧 runner 60 秒前还在认证 → 旧进程可能仍在提交请求。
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
    let status: String = sqlx::query_scalar(
        "SELECT status FROM runner_public_key WHERE runner_id = $1 AND key_version = 1",
    )
    .bind(runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "active");
    let version: i64 =
        sqlx::query_scalar("SELECT current_key_version FROM runner WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(version, 1);
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event WHERE action = 'runner.key_recovered'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 0, "被拒绝的恢复不得写审计成功事件");
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_proceeds_after_quiesce_and_snapshots_ledger(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    set_last_authenticated(
        &pool,
        runner_id,
        Some(Duration::seconds(RECOVERY_QUIESCE_SECONDS + 60)),
    )
    .await;

    // 平台通道有 2 个未 release 的执行槽位。
    insert_accepted_execution(&pool, uuid::Uuid::new_v4()).await;
    insert_accepted_execution(&pool, uuid::Uuid::new_v4()).await;

    let ports = Arc::new(test_ports(service_key()));
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    let outcome = recover_key(&mut tx, &ports, recovery_command(computer_id))
        .await
        .expect("静默窗口外恢复必须成功");
    tx.commit().await.unwrap();
    assert_eq!(outcome.new_key_version, 2);

    // 密钥状态：v1 撤销、v2 激活。
    let old_status: String = sqlx::query_scalar(
        "SELECT status FROM runner_public_key WHERE runner_id = $1 AND key_version = 1",
    )
    .bind(runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(old_status, "revoked");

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
    assert_eq!(
        detail["sem_observed"]["operator_evidence_independently_verified"],
        serde_json::json!(false),
        "SEM 无法独立验证外部证据，必须如实标注"
    );
    assert!(detail["sem_observed"]["last_authenticated_at"].is_string());
    assert_eq!(
        detail["operator_evidence"]["process_isolation_evidence_ref"],
        serde_json::json!("incident/INC-104/host-isolation")
    );
    assert_eq!(
        detail["operator_evidence"]["execution_ledger_reconciliation_ref"],
        serde_json::json!("incident/INC-104/ledger-reconciliation")
    );

    // 恢复绝不释放执行槽位。
    assert_eq!(accepted_execution_count(&pool).await, 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_allowed_for_never_authenticated_runner(pool: PgPool) {
    let (computer_id, runner_id) = seed_runner(&pool).await;
    set_last_authenticated(&pool, runner_id, None).await;

    let ports = Arc::new(test_ports(service_key()));
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    let outcome = recover_key(&mut tx, &ports, recovery_command(computer_id))
        .await
        .expect("从未认证的 runner 恢复必须成功");
    tx.commit().await.unwrap();
    assert_eq!(outcome.new_key_version, 2);

    let new_status: String = sqlx::query_scalar(
        "SELECT status FROM runner_public_key WHERE runner_id = $1 AND key_version = 2",
    )
    .bind(runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(new_status, "active");
}
