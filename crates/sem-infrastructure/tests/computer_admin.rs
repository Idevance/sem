//! admin `computer delete`（DEV-TASK-145 T-2）提供方测试：真 PostgreSQL。
//!
//! 覆盖任务契约验收分支：
//! - orphan（仅注册码行、码已消费/已撤销）干跑计划 + 实删 + 审计留痕；
//! - 守卫分支拒绝：active runner / 未消费注册码（含 expired-未撤销）；
//! - 完整 FK 图删除（migrations 0002/0006/0012/0013 引用面逐表核对）+
//!   保留面（identity_audit_event / runner_install_audit / execution）。

use sqlx::PgPool;
use uuid::Uuid;

fn init_log() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .with_test_writer()
        .try_init();
}

use sem_infrastructure::identity::computer_admin::{
    delete_computer, plan_computer_delete, ComputerDeleteError,
};

async fn insert_computer(pool: &PgPool, computer_id: Uuid, display_name: &str) {
    sqlx::query(
        "INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', $2)",
    )
    .bind(computer_id)
    .bind(display_name)
    .execute(pool)
    .await
    .unwrap();
}

/// 注册码：expired 只影响 expires_at；未消费 = consumed_at/revoked_at 双空。
async fn insert_code(
    pool: &PgPool,
    code_id: Uuid,
    computer_id: Uuid,
    consumed: bool,
    revoked: bool,
    expired: bool,
) {
    // 32B 唯一 hash（code_id 双份拼接；表内 UNIQUE 防线要求互异）。
    let mut hash = [0u8; 32];
    hash[..16].copy_from_slice(code_id.as_bytes());
    hash[16..].copy_from_slice(code_id.as_bytes());
    let expires = if expired {
        chrono::Utc::now() - chrono::Duration::hours(1)
    } else {
        chrono::Utc::now() + chrono::Duration::hours(1)
    };
    sqlx::query(
        "INSERT INTO computer_enrollment_code \
         (enrollment_code_id, computer_id, random_code_hash, created_by, expires_at, \
          consumed_at, revoked_at) \
         VALUES ($1, $2, $3, 'test', $4, $5, $6)",
    )
    .bind(code_id)
    .bind(computer_id)
    .bind(hash.as_slice())
    .bind(expires)
    .bind(if consumed {
        Some(chrono::Utc::now())
    } else {
        None
    })
    .bind(if revoked {
        Some(chrono::Utc::now())
    } else {
        None
    })
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_runner(pool: &PgPool, runner_id: Uuid, computer_id: Uuid, status: &str) {
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version) \
         VALUES ($1, $2, $3, 1)",
    )
    .bind(runner_id)
    .bind(computer_id)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// 身份审计 fixture（真实流程由应用层签发；此处直插等价行供保留面断言）。
async fn insert_audit(pool: &PgPool, computer_id: Uuid, runner_id: Option<Uuid>, action: &str) {
    sqlx::query(
        "INSERT INTO identity_audit_event \
         (event_id, action, computer_id, runner_id, operator, detail) \
         VALUES ($1, $2, $3, $4, 'test', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(action)
    .bind(computer_id)
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();
}

/// 完整 FK 图 fixture（migrations 0002/0006/0012/0013 每张引用表一行）。
/// runner 状态 = revoked（守卫允许删除的形态）。
async fn insert_full_fk_graph(pool: &PgPool, computer_id: Uuid, runner_id: Uuid) -> Uuid {
    sqlx::query(
        "INSERT INTO runner_public_key \
         (runner_id, key_version, algorithm, public_key, status, revoked_at) \
         VALUES ($1, 1, 'ed25519', $2, 'revoked', now())",
    )
    .bind(runner_id)
    .bind([7u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_auth_challenge \
         (challenge_id, runner_id, computer_id, purpose, nonce_hash, key_version, expires_at) \
         VALUES ($1, $2, $3, 'authenticate', $4, 1, now() + interval '1 hour')",
    )
    .bind(Uuid::new_v4())
    .bind(runner_id)
    .bind(computer_id)
    .bind([8u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_key_rotation \
         (request_id, runner_id, from_key_version, to_key_version, new_public_key_hash, \
          payload_hash, outcome, rotated_at) \
         VALUES ($1, $2, 1, 2, $3, $4, 'rotated', now())",
    )
    .bind(Uuid::new_v4())
    .bind(runner_id)
    .bind([9u8; 32].as_slice())
    .bind([10u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_data_session \
         (session_id, runner_id, computer_id, key_version, expires_at, transport, \
          request_id, payload_hash) \
         VALUES ($1, $2, $3, 1, now() + interval '1 hour', 'http', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(runner_id)
    .bind(computer_id)
    .bind(Uuid::new_v4())
    .bind([11u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_heartbeat_state \
         (runner_id, last_beat_at, supervisor_state, accepting_work, draining, \
          active_execution_count, transport) \
         VALUES ($1, now(), 'healthy', true, false, 0, 'http')",
    )
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_resource_report \
         (resource_report_id, runner_id, sampled_at, payload) \
         VALUES ($1, $2, now(), '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();

    let execution_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution \
         (execution_id, infrastructure_state, prompt_content_type, prompt_body, \
          harness_profile, runner_requirements, runner_id) \
         VALUES ($1, 'accepted', 'text/plain', 'opaque', 'opencode', '{}'::jsonb, $2)",
    )
    .bind(execution_id)
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();
    let delivery_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution_delivery \
         (delivery_id, execution_id, runner_id, computer_id, binding_epoch, harness_profile, \
          prompt_content_type, prompt_body, state, receipt_accepted_at) \
         VALUES ($1, $2, $3, $4, 1, 'opencode', 'text/plain', 'opaque', \
          'receipt_accepted', now())",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO execution_observation \
         (observation_id, delivery_id, execution_id, runner_id, binding_epoch, \
          observation_type, observed_at, exit_kind, exit_code, payload_hash) \
         VALUES ($1, $2, $3, $4, 1, 'exited', now(), 'code', 0, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind([12u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();

    let command_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO runner_install_command \
         (command_id, runner_id, computer_id, command_kind, state, terminal_at, outcome, \
          harness_profile, operator) \
         VALUES ($1, $2, $3, 'harness_discovery', 'succeeded', now(), 'succeeded', \
          'opencode', 'ops')",
    )
    .bind(command_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_install_progress \
         (progress_id, command_id, runner_id, phase, status, payload_hash) \
         VALUES ($1, $2, $3, 'probe', 'done', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(runner_id)
    .bind([13u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_install_result \
         (result_id, command_id, runner_id, outcome, payload_hash) \
         VALUES ($1, $2, $3, 'succeeded', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(runner_id)
    .bind([14u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();
    // 无 FK 的安装审计账（保留面）。
    sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, $2, $3, 'command.minted', 'ops', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_setup_ticket \
         (ticket_id, ticket_sha256, value_length, runner_id, computer_id, harness_profile, \
          server_name, url, header_name, transport, credential_blob, credential_key_id, \
          credential_fingerprint, expires_at) \
         VALUES ($1, $2, 10, $3, $4, 'opencode', 'idevance', 'http://x', 'Authorization', \
          'http', $5, 'k', 'fp00000000000000', now() + interval '1 hour')",
    )
    .bind(Uuid::new_v4())
    .bind(format!("{:064x}", 42))
    .bind(runner_id)
    .bind(computer_id)
    .bind([15u8; 12].as_slice())
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_discovery_report \
         (discovery_id, runner_id, trigger_kind, sampled_at, tools, payload_hash) \
         VALUES ($1, $2, 'startup_first_check', now(), '{}'::jsonb, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(runner_id)
    .bind([16u8; 32].as_slice())
    .execute(pool)
    .await
    .unwrap();
    execution_id
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(sql).fetch_one(pool).await.unwrap();
    n
}

/// orphan（runner 零行 + 注册码已消费/已撤销）：dry-run 计划准确、不写任何行；
/// --force 等价（delete_computer）删除全部行并写 computer.deleted 审计
/// （actor = operator）；身份审计账保留。
#[sqlx::test(migrations = "../../migrations")]
async fn orphan_computer_plans_and_deletes_with_audit(pool: PgPool) {
    init_log();
    let computer_id = Uuid::new_v4();
    let code_revoked = Uuid::new_v4();
    let code_consumed = Uuid::new_v4();
    insert_computer(&pool, computer_id, "orphan").await;
    insert_code(&pool, code_revoked, computer_id, false, true, true).await;
    insert_code(&pool, code_consumed, computer_id, true, false, true).await;
    insert_audit(&pool, computer_id, None, "computer.created").await;
    insert_audit(&pool, computer_id, None, "enrollment.issued").await;
    insert_audit(&pool, computer_id, None, "enrollment.issued").await;

    let plan = plan_computer_delete(&pool, computer_id)
        .await
        .unwrap()
        .unwrap();
    assert!(plan.is_deletable(), "orphan is deletable");
    assert!(plan.active_runner_ids().is_empty());
    assert!(plan.unconsumed_code_ids().is_empty());
    assert_eq!(plan.child_rows.computer_enrollment_code, 2);
    assert_eq!(plan.child_rows.runner, 0);
    assert_eq!(plan.child_rows.computer, 1);
    // dry-run 零写入。
    assert_eq!(
        count(&pool, "SELECT count(*) FROM computer").await,
        1,
        "dry-run must not delete"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM identity_audit_event WHERE action = 'computer.deleted'"
        )
        .await,
        0
    );

    let receipt = delete_computer(
        &pool,
        computer_id,
        "ops-operator-1",
        Some("cleanup 135 orphans"),
    )
    .await
    .unwrap();
    assert_eq!(receipt.deleted, plan.child_rows, "force == dry-run counts");
    assert_eq!(receipt.deleted.total(), 3);

    assert_eq!(count(&pool, "SELECT count(*) FROM computer").await, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM computer_enrollment_code").await,
        0
    );
    // 保留面：该 computer 的身份审计事件原样保留 + 新增 computer.deleted。
    let (kept,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM identity_audit_event WHERE computer_id = $1 \
         AND action IN ('computer.created', 'enrollment.issued')",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(kept >= 3, "audit ledger retained: {kept}");
    let (deleted_event,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM identity_audit_event \
         WHERE computer_id = $1 AND action = 'computer.deleted' \
         AND operator = 'ops-operator-1' \
         AND detail->>'reason' = 'cleanup 135 orphans'",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        deleted_event, 1,
        "computer.deleted audited with operator actor"
    );

    // 未知 computer。
    let err = delete_computer(&pool, Uuid::new_v4(), "ops", None)
        .await
        .unwrap_err();
    assert!(matches!(err, ComputerDeleteError::ComputerUnknown));
}

/// 守卫一拒绝：active runner 在位 → 删除失败、零行变更。
#[sqlx::test(migrations = "../../migrations")]
async fn delete_refuses_active_runner(pool: PgPool) {
    init_log();
    let computer_id = Uuid::new_v4();
    let runner_id = Uuid::new_v4();
    insert_computer(&pool, computer_id, "busy").await;
    insert_runner(&pool, runner_id, computer_id, "active").await;

    let plan = plan_computer_delete(&pool, computer_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plan.active_runner_ids(), vec![runner_id]);
    assert!(!plan.is_deletable());

    let err = delete_computer(&pool, computer_id, "ops", None)
        .await
        .unwrap_err();
    match &err {
        ComputerDeleteError::ActiveRunnerPresent(ids) => assert_eq!(*ids, vec![runner_id]),
        other => panic!("expected ActiveRunnerPresent, got {other:?}"),
    }
    // 守卫拒绝零行变更。
    assert_eq!(count(&pool, "SELECT count(*) FROM computer").await, 1);
    assert_eq!(count(&pool, "SELECT count(*) FROM runner").await, 1);
}

/// 守卫二拒绝：未消费注册码（含 expired-未撤销——过期不豁免，须先 revoke）。
#[sqlx::test(migrations = "../../migrations")]
async fn delete_refuses_unconsumed_code(pool: PgPool) {
    init_log();
    let computer_id = Uuid::new_v4();
    let fresh = Uuid::new_v4();
    let expired_unrevoked = Uuid::new_v4();
    insert_computer(&pool, computer_id, "pending").await;
    insert_code(&pool, fresh, computer_id, false, false, false).await;
    insert_code(&pool, expired_unrevoked, computer_id, false, false, true).await;

    let plan = plan_computer_delete(&pool, computer_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        plan.unconsumed_code_ids(),
        vec![fresh, expired_unrevoked],
        "expired-but-unrevoked counts as unconsumed (double-NULL rule)"
    );
    assert!(!plan.is_deletable());

    let err = delete_computer(&pool, computer_id, "ops", None)
        .await
        .unwrap_err();
    match &err {
        ComputerDeleteError::UnconsumedCodePresent(ids) => {
            assert_eq!(ids.len(), 2)
        }
        other => panic!("expected UnconsumedCodePresent, got {other:?}"),
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM computer_enrollment_code").await,
        2,
        "guard refusal deletes nothing"
    );
}

/// 完整 FK 图（migrations 0002/0006/0012/0013 引用面）：revoked runner +
/// 全部子表行按依赖序删除；无 FK 事实/账本（identity_audit_event /
/// runner_install_audit / execution）保留。
#[sqlx::test(migrations = "../../migrations")]
async fn full_fk_graph_deleted_child_first_and_ledgers_retained(pool: PgPool) {
    init_log();
    let computer_id = Uuid::new_v4();
    let runner_id = Uuid::new_v4();
    let code_id = Uuid::new_v4();
    insert_computer(&pool, computer_id, "full-graph").await;
    insert_runner(&pool, runner_id, computer_id, "revoked").await;
    insert_code(&pool, code_id, computer_id, true, false, true).await;
    insert_audit(&pool, computer_id, None, "computer.created").await;
    insert_audit(&pool, computer_id, None, "enrollment.issued").await;
    insert_audit(&pool, computer_id, Some(runner_id), "runner.enrolled").await;
    sqlx::query(
        "INSERT INTO runner_enrollment_request \
         (request_id, enrollment_code_id, computer_id, runner_id, payload_hash, outcome, \
          enrolled_at) \
         VALUES ($1, $2, $3, $4, $5, 'enrolled', now())",
    )
    .bind(Uuid::new_v4())
    .bind(code_id)
    .bind(computer_id)
    .bind(runner_id)
    .bind([17u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let execution_id = insert_full_fk_graph(&pool, computer_id, runner_id).await;

    let plan = plan_computer_delete(&pool, computer_id)
        .await
        .unwrap()
        .unwrap();
    assert!(plan.is_deletable());
    assert_eq!(plan.child_rows.runner_discovery_report, 1);
    assert_eq!(plan.child_rows.runner_setup_ticket, 1);
    assert_eq!(plan.child_rows.runner_install_progress, 1);
    assert_eq!(plan.child_rows.runner_install_result, 1);
    assert_eq!(plan.child_rows.runner_install_command, 1);
    assert_eq!(plan.child_rows.execution_observation, 1);
    assert_eq!(plan.child_rows.execution_delivery, 1);
    assert_eq!(plan.child_rows.runner_data_session, 1);
    assert_eq!(plan.child_rows.runner_heartbeat_state, 1);
    assert_eq!(plan.child_rows.runner_resource_report, 1);
    assert_eq!(plan.child_rows.runner_public_key, 1);
    assert_eq!(plan.child_rows.runner_auth_challenge, 1);
    assert_eq!(plan.child_rows.runner_key_rotation, 1);
    assert_eq!(plan.child_rows.runner, 1);
    assert_eq!(plan.child_rows.runner_enrollment_request, 1);
    assert_eq!(plan.child_rows.computer_enrollment_code, 1);
    assert_eq!(plan.retained.runner_install_audit_events, 1);
    assert_eq!(plan.retained.executions_bound_to_runner, 1);
    assert!(plan.retained.identity_audit_events >= 2);

    let receipt = delete_computer(&pool, computer_id, "ops-operator-1", None)
        .await
        .unwrap();
    assert_eq!(receipt.deleted, plan.child_rows);

    // 全部子表清零（FK 依赖序成功的直接证据——顺序错误即 FK 失败回滚）。
    // sqlx::test 每测独立库：全表 count 即该 fixture 的行数。
    for table in [
        "runner_discovery_report",
        "runner_setup_ticket",
        "runner_install_progress",
        "runner_install_result",
        "runner_install_command",
        "execution_observation",
        "execution_delivery",
        "runner_data_session",
        "runner_heartbeat_state",
        "runner_resource_report",
        "runner_public_key",
        "runner_auth_challenge",
        "runner_key_rotation",
        "runner",
        "runner_enrollment_request",
        "computer_enrollment_code",
        "computer",
    ] {
        let n = count(&pool, &format!("SELECT count(*) FROM {table}")).await;
        assert_eq!(n, 0, "table {table} must be empty after delete");
    }

    // 保留面：execution（runner_id 为无 FK 事实列）与安装审计账原样保留。
    let (executions,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        executions, 1,
        "execution rows retained (plain runner_id column)"
    );
    let (install_audit,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM runner_install_audit WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(install_audit, 1, "install audit ledger retained (no FK)");
    let (audit_events,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM identity_audit_event WHERE computer_id = $1")
            .bind(computer_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        audit_events >= 3,
        "identity audit retained + computer.deleted appended"
    );
}
