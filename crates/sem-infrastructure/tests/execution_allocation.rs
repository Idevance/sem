//! D-1 durable allocation integration tests.

use sem_infrastructure::allocator::{
    allocate_one, reconcile_one_missing_outbox, reconcile_one_stale_queued,
};
use sem_infrastructure::identity::DataDispatchPolicy;
use sqlx::{Executor, PgPool};
use uuid::Uuid;

async fn seed_execution(pool: &PgPool, execution_id: Uuid) {
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements) \
         VALUES ($1, 'accepted', 'text/plain; charset=utf-8', 'opaque prompt', 'codex',
         '{\"capabilities\":[\"not-installed\"],\"supervision_mode\":\"supervised\"}'::jsonb)",
    )
    .bind(execution_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO execution_allocation_outbox (execution_id, state) VALUES ($1, 'pending')",
    )
    .bind(execution_id)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_eligible_runner(pool: &PgPool) -> (Uuid, Uuid) {
    let computer_id = Uuid::new_v4();
    let runner_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'allocator-it')",
    )
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version) \
         VALUES ($1, $2, 'active', 1)",
    )
    .bind(runner_id)
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_heartbeat_state (runner_id, last_beat_at, supervisor_state, \
         accepting_work, draining, active_execution_count, transport) \
         VALUES ($1, now(), 'healthy', true, false, 0, 'internal-http')",
    )
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_resource_report (resource_report_id, runner_id, sampled_at, payload) \
         VALUES ($1, $2, now(), '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();
    (computer_id, runner_id)
}

#[sqlx::test(migrations = "../../migrations")]
async fn allocator_creates_provisional_delivery_without_binding(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    let worker_id = Uuid::new_v4();
    let (computer_id, runner_id) = seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;

    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );

    let delivery = sqlx::query_as::<_, (Uuid, Uuid, Uuid, i64, String)>(
        "SELECT delivery_id, execution_id, runner_id, binding_epoch, state \
         FROM execution_delivery WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(delivery.1, execution_id);
    assert_eq!(delivery.2, runner_id);
    assert_eq!(delivery.3, 1);
    assert_eq!(delivery.4, "queued");

    let binding = sqlx::query_as::<_, (Option<Uuid>, Option<i64>)>(
        "SELECT runner_id, binding_epoch FROM execution WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(binding, (None, None));

    let outbox_state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outbox_state, "completed");

    let computer_slot: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_delivery WHERE computer_id = $1 AND state = 'queued'",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(computer_slot, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_eligible_runner_keeps_durable_retry_work(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    seed_execution(&pool, execution_id).await;

    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );

    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "retry_wait");
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(delivery_count, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn retired_preclaim_candidate_is_retracted_and_reallocated_with_first_binding_epoch(
    pool: PgPool,
) {
    let execution_id = Uuid::new_v4();
    let first_worker = Uuid::new_v4();
    let (first_computer, first_runner) = seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;

    allocate_one(&pool, DataDispatchPolicy::default(), first_worker)
        .await
        .unwrap();
    let old_delivery: Uuid = sqlx::query_scalar(
        "SELECT delivery_id FROM execution_delivery WHERE execution_id = $1 AND state = 'queued'",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query(
        "UPDATE computer SET status = 'retired', retired_at = now() WHERE computer_id = $1",
    )
    .bind(first_computer)
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        reconcile_one_stale_queued(&pool, DataDispatchPolicy::default())
            .await
            .unwrap()
    );
    let old_state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(old_delivery)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(old_state, "retracted");

    let (_second_computer, second_runner) = seed_eligible_runner(&pool).await;
    allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
        .await
        .unwrap();

    let deliveries = sqlx::query_as::<_, (Uuid, String, i64, Uuid)>(
        "SELECT delivery_id, state, binding_epoch, runner_id FROM execution_delivery \
         WHERE execution_id = $1 ORDER BY created_at",
    )
    .bind(execution_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(deliveries.len(), 2);
    assert_eq!(deliveries[0].0, old_delivery);
    assert_eq!(deliveries[0].1, "retracted");
    assert_eq!(deliveries[0].2, 1);
    assert_eq!(deliveries[0].3, first_runner);
    assert_eq!(deliveries[1].1, "queued");
    assert_eq!(deliveries[1].2, 1);
    assert_eq!(deliveries[1].3, second_runner);

    let binding = sqlx::query_as::<_, (Option<Uuid>, Option<i64>)>(
        "SELECT runner_id, binding_epoch FROM execution WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(binding, (None, None));
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_workers_do_not_duplicate_one_execution_delivery(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;

    let (first, second) = tokio::join!(
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4()),
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
    );
    first.unwrap();
    second.unwrap();

    let delivery_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_delivery WHERE execution_id = $1 AND state = 'queued'",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(delivery_count, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn expired_allocator_lease_is_recovered_after_worker_crash(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;

    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'leased', lease_owner = $2, \
         lease_expires_at = now() - interval '1 second' WHERE execution_id = $1",
    )
    .bind(execution_id)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "completed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_executions_cannot_overbook_one_computer_slot(pool: PgPool) {
    let (computer_id, _) = seed_eligible_runner(&pool).await;
    let first_execution = Uuid::new_v4();
    let second_execution = Uuid::new_v4();
    seed_execution(&pool, first_execution).await;
    seed_execution(&pool, second_execution).await;

    let (first, second) = tokio::join!(
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4()),
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
    );
    first.unwrap();
    second.unwrap();

    let active_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_delivery WHERE computer_id = $1 \
         AND state IN ('queued', 'delivered', 'receipt_accepted')",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active_count, 1);

    let completed_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_allocation_outbox \
         WHERE execution_id IN ($1, $2) AND state = 'completed'",
    )
    .bind(first_execution)
    .bind(second_execution)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(completed_count, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn missing_outbox_reconciliation_is_idempotent(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    seed_execution(&pool, execution_id).await;
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool)
        .await
        .unwrap();

    assert!(
        sem_infrastructure::allocator::reconcile_one_missing_outbox(&pool)
            .await
            .unwrap()
    );
    assert!(
        !sem_infrastructure::allocator::reconcile_one_missing_outbox(&pool)
            .await
            .unwrap()
    );

    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "pending");
}

#[sqlx::test(migrations = "../../migrations")]
async fn missing_outbox_with_existing_queued_delivery_is_repaired_as_completed(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    let (computer_id, runner_id) = seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'opaque prompt', 'queued')",
    )
    .bind(Uuid::new_v4())
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        sem_infrastructure::allocator::reconcile_one_missing_outbox(&pool)
            .await
            .unwrap()
    );
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "completed");

    assert!(
        !allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(delivery_count, 1);
}

/// 为已存在的 queued/delivered/receipt_accepted 投递补齐意图时必须补成
/// completed（BUG-03：不重复创建投递；不把有效投递当待分配任务重跑）。
#[sqlx::test(migrations = "../../migrations")]
async fn delivered_and_receipt_accepted_deliveries_are_repaired_completed(pool: PgPool) {
    for delivery_state in ["delivered", "receipt_accepted"] {
        let execution_id = Uuid::new_v4();
        let (computer_id, runner_id) = seed_eligible_runner(&pool).await;
        seed_execution(&pool, execution_id).await;
        sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
             binding_epoch, harness_profile, prompt_content_type, prompt_body, state, \
             delivered_at, receipt_accepted_at) \
             VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'opaque prompt', $5, now(), \
             CASE WHEN $5 = 'receipt_accepted' THEN now() END)",
        )
        .bind(Uuid::new_v4())
        .bind(execution_id)
        .bind(runner_id)
        .bind(computer_id)
        .bind(delivery_state)
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            reconcile_one_missing_outbox(&pool).await.unwrap(),
            "reconcile must repair a missing intent for {delivery_state}"
        );
        let state: String = sqlx::query_scalar(
            "SELECT state FROM execution_allocation_outbox WHERE execution_id = $1",
        )
        .bind(execution_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, "completed");
        assert!(
            !allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
                .await
                .unwrap(),
            "a repaired valid delivery must not be re-dispatched"
        );
        let delivery_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
                .bind(execution_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(delivery_count, 1);
    }
}

/// 已释放的 Execution 不得被巡检重新激活，也不得被 allocator 派发（BUG-01/02）。
#[sqlx::test(migrations = "../../migrations")]
async fn released_execution_is_never_reactivated_by_reconciliation(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool)
        .await
        .unwrap();
    // 模拟已提交的 release（与 request_release 的持久化结果一致；
    // DEV-TASK-162 起 bound release 终态词为 released）。
    sqlx::query(
        "UPDATE execution SET release_id = $2, infrastructure_state = 'released' \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    assert!(!reconcile_one_missing_outbox(&pool).await.unwrap());
    assert!(
        !allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );
    let outbox_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(outbox_count, 0, "released execution must stay intent-free");
}

/// 巡检与 allocator 并发（真实 PostgreSQL）：无论谁先赢，最终恰一条
/// 有效投递，意图反映事实，绝不重复创建（BUG-01）。
#[sqlx::test(migrations = "../../migrations")]
async fn reconciliation_and_allocator_race_never_duplicates_delivery(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool)
        .await
        .unwrap();

    let (repaired, allocated) = tokio::join!(
        reconcile_one_missing_outbox(&pool),
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
    );
    repaired.unwrap();
    allocated.unwrap();

    let (delivery_count, outbox_state): (i64, String) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM execution_delivery WHERE execution_id = $1), \
         COALESCE((SELECT state FROM execution_allocation_outbox WHERE execution_id = $1), 'missing')",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        delivery_count <= 1,
        "race must never duplicate the provisional delivery"
    );
    if delivery_count == 1 {
        assert_eq!(outbox_state, "completed");
    } else {
        // allocator 先跑（当时无意图可租）；巡检补齐 pending，随后再分配恰一次。
        assert_eq!(outbox_state, "pending");
        assert!(
            allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
                .await
                .unwrap()
        );
        let delivery_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
                .bind(execution_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(delivery_count, 1);
    }
    let active_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_delivery WHERE execution_id = $1 \
         AND state IN ('queued', 'delivered', 'receipt_accepted')",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active_count, 1);
}

/// 两个巡检 worker 并发：每条缺失意图仍只插入一行，重复巡检幂等（BUG-01）。
#[sqlx::test(migrations = "../../migrations")]
async fn two_reconciliation_workers_insert_exactly_one_intent_each(pool: PgPool) {
    let executions = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    for execution_id in executions {
        seed_execution(&pool, execution_id).await;
        sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    let (first, second) = tokio::join!(
        reconcile_one_missing_outbox(&pool),
        reconcile_one_missing_outbox(&pool)
    );
    first.unwrap();
    second.unwrap();

    // 每次调用有界修复至多 1 条：两个并发 worker 至多补 2 行，且因
    // SKIP LOCKED 必然是两条不同的 Execution，任何 Execution 都不得有
    // 第二行意图。
    let (intent_count, distinct_count): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(DISTINCT execution_id) FROM execution_allocation_outbox",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((intent_count, distinct_count), (2, 2));
    let per_execution_max: i64 = sqlx::query_scalar(
        "SELECT COALESCE(max(c), 0) FROM (SELECT count(*) AS c \
         FROM execution_allocation_outbox GROUP BY execution_id) s",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(per_execution_max, 1);
    // 重复巡检收敛剩余缺口并最终报告无进展（幂等、有界）。
    while reconcile_one_missing_outbox(&pool).await.unwrap() {}
    let intent_count: i64 = sqlx::query_scalar("SELECT count(*) FROM execution_allocation_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(intent_count, 3);
    assert!(!reconcile_one_missing_outbox(&pool).await.unwrap());
}

/// attempt 计数与 lease 恢复（BUG-05）：崩溃 worker 的过期 lease 被新
/// worker 接管时恰好再计一次；无项可租不计；dead 不再被租或计数。
#[sqlx::test(migrations = "../../migrations")]
async fn expired_lease_takeover_counts_one_attempt_and_dead_is_terminal(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool)
        .await
        .unwrap();

    // 空 pool：无可租项，attempt 不产生任何行。
    assert!(
        !allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );

    // 模拟崩溃 worker：attempt=1、lease 已过期。
    sqlx::query(
        "INSERT INTO execution_allocation_outbox \
         (execution_id, state, attempt_count, lease_owner, lease_expires_at, next_attempt_at) \
         VALUES ($1, 'leased', 1, $2, now() - interval '1 second', now())",
    )
    .bind(execution_id)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );
    let (state, attempts): (String, i32) = sqlx::query_as(
        "SELECT state, attempt_count FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state.as_str(), attempts), ("completed", 2));

    // dead 项不再被普通 worker 租用或计数。
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'dead', attempt_count = 7, \
         lease_owner = NULL, lease_expires_at = NULL, completed_at = NULL, last_error_code = 'TEST' \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        !allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );
    let (state, attempts): (String, i32) = sqlx::query_as(
        "SELECT state, attempt_count FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state.as_str(), attempts), ("dead", 7));
}

/// attempt 上界与 dead-letter 终态（BUG-05）：MAX_ATTEMPTS=100 边界达顶即
/// dead；24h 年龄上限同样终态；dead 不再自动重试。
#[sqlx::test(migrations = "../../migrations")]
async fn attempt_boundary_and_age_reach_dead_letter_terminal(pool: PgPool) {
    let policy = DataDispatchPolicy::default();

    // attempt 边界：pending + attempt_count = 99（= MAX_ATTEMPTS - 1）。
    let execution_id = Uuid::new_v4();
    seed_execution(&pool, execution_id).await;
    sqlx::query(
        "UPDATE execution_allocation_outbox SET attempt_count = 99, next_attempt_at = now() \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(allocate_one(&pool, policy, Uuid::new_v4()).await.unwrap());
    let (state, attempts, error): (String, i32, Option<String>) = sqlx::query_as(
        "SELECT state, attempt_count, last_error_code \
         FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state.as_str(), attempts), ("dead", 100));
    assert_eq!(error.as_deref(), Some("NO_ELIGIBLE_COMPUTER"));

    // 年龄边界：创建超过 24h 的重试项必须终态，不再退避。
    let execution_id = Uuid::new_v4();
    seed_execution(&pool, execution_id).await;
    sqlx::query(
        "UPDATE execution_allocation_outbox SET attempt_count = 1, \
         created_at = now() - interval '25 hours', next_attempt_at = now() \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(allocate_one(&pool, policy, Uuid::new_v4()).await.unwrap());
    let (state, attempts): (String, i32) = sqlx::query_as(
        "SELECT state, attempt_count FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state.as_str(), attempts), ("dead", 2));
}

/// 终态意图（completed/cancelled/dead）不得被任何修复路径复活，也不得被
/// allocator 再租（BUG-04/19）。
#[sqlx::test(migrations = "../../migrations")]
async fn terminal_outbox_is_never_resurrected(pool: PgPool) {
    for terminal_state in ["completed", "cancelled", "dead"] {
        let execution_id = Uuid::new_v4();
        seed_eligible_runner(&pool).await;
        seed_execution(&pool, execution_id).await;
        sqlx::query(
            "UPDATE execution_allocation_outbox SET state = $2, completed_at = \
             CASE WHEN $2 = 'completed' THEN now() END, last_error_code = \
             CASE WHEN $2 = 'dead' THEN 'TEST' END \
             WHERE execution_id = $1",
        )
        .bind(execution_id)
        .bind(terminal_state)
        .execute(&pool)
        .await
        .unwrap();

        // 巡检只补「缺失」，从不覆盖既有行。
        assert!(
            !reconcile_one_missing_outbox(&pool).await.unwrap(),
            "reconcile must not touch an existing {terminal_state} intent"
        );
        assert!(
            !allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
                .await
                .unwrap(),
            "allocator must never lease a {terminal_state} intent"
        );
        let state: String = sqlx::query_scalar(
            "SELECT state FROM execution_allocation_outbox WHERE execution_id = $1",
        )
        .bind(execution_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, terminal_state);
        let delivery_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
                .bind(execution_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(delivery_count, 0);
    }
}

/// 终态投递（retracted）不被修复或 allocator 复活：旧投递行原样保留；
/// 仍未绑定/未释放的 Execution 走全新 delivery_id 的安全重分配（BUG-03/20）。
#[sqlx::test(migrations = "../../migrations")]
async fn terminal_delivery_is_never_revived_reallocation_creates_new_row(pool: PgPool) {
    let execution_id = Uuid::new_v4();
    let (computer_id, runner_id) = seed_eligible_runner(&pool).await;
    seed_execution(&pool, execution_id).await;
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool)
        .await
        .unwrap();
    let retracted_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'opaque prompt', 'retracted')",
    )
    .bind(retracted_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(&pool)
    .await
    .unwrap();

    // 无有效投递 → 巡检补 pending（允许安全重分配）。
    assert!(reconcile_one_missing_outbox(&pool).await.unwrap());
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "pending");

    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
            .await
            .unwrap()
    );
    let deliveries = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT delivery_id, state FROM execution_delivery WHERE execution_id = $1 \
         ORDER BY created_at, delivery_id",
    )
    .bind(execution_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(deliveries.len(), 2);
    assert_eq!(deliveries[0], (retracted_id, "retracted".to_string()));
    assert_ne!(deliveries[1].0, retracted_id);
    assert_eq!(deliveries[1].1, "queued");
}

// ---------------------------------------------------------------------------
// 演练断点 B 回归：平台 release 终态化投递 → 计算机槽位/派发资格解锁。
// 缺陷：bound release 此前只打 release_requested_at 不迁移终态，滞留的
// delivered/receipt_accepted 投递同时占死 C3 唯一索引与 select_candidate
// 的「占用中」排除谓词，唯一合格计算机上的后续 execution 无限
// NO_ELIGIBLE_COMPUTER 重试（真机 execution c93b93ca 实况）。
// ---------------------------------------------------------------------------

/// 模拟 claim（delivered）与 receipt（receipt_accepted）两步持久化结果。
async fn advance_to_receipt_accepted(pool: &PgPool, delivery_id: Uuid) {
    sqlx::query(
        "UPDATE execution_delivery SET state = 'delivered', delivered_at = now() \
         WHERE delivery_id = $1 AND state = 'queued'",
    )
    .bind(delivery_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution_delivery SET state = 'receipt_accepted', receipt_accepted_at = now() \
         WHERE delivery_id = $1 AND state = 'delivered'",
    )
    .bind(delivery_id)
    .execute(pool)
    .await
    .unwrap();
}

/// 模拟 request_release（bound release 受理）的持久化结果：投递终态
/// retracted + release_requested_at、outbox cancelled、execution
/// released（DEV-TASK-162 起 bound release 终态词）+ release_log 行。
async fn simulate_accepted_bound_release(pool: &PgPool, execution_id: Uuid, delivery_id: Uuid) {
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'cancelled', completed_at = NULL \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution_delivery SET state = 'retracted', release_requested_at = now() \
         WHERE delivery_id = $1 AND state IN ('delivered', 'receipt_accepted')",
    )
    .bind(delivery_id)
    .execute(pool)
    .await
    .unwrap();
    let release_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO release_log (release_id, execution_id, disposition) \
         VALUES ($1, $2, 'bound_release_accepted')",
    )
    .bind(release_id)
    .bind(execution_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution SET release_id = $1, infrastructure_state = 'release_requested' \
         WHERE execution_id = $2",
    )
    .bind(release_id)
    .bind(execution_id)
    .execute(pool)
    .await
    .unwrap();
}

/// 演练场景等价合成测试：E1 投递 receipt_accepted 后平台 bound release；
/// E2（演练 execution c93b93ca 等价物）必须能立即分配到同一计算机。
/// 修复前 E2 无限 NO_ELIGIBLE_COMPUTER 重试。
#[sqlx::test(migrations = "../../migrations")]
async fn released_delivery_no_longer_excludes_computer(pool: PgPool) {
    let worker_id = Uuid::new_v4();
    let (computer_id, _runner_id) = seed_eligible_runner(&pool).await;

    // E1：正常分配 → claim → receipt。
    let e1 = Uuid::new_v4();
    seed_execution(&pool, e1).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let d1: Uuid =
        sqlx::query_scalar("SELECT delivery_id FROM execution_delivery WHERE execution_id = $1")
            .bind(e1)
            .fetch_one(&pool)
            .await
            .unwrap();
    advance_to_receipt_accepted(&pool, d1).await;

    // 平台 bound release 受理（平台释放即交付终结）。
    simulate_accepted_bound_release(&pool, e1, d1).await;
    let d1_state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(d1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(d1_state, "retracted");

    // E2：同一计算机重新 eligible，分配立即成功。
    let e2 = Uuid::new_v4();
    seed_execution(&pool, e2).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let (d2_computer, d2_state): (Uuid, String) =
        sqlx::query_as("SELECT computer_id, state FROM execution_delivery WHERE execution_id = $1")
            .bind(e2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(d2_computer, computer_id);
    assert_eq!(d2_state, "queued");
    let outbox: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(e2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outbox, "completed");
}

/// 反亲和细化核验：尾随 uncertain 的冻结只针对活跃绑定（防重复投递本意
/// 不变，claim 侧同谓词由 runner_data_channel 的
/// uncertain_resolution_and_retraction_dispatch_semantics 守护）；平台释放
/// 是显式放弃，与 retraction 同规则（DATA-001 §12 实现注记）——released
/// 投递即便 uncertain 未解决也不冻结 allocator 派发。
#[sqlx::test(migrations = "../../migrations")]
async fn released_delivery_with_unresolved_uncertain_does_not_freeze_allocation(pool: PgPool) {
    let worker_id = Uuid::new_v4();
    let (_computer_id, runner_id) = seed_eligible_runner(&pool).await;

    let e1 = Uuid::new_v4();
    seed_execution(&pool, e1).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let d1: Uuid =
        sqlx::query_scalar("SELECT delivery_id FROM execution_delivery WHERE execution_id = $1")
            .bind(e1)
            .fetch_one(&pool)
            .await
            .unwrap();
    advance_to_receipt_accepted(&pool, d1).await;
    // 尾随 uncertain（无后续 started/exited 解决事实）。
    sqlx::query(
        "INSERT INTO execution_observation (observation_id, delivery_id, execution_id, \
         runner_id, binding_epoch, observation_type, observed_at, reason, payload_hash) \
         VALUES ($1, $2, $3, $4, 1, 'uncertain', now(), 'supervisor lost stdout pipe', $5)",
    )
    .bind(Uuid::new_v4())
    .bind(d1)
    .bind(e1)
    .bind(runner_id)
    .bind([7u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();

    // 平台释放：显式放弃，冻结解除。
    simulate_accepted_bound_release(&pool, e1, d1).await;

    let e2 = Uuid::new_v4();
    seed_execution(&pool, e2).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let d2_state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE execution_id = $1")
            .bind(e2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(d2_state, "queued");
}

/// 正常占用排除不变：receipt_accepted 且无 release 打标（真实占用）继续
/// 排除计算机——后续 execution 进入 NO_ELIGIBLE_COMPUTER 重试，且绝不产生
/// 第二条投递（防重复投递本意不被本修复弱化）。
#[sqlx::test(migrations = "../../migrations")]
async fn occupied_slot_without_release_still_excludes_computer(pool: PgPool) {
    let worker_id = Uuid::new_v4();
    let (_computer_id, _runner_id) = seed_eligible_runner(&pool).await;

    let e1 = Uuid::new_v4();
    seed_execution(&pool, e1).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let d1: Uuid =
        sqlx::query_scalar("SELECT delivery_id FROM execution_delivery WHERE execution_id = $1")
            .bind(e1)
            .fetch_one(&pool)
            .await
            .unwrap();
    advance_to_receipt_accepted(&pool, d1).await;

    let e2 = Uuid::new_v4();
    seed_execution(&pool, e2).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let (outbox_state, error_code): (String, Option<String>) = sqlx::query_as(
        "SELECT state, last_error_code FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(e2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(outbox_state, "retry_wait");
    assert_eq!(error_code.as_deref(), Some("NO_ELIGIBLE_COMPUTER"));
    let deliveries: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(e2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(deliveries, 0);
}

/// 按版本应用真实迁移（0001..=max_version）——与 runtime_role_boundary.rs
/// 同构的受控时点应用：本场景需要先构造修复前的滞留形态，再单跑 0017 回填。
async fn apply_migrations_through(conn: &mut sqlx::PgConnection, max_version: i64) {
    let migrator = sqlx::migrate!("../../migrations");
    for migration in migrator.migrations.iter() {
        if migration.version > max_version {
            break;
        }
        conn.execute(migration.sql.as_ref())
            .await
            .unwrap_or_else(|e| panic!("migration {} failed: {e}", migration.version));
    }
}

/// 只应用单个迁移（回填步骤）。
async fn apply_single_migration(conn: &mut sqlx::PgConnection, version: i64) {
    let migrator = sqlx::migrate!("../../migrations");
    let migration = migrator
        .migrations
        .iter()
        .find(|m| m.version == version)
        .unwrap_or_else(|| panic!("migration {version} exists"));
    conn.execute(migration.sql.as_ref())
        .await
        .unwrap_or_else(|e| panic!("migration {version} failed: {e}"));
}

/// 迁移回填（0017）：修复前滞留形态（receipt_accepted + release_requested_at，
/// 现网 delivery 0faf3136 等价物）在回填前继续排除计算机（如实复现缺陷），
/// 回填后投递终态 retracted、同一计算机对新 execution 恢复 eligible。
#[sqlx::test(migrations = false)]
async fn migration_0017_backfill_unlocks_released_delivery_slot(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    apply_migrations_through(&mut conn, 16).await;
    drop(conn);

    let worker_id = Uuid::new_v4();
    let (computer_id, _runner_id) = seed_eligible_runner(&pool).await;

    // E1 修复前滞留形态：receipt_accepted + release_requested_at（bound
    // release 只打标不终态）+ outbox cancelled + execution release_requested。
    let e1 = Uuid::new_v4();
    seed_execution(&pool, e1).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let d1: Uuid =
        sqlx::query_scalar("SELECT delivery_id FROM execution_delivery WHERE execution_id = $1")
            .bind(e1)
            .fetch_one(&pool)
            .await
            .unwrap();
    advance_to_receipt_accepted(&pool, d1).await;
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'cancelled', completed_at = NULL \
         WHERE execution_id = $1",
    )
    .bind(e1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution_delivery SET release_requested_at = now() \
         WHERE delivery_id = $1 AND state = 'receipt_accepted'",
    )
    .bind(d1)
    .execute(&pool)
    .await
    .unwrap();
    let release_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO release_log (release_id, execution_id, disposition) \
         VALUES ($1, $2, 'bound_release_accepted')",
    )
    .bind(release_id)
    .bind(e1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        // 本测试刻意钉在迁移 0016 的词表（0017/0018 之前）：
        // 'release_requested' 是当时 request_release 的持久化词。
        "UPDATE execution SET release_id = $1, infrastructure_state = 'release_requested' \
         WHERE execution_id = $2",
    )
    .bind(release_id)
    .bind(e1)
    .execute(&pool)
    .await
    .unwrap();

    // 回填前：E2 无法分配（缺陷如实复现——计算机被滞留投递排除）。
    let e2 = Uuid::new_v4();
    seed_execution(&pool, e2).await;
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let (outbox_state, error_code): (String, Option<String>) = sqlx::query_as(
        "SELECT state, last_error_code FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(e2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(outbox_state, "retry_wait");
    assert_eq!(error_code.as_deref(), Some("NO_ELIGIBLE_COMPUTER"));

    // 0017 回填：滞留投递终态化。
    let mut conn = pool.acquire().await.unwrap();
    apply_single_migration(&mut conn, 17).await;
    drop(conn);
    let d1_state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(d1)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(d1_state, "retracted");

    // 模拟下一次重试拍（生产中由重试退避自然到达）：E2 分配成功。
    sqlx::query(
        "UPDATE execution_allocation_outbox SET next_attempt_at = now() WHERE execution_id = $1",
    )
    .bind(e2)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), worker_id)
            .await
            .unwrap()
    );
    let (d2_computer, d2_state): (Uuid, String) =
        sqlx::query_as("SELECT computer_id, state FROM execution_delivery WHERE execution_id = $1")
            .bind(e2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(d2_computer, computer_id);
    assert_eq!(d2_state, "queued");
}
