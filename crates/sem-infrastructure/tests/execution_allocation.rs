//! D-1 durable allocation integration tests.

use sem_infrastructure::allocator::{allocate_one, reconcile_one_stale_queued};
use sem_infrastructure::identity::DataDispatchPolicy;
use sqlx::PgPool;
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

    assert!(sem_infrastructure::allocator::reconcile_one_missing_outbox(&pool)
        .await
        .unwrap());
    assert!(!sem_infrastructure::allocator::reconcile_one_missing_outbox(&pool)
        .await
        .unwrap());

    let state: String = sqlx::query_scalar(
        "SELECT state FROM execution_allocation_outbox WHERE execution_id = $1",
    )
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

    assert!(sem_infrastructure::allocator::reconcile_one_missing_outbox(&pool)
        .await
        .unwrap());
    let state: String = sqlx::query_scalar(
        "SELECT state FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, "completed");

    assert!(!allocate_one(&pool, DataDispatchPolicy::default(), Uuid::new_v4())
        .await
        .unwrap());
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(delivery_count, 1);
}
