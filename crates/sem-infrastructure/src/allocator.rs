//! Durable asynchronous allocation for accepted SEM executions.
//!
//! The outbox is the durable source of pending allocation work. Worker operations
//! are short PostgreSQL transactions; leases are committed separately so a worker
//! crash cannot strand an item. Every transaction touching execution + outbox +
//! delivery locks them in that order. Runner claim remains the binding point.

use chrono::{Duration, Utc};
use sqlx::PgPool;
use std::time::Duration as StdDuration;
use uuid::Uuid;

use crate::identity::DataDispatchPolicy;

const LEASE_SECONDS: i64 = 30;
const MAX_ATTEMPTS: i32 = 100;
const MAX_AGE_HOURS: i64 = 24;
const IDLE_SLEEP: StdDuration = StdDuration::from_millis(500);

/// Start the process-local allocator loop. Database state remains authoritative.
pub fn spawn_allocator_worker(
    pool: PgPool,
    policy: DataDispatchPolicy,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let worker_id = Uuid::new_v4();
        tracing::info!(%worker_id, "SEM delivery allocator started");
        loop {
            let missing_outbox = match reconcile_one_missing_outbox(&pool).await {
                Ok(value) => value,
                Err(error) => {
                    tracing::error!(%error, "missing allocation outbox reconciliation failed");
                    false
                }
            };
            let stale_delivery = match reconcile_one_stale_queued(&pool, policy).await {
                Ok(value) => value,
                Err(error) => {
                    tracing::error!(%error, "stale queued delivery reconciliation failed");
                    false
                }
            };
            let progressed = missing_outbox || stale_delivery;
            let allocated = match allocate_one(&pool, policy, worker_id).await {
                Ok(value) => value,
                Err(error) => {
                    tracing::error!(%error, "SEM delivery allocation failed");
                    false
                }
            };
            if !progressed && !allocated {
                tokio::time::sleep(IDLE_SLEEP).await;
            }
        }
    })
}

/// Lease and process at most one outbox item. Public for deterministic integration tests.
pub async fn allocate_one(
    pool: &PgPool,
    policy: DataDispatchPolicy,
    worker_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let Some(execution_id) = lease_next(pool, worker_id).await? else {
        return Ok(false);
    };
    process_leased(pool, policy, worker_id, execution_id).await?;
    Ok(true)
}

/// Lease exactly one leaseable outbox item. Attempt-counting rule (BUG-05):
/// `attempt_count` increments exactly once per successful lease acquisition
/// here — including the takeover of an expired lease left by a crashed worker,
/// because every takeover begins a real processing attempt. Lease-contention
/// losers never touch the row (`FOR UPDATE SKIP LOCKED`), and `dead`,
/// `completed` and `cancelled` items are never leased again, so those states
/// can never double-increment. Backoff delay and the dead-letter terminal state
/// are derived from this counter in `schedule_retry`.
async fn lease_next(pool: &PgPool, worker_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let execution_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT execution_id FROM execution_allocation_outbox \
         WHERE ((state IN ('pending', 'retry_wait') AND next_attempt_at <= now()) \
             OR (state = 'leased' AND lease_expires_at <= now())) \
         ORDER BY next_attempt_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(execution_id) = execution_id else {
        tx.commit().await?;
        return Ok(None);
    };
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'leased', attempt_count = attempt_count + 1, lease_owner = $2, \
         lease_expires_at = now() + ($3 * interval '1 second'), updated_at = now() \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .bind(worker_id)
    .bind(LEASE_SECONDS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(execution_id))
}

async fn process_leased(
    pool: &PgPool,
    policy: DataDispatchPolicy,
    worker_id: Uuid,
    execution_id: Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;

    // Global lock order: execution → outbox → delivery.
    let execution = sqlx::query_as::<
        _,
        (
            String,
            Option<i64>,
            Option<Uuid>,
            Option<Uuid>,
            String,
            String,
            String,
            Option<Uuid>,
        ),
    >(
        "SELECT infrastructure_state, binding_epoch, runner_id, release_id, \
         prompt_content_type, prompt_body, harness_profile, correlation_id \
         FROM execution WHERE execution_id = $1 FOR UPDATE",
    )
    .bind(execution_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((
        infrastructure_state,
        binding_epoch,
        _runner_id,
        release_id,
        content_type,
        prompt,
        harness,
        correlation_id,
    )) = execution
    else {
        sqlx::query(
            "UPDATE execution_allocation_outbox SET state = 'dead', last_error_code = 'EXECUTION_MISSING', \
             lease_owner = NULL, lease_expires_at = NULL, updated_at = now() \
             WHERE execution_id = $1 AND state = 'leased' AND lease_owner = $2",
        )
        .bind(execution_id)
        .bind(worker_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(());
    };

    let outbox = sqlx::query_as::<_, (String, Option<Uuid>, i32, chrono::DateTime<Utc>)>(
        "SELECT state, lease_owner, attempt_count, created_at \
         FROM execution_allocation_outbox WHERE execution_id = $1 FOR UPDATE",
    )
    .bind(execution_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((state, lease_owner, attempts, created_at)) = outbox else {
        tx.rollback().await.ok();
        return Ok(());
    };
    if state != "leased" || lease_owner != Some(worker_id) {
        tx.rollback().await.ok();
        return Ok(());
    }

    if release_id.is_some()
        || binding_epoch.is_some()
        || _runner_id.is_some()
        || infrastructure_state != "accepted"
    {
        sqlx::query(
            "UPDATE execution_allocation_outbox SET state = 'cancelled', lease_owner = NULL, \
             lease_expires_at = NULL, updated_at = now() WHERE execution_id = $1",
        )
        .bind(execution_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(());
    }

    if prompt.len() as i64 > policy.prompt_max_bytes {
        sqlx::query(
            "UPDATE execution_allocation_outbox SET state = 'dead', \
             last_error_code = 'PROMPT_TOO_LARGE', lease_owner = NULL, lease_expires_at = NULL, \
             updated_at = now() WHERE execution_id = $1",
        )
        .bind(execution_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(());
    }

    let candidate = select_candidate(&mut tx, policy).await?;
    let Some((computer_id, runner_id)) = candidate else {
        schedule_retry(
            &mut tx,
            execution_id,
            attempts,
            created_at,
            "NO_ELIGIBLE_COMPUTER",
        )
        .await?;
        tx.commit().await?;
        return Ok(());
    };

    // V1 has no post-bind rebind. A pre-claim replacement is still the first
    // possible binding, so its proposed binding epoch remains 1. delivery_id
    // distinguishes the retracted allocation attempt from its replacement.
    let inserted = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, correlation_id, state) \
         VALUES ($1, $2, $3, $4, 1, $5, $6, $7, $8, 'queued') \
         ON CONFLICT (computer_id) WHERE state IN ('queued', 'delivered', 'receipt_accepted') \
         DO NOTHING RETURNING delivery_id",
    )
    .bind(Uuid::new_v4())
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .bind(harness)
    .bind(content_type)
    .bind(prompt)
    .bind(correlation_id)
    .fetch_optional(&mut *tx)
    .await?;

    if inserted.is_none() {
        schedule_retry(
            &mut tx,
            execution_id,
            attempts,
            created_at,
            "COMPUTER_SLOT_OCCUPIED",
        )
        .await?;
    } else {
        sqlx::query(
            "UPDATE execution_allocation_outbox SET state = 'completed', \
             completed_at = now(), last_error_code = NULL, lease_owner = NULL, lease_expires_at = NULL, \
             updated_at = now() WHERE execution_id = $1",
        )
        .bind(execution_id)
        .execute(&mut *tx)
        .await?;
        tracing::info!(%execution_id, %computer_id, %runner_id, "SEM execution provisionally allocated");
    }
    tx.commit().await?;
    Ok(())
}

async fn select_candidate(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    policy: DataDispatchPolicy,
) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    let liveness_floor = Utc::now() - Duration::seconds(policy.liveness_seconds);
    let resource_floor = Utc::now() - Duration::seconds(policy.resource_ttl_seconds);
    sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT c.computer_id, r.runner_id \
         FROM computer c JOIN runner r ON r.computer_id = c.computer_id \
         JOIN runner_heartbeat_state h ON h.runner_id = r.runner_id \
         WHERE c.status = 'active' AND r.status = 'active' \
           AND h.accepting_work AND NOT h.draining \
           AND h.last_beat_at > $1 \
           AND h.supervisor_state IN ('healthy', 'degraded') \
           AND EXISTS (SELECT 1 FROM runner_resource_report rr \
               WHERE rr.runner_id = r.runner_id AND rr.received_at > $2) \
           AND NOT EXISTS (SELECT 1 FROM execution_delivery d \
               WHERE d.computer_id = c.computer_id \
                 AND d.state IN ('queued', 'delivered', 'receipt_accepted')) \
           AND NOT EXISTS (SELECT 1 FROM execution_delivery ad \
               JOIN execution_observation u ON u.delivery_id = ad.delivery_id \
                   AND u.observation_type = 'uncertain' \
               WHERE ad.runner_id = r.runner_id \
                 AND ad.state IN ('delivered', 'receipt_accepted') \
                 AND NOT EXISTS (SELECT 1 FROM execution_observation res \
                     WHERE res.delivery_id = ad.delivery_id \
                       AND res.observation_type IN ('started', 'exited') \
                       AND (res.received_at, res.observation_id) > (u.received_at, u.observation_id))) \
         ORDER BY c.created_at, r.created_at, c.computer_id LIMIT 1",
    )
    .bind(liveness_floor)
    .bind(resource_floor)
    .fetch_optional(&mut **tx)
    .await
}

async fn schedule_retry(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    execution_id: Uuid,
    attempts: i32,
    created_at: chrono::DateTime<Utc>,
    reason: &str,
) -> Result<(), sqlx::Error> {
    let next_attempt = attempts;
    let expired = created_at < Utc::now() - Duration::hours(MAX_AGE_HOURS);
    let terminal = next_attempt >= MAX_ATTEMPTS || expired;
    let delay = 2_i64.pow(next_attempt.min(6) as u32).min(60);
    let state = if terminal { "dead" } else { "retry_wait" };
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = $2, attempt_count = $3, \
         next_attempt_at = now() + ($4 * interval '1 second'), last_error_code = $5, \
         lease_owner = NULL, lease_expires_at = NULL, updated_at = now() \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .bind(state)
    .bind(next_attempt)
    .bind(delay)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    if terminal {
        tracing::error!(
            %execution_id,
            attempts = next_attempt,
            reason,
            "SEM execution allocation moved to dead-letter state"
        );
    } else {
        tracing::warn!(
            %execution_id,
            attempts = next_attempt,
            retry_after_seconds = delay,
            reason,
            "SEM execution allocation will retry"
        );
    }
    Ok(())
}

/// Repair accepted executions that predate the allocator rollout or whose
/// allocation intent was lost before D-1. This covers the schema-first rolling
/// upgrade window where an old SEM binary can still accept work without writing
/// the new outbox. It is idempotent and never creates work for bound/released or
/// already-deliverable executions.
pub async fn reconcile_one_missing_outbox(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query_scalar::<_, Uuid>(
        "WITH candidate AS ( \
         SELECT e.execution_id, EXISTS (SELECT 1 FROM execution_delivery d \
             WHERE d.execution_id = e.execution_id \
               AND d.state IN ('queued', 'delivered', 'receipt_accepted')) AS has_delivery \
         FROM execution e \
         WHERE e.infrastructure_state = 'accepted' \
           AND e.binding_epoch IS NULL AND e.runner_id IS NULL AND e.release_id IS NULL \
           AND NOT EXISTS (SELECT 1 FROM execution_allocation_outbox o \
               WHERE o.execution_id = e.execution_id) \
         ORDER BY e.observed_at, e.execution_id LIMIT 1 FOR UPDATE OF e SKIP LOCKED \
     ) \
     INSERT INTO execution_allocation_outbox (execution_id, state, completed_at) \
     SELECT execution_id, CASE WHEN has_delivery THEN 'completed' ELSE 'pending' END, \
         CASE WHEN has_delivery THEN now() ELSE NULL END \
     FROM candidate \
     ON CONFLICT (execution_id) DO NOTHING RETURNING execution_id",
    )
    .fetch_optional(pool)
    .await?;
    if let Some(execution_id) = inserted {
        tracing::warn!(%execution_id, "repaired missing SEM allocation outbox item");
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Retract one queued delivery whose Computer/Runner no longer satisfies the
/// claim-time admission predicate. Claim and reallocation serialize on execution.
pub async fn reconcile_one_stale_queued(
    pool: &PgPool,
    policy: DataDispatchPolicy,
) -> Result<bool, sqlx::Error> {
    let liveness_floor = Utc::now() - Duration::seconds(policy.liveness_seconds);
    let resource_floor = Utc::now() - Duration::seconds(policy.resource_ttl_seconds);
    let candidate = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT d.execution_id, d.delivery_id FROM execution_delivery d \
         JOIN execution e ON e.execution_id = d.execution_id \
         WHERE d.state = 'queued' AND e.infrastructure_state = 'accepted' \
           AND e.binding_epoch IS NULL AND e.runner_id IS NULL AND e.release_id IS NULL \
           AND NOT EXISTS (SELECT 1 FROM computer c JOIN runner r ON r.computer_id = c.computer_id \
               JOIN runner_heartbeat_state h ON h.runner_id = r.runner_id \
               WHERE c.computer_id = d.computer_id AND r.runner_id = d.runner_id \
                 AND c.status = 'active' AND r.status = 'active' \
                 AND h.accepting_work AND NOT h.draining \
                 AND h.last_beat_at > $1 AND h.supervisor_state IN ('healthy', 'degraded') \
                 AND octet_length(d.prompt_body) <= $3 \
                 AND EXISTS (SELECT 1 FROM runner_resource_report rr \
                     WHERE rr.runner_id = r.runner_id AND rr.received_at > $2) \
                 AND NOT EXISTS (SELECT 1 FROM execution_delivery ad \
                     JOIN execution_observation u ON u.delivery_id = ad.delivery_id \
                         AND u.observation_type = 'uncertain' \
                     WHERE ad.runner_id = r.runner_id \
                       AND ad.state IN ('delivered', 'receipt_accepted') \
                       AND NOT EXISTS (SELECT 1 FROM execution_observation res \
                           WHERE res.delivery_id = ad.delivery_id \
                             AND res.observation_type IN ('started', 'exited') \
                             AND (res.received_at, res.observation_id) > (u.received_at, u.observation_id)))) \
         ORDER BY d.created_at LIMIT 1",
    )
    .bind(liveness_floor)
    .bind(resource_floor)
    .bind(policy.prompt_max_bytes)
    .fetch_optional(pool)
    .await?;
    let Some((execution_id, delivery_id)) = candidate else {
        return Ok(false);
    };

    let mut tx = pool.begin().await?;
    let execution = sqlx::query_as::<_, (Option<i64>, Option<Uuid>, Option<Uuid>, String)>(
        "SELECT binding_epoch, release_id, runner_id, infrastructure_state FROM execution \
         WHERE execution_id = $1 FOR UPDATE",
    )
    .bind(execution_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((binding_epoch, release_id, runner_id, state)) = execution else {
        tx.rollback().await.ok();
        return Ok(false);
    };
    let outbox_state = sqlx::query_scalar::<_, String>(
        "SELECT state FROM execution_allocation_outbox WHERE execution_id = $1 FOR UPDATE",
    )
    .bind(execution_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(outbox_state) = outbox_state else {
        tx.rollback().await.ok();
        return Ok(false);
    };
    let delivery_state = sqlx::query_scalar::<_, String>(
        "SELECT state FROM execution_delivery WHERE delivery_id = $1 FOR UPDATE",
    )
    .bind(delivery_id)
    .fetch_optional(&mut *tx)
    .await?;
    if binding_epoch.is_some()
        || runner_id.is_some()
        || release_id.is_some()
        || state != "accepted"
        || outbox_state != "completed"
        || delivery_state.as_deref() != Some("queued")
    {
        tx.rollback().await.ok();
        return Ok(false);
    }

    sqlx::query(
        "UPDATE execution_delivery SET state = 'retracted' \
         WHERE delivery_id = $1 AND state = 'queued'",
    )
    .bind(delivery_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'retry_wait', next_attempt_at = now(), \
         completed_at = NULL, last_error_code = 'ALLOCATED_RUNNER_NO_LONGER_ELIGIBLE', \
         lease_owner = NULL, lease_expires_at = NULL, updated_at = now() WHERE execution_id = $1",
    )
    .bind(execution_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::warn!(%execution_id, %delivery_id, "stale queued delivery retracted for safe pre-claim reallocation");
    Ok(true)
}
