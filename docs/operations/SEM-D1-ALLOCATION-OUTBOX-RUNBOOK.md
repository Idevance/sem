# SEM D-1 Allocation Outbox Operator Runbook

- Status: Proposed operational procedure for SEM-D1-IMPLEMENT-001
- Scope: allocation outbox only; no Runner or AI-PM business state mutation
- Related migration: 0009_execution_allocation_outbox.sql

## 1. State meanings

| State | Meaning | Operator action |
|---|---|---|
| pending | Durable allocation intent not yet leased | Normally none |
| leased | Worker owns a short lease | Wait for lease expiry or inspect worker health |
| retry_wait | No eligible Computer/Runner or transient slot conflict | Restore eligible capacity; worker retries automatically |
| completed | A queued delivery was created | No action unless delivery becomes stale; worker may safely retract/requeue before claim |
| cancelled | Execution was released, bound/terminal, or otherwise fenced from allocation | Never requeue |
| dead | Retry age/attempt threshold exhausted, or invariant failure | Investigate; manual retry only after all safety checks below |

The outbox is infrastructure state. It is not an AI-PM business Run status and does not authorize a new execution attempt.

## 2. Read-only backlog inspection

Pending/retry/lease age:

~~~sql
SELECT state,
       count(*) AS items,
       min(created_at) AS oldest_created_at,
       max(attempt_count) AS max_attempts
FROM execution_allocation_outbox
GROUP BY state
ORDER BY state;
~~~

Dead-letter detail:

~~~sql
SELECT o.execution_id,
       o.attempt_count,
       o.last_error_code,
       o.created_at,
       o.updated_at,
       e.infrastructure_state,
       e.runner_id,
       e.binding_epoch,
       e.release_id
FROM execution_allocation_outbox o
JOIN execution e USING (execution_id)
WHERE o.state = 'dead'
ORDER BY o.updated_at;
~~~

Stale queued delivery inspection:

~~~sql
SELECT d.delivery_id, d.execution_id, d.computer_id, d.runner_id,
       d.binding_epoch, d.created_at
FROM execution_delivery d
JOIN execution e USING (execution_id)
WHERE d.state = 'queued'
  AND e.infrastructure_state = 'accepted'
  AND e.binding_epoch IS NULL
  AND e.release_id IS NULL
ORDER BY d.created_at;
~~~

## 3. Dead-item retry safety gate

A dead item may be retried only if every condition is verified:

1. Execution still has infrastructure_state = accepted.
2. execution.runner_id IS NULL and execution.binding_epoch IS NULL.
3. execution.release_id IS NULL.
4. No unresolved uncertain observation or process outcome exists for the relevant Runner/execution.
5. No non-terminal delivery exists for the execution or selected Computer.
6. The original execution request remains valid; do not create a new execution_id or business attempt.
7. At least one active Computer/Runner satisfies the current claim-time admission requirements.
8. The reason for dead-lettering is understood and corrected.

Never requeue cancelled, bound, released, uncertain, or terminal execution work. Never reset or decrement a binding epoch. Never edit a delivery row to make it claimable.

## 4. Controlled retry transaction

After the safety gate is independently reviewed, bind the target execution UUID as PostgreSQL parameter $1 and requeue only the existing outbox item. The statement below is a template for an authorized operator transaction; it is not an automated endpoint and must not be run without the checks above.

~~~sql
BEGIN;

SELECT execution_id
FROM execution
WHERE execution_id = $1
  AND infrastructure_state = 'accepted'
  AND runner_id IS NULL
  AND binding_epoch IS NULL
  AND release_id IS NULL
FOR UPDATE;

SELECT state
FROM execution_allocation_outbox
WHERE execution_id = $1
FOR UPDATE;

UPDATE execution_allocation_outbox
SET state = 'pending',
    attempt_count = 0,
    next_attempt_at = now(),
    lease_owner = NULL,
    lease_expires_at = NULL,
    completed_at = NULL,
    last_error_code = NULL,
    updated_at = now()
WHERE execution_id = $1
  AND state = 'dead';

COMMIT;
~~~

If the first SELECT returns no execution row, the retry is forbidden. If the outbox update affects zero rows, do not force it. Record the operator identity, reason and change ticket in the incident/audit system.

## 5. Rollback

1. Stop or disable the allocator worker through the supported service configuration.
2. Retain outbox, Inbox, execution and delivery rows.
3. Do not delete committed deliveries, reset binding fields, decrement epochs or remove release fences.
4. Roll application code back only after confirming the old binary tolerates the additive migration.
5. Any destructive cleanup or schema rollback requires a separate reviewed migration.

## 6. Current limitations

- D-1 uses tracing logs and database backlog inspection; a dedicated metrics/exporter and authenticated operator retry command are follow-up work.
- No production deployment or migration has been performed by this task.
- Capability and supervision-mode matching remain explicitly deferred.
