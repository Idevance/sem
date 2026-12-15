-- 0009: durable Platform acceptance → Runner delivery allocation bridge.
-- Outbox is SEM infrastructure state only. A queued delivery is provisional;
-- execution.binding_epoch/runner_id remain NULL until Runner claim commits.

ALTER TABLE inbox
    ADD COLUMN payload_hash BYTEA
    CHECK (payload_hash IS NULL OR octet_length(payload_hash) = 32);

CREATE TABLE execution_allocation_outbox (
    execution_id UUID PRIMARY KEY REFERENCES execution(execution_id),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'leased', 'retry_wait', 'completed', 'cancelled', 'dead')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_owner UUID,
    lease_expires_at TIMESTAMPTZ,
    last_error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT ck_allocation_outbox_lease CHECK (
        (state = 'leased' AND lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR
        (state <> 'leased' AND lease_owner IS NULL AND lease_expires_at IS NULL)
    ),
    CONSTRAINT ck_allocation_outbox_completed CHECK (
        (state = 'completed') = (completed_at IS NOT NULL)
    )
);

CREATE INDEX idx_allocation_outbox_pending
    ON execution_allocation_outbox(next_attempt_at, created_at)
    WHERE state IN ('pending', 'retry_wait');

CREATE INDEX idx_allocation_outbox_expired_lease
    ON execution_allocation_outbox(lease_expires_at, created_at)
    WHERE state = 'leased';

CREATE INDEX idx_execution_allocation_candidates
    ON execution(observed_at, execution_id)
    WHERE infrastructure_state = 'accepted'
      AND binding_epoch IS NULL
      AND runner_id IS NULL
      AND release_id IS NULL;

-- Upgrade backfill: every currently accepted, unbound and unreleased execution
-- must enter the durable allocation queue. An execution that already carries an
-- active delivery (queued/delivered/receipt_accepted) is backfilled as
-- completed so the allocator never duplicates its delivery; only terminal
-- deliveries (retracted/failed) leave the execution allocatable again.
-- No delivery is created by migration.
INSERT INTO execution_allocation_outbox (execution_id, state, completed_at)
SELECT e.execution_id,
       CASE WHEN EXISTS (SELECT 1 FROM execution_delivery d
           WHERE d.execution_id = e.execution_id
             AND d.state IN ('queued', 'delivered', 'receipt_accepted'))
       THEN 'completed' ELSE 'pending' END,
       CASE WHEN EXISTS (SELECT 1 FROM execution_delivery d
           WHERE d.execution_id = e.execution_id
             AND d.state IN ('queued', 'delivered', 'receipt_accepted'))
       THEN now() ELSE NULL END
FROM execution e
WHERE e.infrastructure_state = 'accepted'
  AND e.binding_epoch IS NULL
  AND e.runner_id IS NULL
  AND e.release_id IS NULL
ON CONFLICT (execution_id) DO NOTHING;

-- 0005's dynamic privilege sweep ran before this table existed. Apply its exact
-- runtime business-table privilege shape to the newly introduced table.
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE execution_allocation_outbox TO sem_app;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
    ON TABLE execution_allocation_outbox FROM PUBLIC;

COMMENT ON TABLE execution_allocation_outbox IS
    'Durable asynchronous allocation intent for accepted SEM executions; it is infrastructure state, not an execution binding.';
COMMENT ON COLUMN execution_allocation_outbox.attempt_count IS
    'Number of allocator attempts; also distinguishes pre-claim allocation retries without advancing binding_epoch.';
COMMENT ON COLUMN inbox.payload_hash IS
    'SHA-256 of RFC 8785 canonical semantic ExecutionRequest payload; NULL only for pre-0009 legacy rows until first duplicate retry backfills it.';
COMMENT ON COLUMN execution_delivery.binding_epoch IS
    'Provisional first-binding token while queued. D-1 V1 uses epoch 1; it becomes the current execution binding only when Runner claim commits. Safe pre-claim replacement retains epoch 1 and receives a new delivery_id.';
