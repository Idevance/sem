-- Bounded challenge issuance rate limits and retention maintenance.
-- The rate bucket is per known ComputerId; edge/IP limits remain an ingress responsibility.
CREATE TABLE runner_challenge_rate_limit (
    computer_id      UUID PRIMARY KEY REFERENCES computer(computer_id) ON DELETE CASCADE,
    window_started_at TIMESTAMPTZ NOT NULL,
    request_count    SMALLINT NOT NULL CHECK (request_count BETWEEN 1 AND 11)
);

CREATE INDEX idx_runner_auth_challenge_expiry
    ON runner_auth_challenge(expires_at);

-- Delete at most 1,000 expired challenges per invocation so cleanup never
-- monopolizes the table or creates an unbounded maintenance transaction.
CREATE OR REPLACE FUNCTION sem_cleanup_expired_runner_challenges()
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    WITH victims AS (
        SELECT challenge_id
        FROM runner_auth_challenge
        WHERE expires_at < clock_timestamp() - INTERVAL '1 day'
        ORDER BY expires_at
        LIMIT 1000
        FOR UPDATE SKIP LOCKED
    )
    DELETE FROM runner_auth_challenge AS challenge
    USING victims
    WHERE challenge.challenge_id = victims.challenge_id;

    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;

COMMENT ON FUNCTION sem_cleanup_expired_runner_challenges() IS
    'Bounded retention cleanup; invoke periodically (recommended every 5 minutes) from the deployment scheduler until it returns 0.';
