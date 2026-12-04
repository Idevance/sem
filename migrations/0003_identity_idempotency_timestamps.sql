-- 0003: Preserve immutable operation timestamps in idempotency receipts.
-- A retry after a lost response must return the original semantic result, not
-- a timestamp sampled when the replay request happens to arrive.

ALTER TABLE runner_enrollment_request
    ADD COLUMN enrolled_at TIMESTAMPTZ;

UPDATE runner_enrollment_request AS request
SET enrolled_at = runner.created_at
FROM runner
WHERE runner.runner_id = request.runner_id;

ALTER TABLE runner_enrollment_request
    ALTER COLUMN enrolled_at SET NOT NULL;

ALTER TABLE runner_key_rotation
    ADD COLUMN rotated_at TIMESTAMPTZ;

UPDATE runner_key_rotation
SET rotated_at = created_at;

ALTER TABLE runner_key_rotation
    ALTER COLUMN rotated_at SET NOT NULL;
