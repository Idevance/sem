-- 0015: allow append-only Computer deletion audit (computer.deleted).
-- DEV-TASK-145 T-2: admin `computer delete` writes an identity audit event
-- (actor = --operator) when an orphan computer is removed. Existing audit
-- rows are untouched; this only widens the action allow-list
-- (0007/0008/0010 precedent). 0005 runtime role boundary: constraint swap
-- adds no object, no new GRANT needed.
ALTER TABLE identity_audit_event
    DROP CONSTRAINT identity_audit_event_action_check;

ALTER TABLE identity_audit_event
    ADD CONSTRAINT identity_audit_event_action_check CHECK (action IN (
        'computer.created',
        'computer.deleted',
        'enrollment.issued',
        'enrollment.revoked',
        'enrollment.redeemed',
        'runner.enrolled',
        'runner.authenticated',
        'runner.key_rotated',
        'runner.key_recovered',
        'runner.revoked',
        'data_session.issued',
        'data_session.revoked'
    ));
