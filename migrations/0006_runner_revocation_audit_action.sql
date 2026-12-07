-- 0006: allow append-only Runner generation revocation receipts.
-- Existing audit rows are untouched; this only widens the action allow-list.
ALTER TABLE identity_audit_event
    DROP CONSTRAINT identity_audit_event_action_check;

ALTER TABLE identity_audit_event
    ADD CONSTRAINT identity_audit_event_action_check CHECK (action IN (
        'computer.created',
        'enrollment.issued',
        'enrollment.revoked',
        'enrollment.redeemed',
        'runner.enrolled',
        'runner.authenticated',
        'runner.key_rotated',
        'runner.key_recovered',
        'runner.revoked'
    ));
