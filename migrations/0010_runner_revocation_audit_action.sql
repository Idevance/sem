-- 0010: allow append-only Runner generation revocation receipts (runner.revoked).
-- Existing audit rows are untouched; this only widens the action allow-list.
-- 0007/0008 已把 data_session.* 并入 CHECK；本迁移在其基础上追加 'runner.revoked'，
-- 取代 PR 分支原 0006（编号与 0006_runner_data_channel.sql 冲突，且缺 data_session 动作）。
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
        'runner.revoked',
        'data_session.issued',
        'data_session.revoked'
    ));

-- 0005 运行时角色边界：约束替换不涉及新对象，无需新的 GRANT。
