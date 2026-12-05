-- 0008: 数据通道 R2 整改（docs/reviews/SEM_SECURITY_REVIEW.md）。
-- 1) R2-06：observation 的 started 形态 CHECK 补齐——started 除 exit_kind
--    外还必须拒绝 exit_code / exit_signal 数值列（R1-06：直接 SQL 可写入
--    started + exit_code 绕过原约束；HTTP 路径本就被 DTO+validator 拦住，
--    DB CHECK 的职责是独立守住不变量）。
-- 2) R2-08：identity_audit_event.action CHECK 扩展 'data_session.revoked'
--    （admin revoke-session CLI 的追加式审计动作；沿用 0006/0007 的
--    先删后建模式，数据不受影响，0004 追加式保护触发器不受影响）。

ALTER TABLE execution_observation
    DROP CONSTRAINT ck_observation_started;
ALTER TABLE execution_observation
    ADD CONSTRAINT ck_observation_started CHECK (
        observation_type != 'started'
        OR (process_identity IS NOT NULL AND exit_kind IS NULL
            AND exit_code IS NULL AND exit_signal IS NULL)
    );

ALTER TABLE identity_audit_event
    DROP CONSTRAINT identity_audit_event_action_check;
ALTER TABLE identity_audit_event
    ADD CONSTRAINT identity_audit_event_action_check
    CHECK (action IN (
        'computer.created',
        'enrollment.issued',
        'enrollment.revoked',
        'enrollment.redeemed',
        'runner.enrolled',
        'runner.authenticated',
        'runner.key_rotated',
        'runner.key_recovered',
        'data_session.issued',
        'data_session.revoked'
    ));

-- 0005 运行时角色边界：约束替换不涉及新对象，无需新的 GRANT。
