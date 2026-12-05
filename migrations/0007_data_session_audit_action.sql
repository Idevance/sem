-- 0007: identity_audit_event.action CHECK 扩展 'data_session.issued'。
-- 数据通道会话签发（协议 docs/protocol/RUNNER-SEM-DATA-CHANNEL-V1-DRAFT.md §6）
-- 与身份操作共用同一张追加式审计表（决策简报 §0：复用既有审计，不重复建设）。
-- 0002 的 CHECK 约束不可直接 ALTER，沿用 0006 对 purpose CHECK 的先删后建模式；
-- 数据不受影响。追加式保护（0004 触发器）不受此变更影响。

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
        'data_session.issued'
    ));

-- 0005 运行时角色边界：审计表对 sem_app 仅 SELECT/INSERT（0004 已授），
-- 本迁移只替换约束，无需新的 GRANT。
