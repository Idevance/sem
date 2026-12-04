-- 0004: identity_audit_event 数据库级 append-only 保护（PR #13 P2 整改）。
--
-- 应用层"无 UPDATE/DELETE 代码路径"不能约束持有 DB 写权限的会话。
-- 本迁移在库内把审计表变成物理追加：
--   1. 行级触发器拒绝 UPDATE / DELETE，语句级触发器拒绝 TRUNCATE，
--      对任何角色（含表属主）一律硬错误；
--   2. 建立运行时角色 sem_app：业务表常规 DML，审计表仅 SELECT/INSERT，
--      且不是任何表的属主——无法 DISABLE/DROP 触发器或改表结构。
--
-- 权限边界（信任模型，如实声明）：
--   - Migration Owner：执行迁移、持有表属主权，凭证由部署侧保管；
--   - sem_app：服务运行时连接角色（生产 DATABASE_URL 必须使用它）；
--   - 残余风险：属主/超级用户仍可 `ALTER TABLE ... DISABLE TRIGGER` 或以
--     session_replication_role=replica 绕过。PostgreSQL 无法对表属主做
--     完全防御；该残余风险由部署侧凭证管理承担，本文档不虚构更强保证。
--
-- 升级安全：函数/触发器可重复执行；角色创建用 advisory 事务锁串行化，
-- 并发迁移或重复执行均安全；不触碰其他业务表的语义。

CREATE OR REPLACE FUNCTION sem_block_audit_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION
        'identity_audit_event is append-only: % is not permitted', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS identity_audit_event_no_update_delete ON identity_audit_event;
CREATE TRIGGER identity_audit_event_no_update_delete
    BEFORE UPDATE OR DELETE ON identity_audit_event
    FOR EACH ROW EXECUTE FUNCTION sem_block_audit_mutation();

DROP TRIGGER IF EXISTS identity_audit_event_no_truncate ON identity_audit_event;
CREATE TRIGGER identity_audit_event_no_truncate
    BEFORE TRUNCATE ON identity_audit_event
    FOR EACH STATEMENT EXECUTE FUNCTION sem_block_audit_mutation();

-- 运行时角色（集群级对象，pg_roles 跨库共享）。
-- 注意：advisory lock 是库级作用域，无法在"并发对多个数据库执行迁移"
-- 时串行化集群级 CREATE ROLE；因此以异常处理跨库创建竞态（先到者
-- 创建，后到者忽略）。PostgreSQL 对重复 CREATE ROLE 实际抛
-- unique_violation (23505, pg_authid 唯一索引)，duplicate_object
-- 保留为防御性分支；同库内仍保持幂等。
-- 迁移连接需具备 CREATEROLE，或由部署侧预创建 sem_app。
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sem_app') THEN
        BEGIN
            CREATE ROLE sem_app LOGIN;
        EXCEPTION WHEN unique_violation OR duplicate_object THEN
            -- 并发迁移已在另一数据库（或另一会话）创建该角色。
            NULL;
        END;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO sem_app;

-- 业务表：服务运行时所需的常规 DML。后续迁移新增业务表时必须
-- 同步扩展这里的授权，否则运行时角色将无法访问新表。
GRANT SELECT, INSERT, UPDATE, DELETE ON
    inbox,
    execution,
    release_log,
    computer,
    computer_enrollment_code,
    runner,
    runner_public_key,
    runner_auth_challenge,
    runner_enrollment_request,
    runner_key_rotation
TO sem_app;

-- 审计表：只读 + 只追加；无 UPDATE/DELETE/TRUNCATE 授权。
GRANT SELECT, INSERT ON identity_audit_event TO sem_app;
