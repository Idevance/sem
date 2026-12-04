-- 0005: 运行时角色边界收敛与验证（IR-01 / 独立评审整改 R2；R2.1 强化账本与
--       PUBLIC 有效权限）。
--
-- 0004 建立了 append-only 审计与 sem_app 运行时角色，但只做 GRANT，不做验证：
-- 对**预先存在**的 sem_app（升级场景）或手工授权过的集群，危险属性、
-- 角色成员、对象属主、超额授权都可能原样留存，审计保护可被绕过。
-- 本迁移把边界变成"库内可验证的不变量"：
--   1. 收敛（只触碰 sem_app / PUBLIC 在**本库 SEM 自有对象**上的授权，以及
--      0004 定义的保护触发器；不修改其他业务角色的任何授权）：
--        - 保护触发器强制 ENABLE ALWAYS，缺失则按 0004 的定义重建；
--        - 审计表（含列级）授权收敛为 sem_app 恰好 {SELECT, INSERT}，
--          PUBLIC 一律无授权；
--        - 业务表（**动态枚举** public schema 的用户表，普通表与分区表，
--          不含审计表与迁移账本）：sem_app 授权收敛为恰好
--          {SELECT, INSERT, UPDATE, DELETE}（全撤再授，剥除 grant option 与
--          列级授权）；PUBLIC 只撤销**写权限**（INSERT/UPDATE/DELETE/TRUNCATE/
--          REFERENCES/TRIGGER）与 grant option，保留既有只读访问——运行时
--          白名单的写面不得经 PUBLIC 间接流入，而 PUBLIC 只读不属于该写面；
--        - 撤销 sem_app 在 public schema 的 CREATE；
--        - 迁移账本 _sqlx_migrations：sem_app 与 PUBLIC **全撤**（表级 + 列级
--          + grant option）后仅授 sem_app SELECT——运行时角色对账本只读。
--   2. 验证（sem_verify_runtime_role_boundary，SECURITY INVOKER，可独立调用）。
--      迁移末尾对 sem_app 断言；不满足即整体回滚（fail-closed，无部分收敛）。
--
-- 验证的关键语义（R2.1）：有效权限 = sem_app 直接授权 ∪ PUBLIC 授权
-- （PUBLIC 的权限对所有角色生效，是真实的间接授权面）∪ 经角色成员关系的
-- 继承面（成员关系本身被 B4 禁止）。只检查 has_table_privilege(role,...)
-- 会漏掉 PUBLIC 与 grant option，本迁移逐项检查 aclexplode 的实际 ACL。
--
-- fail-closed（不自动修复，必须操作员介入）的情形：
--   - 危险角色属性（SUPERUSER/CREATEDB/CREATEROLE/REPLICATION/BYPASSRLS/不可登录）：
--     集群级，ALTER ROLE 影响该角色在所有库的身份；
--   - 角色成员关系（任何 INHERIT/SET 途径的继承面）：集群级；
--   - 拥有任何用户 schema 对象（表/函数/schema/类型，含迁移账本与审计表）：
--     可能承载他人数据，自动 REASSIGN 会掩盖严重的授权事故；
--   - PUBLIC 对 public schema 的 CREATE：影响本库所有角色，必须操作员确认；
--   - default ACL（未来新建对象将自动授予 sem_app/PUBLIC）：语义取决于创建者，
--     不能静默改写；
--   - session_replication_role 被固定（角色级 / 本库级 / 参数授权）：replica 模式
--     会禁用普通触发器，等于给所有角色开后门；
--   - 收敛性 REVOKE/GRANT 本身失败（如迁移连接不是目标表属主）：语句直接报错，
--     整个迁移回滚，不会静默放行。
--   每条错误信息都带 remediation 提示，修复后重跑迁移即可。
--
-- 范围与限制（如实声明）：
--   - 序列（serial/identity 的支持对象）不在收敛与验证范围内：当前 schema 的
--     主键全部为 UUID 默认值，不存在用户序列；未来引入序列的迁移必须同步
--     扩展本迁移的收敛与验证；
--   - 视图 / 物化视图 / 外部表不在枚举范围（relkind 限 'r'/'p'），引入时同理；
--   - 在同一数据库、同一 schema 混布无关应用的表不是受支持的部署拓扑
--     （见 README"SEM 私有持久化"）；升级前可用
--     `sem-server admin identity runtime-role verify` 与 §五 的 SQL 预检。
--
-- 升级安全：函数 / 触发器 / REVOKE / GRANT 全部幂等；整个迁移在单事务内，
-- 任何验证失败都会回滚到迁移前的状态。0001–0004 的对象定义不被改变
-- （触发器重建使用与 0004 完全相同的函数体与触发器定义）。
-- 对 PG15+ 额外检查 pg_parameter_acl（PG14 无此目录，自动跳过）。
-- R2.1 说明：本迁移在 Draft 阶段（无生产库应用过旧版）修订了账本与业务表
-- PUBLIC 的收敛/验证；若某库已应用旧版 0005，`verify_applied_migrations`
-- 会报 ChecksumMismatch——这是防篡改护栏的预期行为，须按部署流程确认修订
-- 或重建该库，不得回填旧校验和。

-- ---------------------------------------------------------------------------
-- 保护对象（与 0004 相同的定义；属主可能已 DISABLE/删除触发器，这里强制恢复）
-- ---------------------------------------------------------------------------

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

ALTER TABLE identity_audit_event ENABLE ALWAYS TRIGGER identity_audit_event_no_update_delete;
ALTER TABLE identity_audit_event ENABLE ALWAYS TRIGGER identity_audit_event_no_truncate;

-- ---------------------------------------------------------------------------
-- 边界验证函数（SECURITY INVOKER；迁移末尾与 CLI/启动路径都可独立调用）
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION sem_verify_runtime_role_boundary(p_role text)
RETURNS void
LANGUAGE plpgsql
STABLE
AS $fn$
DECLARE
    v_oid    oid;
    v_row    record;
    v_tbl    text;
    v_privs  text;
    v_issues text := '';
    v_count  int  := 0;
BEGIN
    -- [B1] 角色必须存在。
    SELECT oid INTO v_oid FROM pg_catalog.pg_roles WHERE rolname = p_role;
    IF v_oid IS NULL THEN
        RAISE EXCEPTION
            'runtime-role-boundary: role % does not exist. remediation: create the dedicated runtime role (CREATE ROLE % LOGIN) and point DATABASE_URL at it',
            p_role, p_role
            USING HINT = 'runtime-role-boundary';
    END IF;

    -- [B2] 必须可登录。
    IF NOT (SELECT rolcanlogin FROM pg_roles WHERE oid = v_oid) THEN
        v_issues := v_issues || format(E'\n  - role cannot LOGIN; remediation: ALTER ROLE %s LOGIN', p_role);
        v_count  := v_count + 1;
    END IF;

    -- [B3] 禁止危险属性（集群级，逐项给出 remediation）。
    FOR v_row IN
        SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
        FROM pg_roles WHERE oid = v_oid
    LOOP
        IF v_row.rolsuper THEN
            v_issues := v_issues || format(E'\n  - SUPERUSER; remediation: ALTER ROLE %s NOSUPERUSER', p_role);
            v_count  := v_count + 1;
        END IF;
        IF v_row.rolcreatedb THEN
            v_issues := v_issues || format(E'\n  - CREATEDB; remediation: ALTER ROLE %s NOCREATEDB', p_role);
            v_count  := v_count + 1;
        END IF;
        IF v_row.rolcreaterole THEN
            v_issues := v_issues || format(E'\n  - CREATEROLE; remediation: ALTER ROLE %s NOCREATEROLE', p_role);
            v_count  := v_count + 1;
        END IF;
        IF v_row.rolreplication THEN
            v_issues := v_issues || format(E'\n  - REPLICATION; remediation: ALTER ROLE %s NOREPLICATION', p_role);
            v_count  := v_count + 1;
        END IF;
        IF v_row.rolbypassrls THEN
            v_issues := v_issues || format(E'\n  - BYPASSRLS; remediation: ALTER ROLE %s NOBYPASSRLS', p_role);
            v_count  := v_count + 1;
        END IF;
    END LOOP;

    -- [B4] 禁止任何角色成员关系（INHERIT/SET 两种继承途径都堵死）。
    FOR v_row IN
        SELECT g.rolname AS granted_role
        FROM pg_auth_members m
        JOIN pg_roles g ON g.oid = m.roleid
        WHERE m.member = v_oid
        ORDER BY g.rolname
    LOOP
        v_issues := v_issues || format(E'\n  - member of role %s (privilege inheritance path); remediation: REVOKE %s FROM %s',
                                       v_row.granted_role, v_row.granted_role, p_role);
        v_count  := v_count + 1;
    END LOOP;

    -- [B5] 禁止拥有任何用户 schema 对象（表/序列/视图/函数/schema/类型）。
    FOR v_row IN
        SELECT n.nspname, c.relname, c.relkind
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relowner = v_oid
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname !~ '^pg_toast'
        ORDER BY n.nspname, c.relname
    LOOP
        v_issues := v_issues || format(E'\n  - owns object %s.%s (relkind %s); remediation: REASSIGN OWNED BY %s TO the migration owner, then re-run migration 0005',
                                       v_row.nspname, v_row.relname, v_row.relkind, p_role);
        v_count  := v_count + 1;
    END LOOP;
    FOR v_row IN
        SELECT p.proname, n.nspname
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE p.proowner = v_oid
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname !~ '^pg_toast'
        ORDER BY n.nspname, p.proname
    LOOP
        v_issues := v_issues || format(E'\n  - owns function %s.%s; remediation: REASSIGN OWNED BY %s TO the migration owner, then re-run migration 0005',
                                       v_row.nspname, v_row.proname, p_role);
        v_count  := v_count + 1;
    END LOOP;
    FOR v_row IN
        SELECT n.nspname FROM pg_namespace n
        WHERE n.nspowner = v_oid
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname !~ '^pg_toast'
        ORDER BY n.nspname
    LOOP
        v_issues := v_issues || format(E'\n  - owns schema %s; remediation: ALTER SCHEMA %s OWNER TO the migration owner, then re-run migration 0005',
                                       v_row.nspname, v_row.nspname);
        v_count  := v_count + 1;
    END LOOP;
    FOR v_row IN
        SELECT t.typname, n.nspname
        FROM pg_type t
        JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE t.typowner = v_oid
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname !~ '^pg_toast'
          AND t.typname NOT LIKE '_%'   -- 数组类型随元素类型归属，单独列出只会产生噪音
        ORDER BY n.nspname, t.typname
    LOOP
        v_issues := v_issues || format(E'\n  - owns type %s.%s; remediation: REASSIGN OWNED BY %s TO the migration owner, then re-run migration 0005',
                                       v_row.nspname, v_row.typname, p_role);
        v_count  := v_count + 1;
    END LOOP;

    -- [B6] 禁止在任何用户 schema 上 CREATE（sem_app 直接授权或 PUBLIC 授权）。
    --      PUBLIC 的 CREATE 是数据库级影响，因此 fail-closed，不自动 REVOKE。
    FOR v_row IN
        SELECT n.nspname,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee_name
        FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, NULL::aclitem[])) a
        WHERE a.privilege_type = 'CREATE'
          AND a.grantee IN (v_oid, 0::oid)
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname !~ '^pg_toast'
        ORDER BY n.nspname
    LOOP
        v_issues := v_issues || format(E'\n  - CREATE on schema %s via grantee %s; remediation: REVOKE CREATE ON SCHEMA %s FROM %s',
                                       v_row.nspname, v_row.grantee_name, v_row.nspname, v_row.grantee_name);
        v_count  := v_count + 1;
    END LOOP;

    -- [B7] 审计表：sem_app ∪ PUBLIC 的有效授权必须恰好 {SELECT, INSERT}，
    --      无 grant option，无列级授权。PUBLIC 必须一并纳入：授予 PUBLIC 的
    --      UPDATE 对 sem_app 同样生效，可绕过 append-only。
    IF to_regclass('public.identity_audit_event') IS NOT NULL THEN
        SELECT string_agg(DISTINCT a.privilege_type, ',' ORDER BY a.privilege_type)
          INTO v_privs
          FROM aclexplode(COALESCE(
              (SELECT relacl FROM pg_class WHERE oid = 'identity_audit_event'::regclass),
              NULL::aclitem[])) a
         WHERE a.grantee IN (v_oid, 0::oid);
        IF v_privs IS DISTINCT FROM 'INSERT,SELECT' THEN
            v_issues := v_issues || format(E'\n  - identity_audit_event effective privileges are %s (must be exactly INSERT,SELECT); remediation: REVOKE ALL ON identity_audit_event FROM %s AND PUBLIC, then GRANT SELECT, INSERT ON identity_audit_event TO %s',
                                           COALESCE(v_privs, 'none'), p_role, p_role);
            v_count  := v_count + 1;
        END IF;
        IF EXISTS (
            SELECT 1
              FROM aclexplode(COALESCE(
                  (SELECT relacl FROM pg_class WHERE oid = 'identity_audit_event'::regclass),
                  NULL::aclitem[])) a
             WHERE a.grantee IN (v_oid, 0::oid) AND a.is_grantable
        ) THEN
            v_issues := v_issues || format(E'\n  - identity_audit_event privileges carry grant option; remediation: REVOKE ALL ON identity_audit_event FROM %s AND PUBLIC, then GRANT SELECT, INSERT ON identity_audit_event TO %s',
                                           p_role, p_role);
            v_count  := v_count + 1;
        END IF;
        FOR v_row IN
            SELECT pa.attname
            FROM pg_attribute pa
            WHERE pa.attrelid = 'identity_audit_event'::regclass
              AND pa.attnum > 0 AND NOT pa.attisdropped AND pa.attacl IS NOT NULL
              AND EXISTS (SELECT 1 FROM aclexplode(pa.attacl) ca WHERE ca.grantee IN (v_oid, 0::oid))
            ORDER BY pa.attname
        LOOP
            v_issues := v_issues || format(E'\n  - column-level grant on identity_audit_event.%s; remediation: REVOKE ALL ON COLUMN identity_audit_event.%s FROM %s, PUBLIC',
                                           v_row.attname, v_row.attname, p_role);
            v_count  := v_count + 1;
        END LOOP;
    END IF;

    -- [B8] 业务表：动态枚举 public schema 的用户表（普通表与分区表，不含
    --      审计表与迁移账本——二者有各自的专有边界）。对每张表：
    --      a) sem_app 直接授权必须恰好 {SELECT, INSERT, UPDATE, DELETE}；
    --      b) sem_app / PUBLIC 均不得持有 grant option；
    --      c) PUBLIC 的表级有效权限必须 ⊆ {SELECT}（运行时白名单之外的
    --         写权限不得经 PUBLIC 间接流入）；
    --      d) sem_app / PUBLIC 均不得持有列级授权。
    FOR v_tbl IN
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p')
          AND c.relname NOT IN ('identity_audit_event', '_sqlx_migrations')
        ORDER BY c.relname
    LOOP
        SELECT string_agg(DISTINCT a.privilege_type, ',' ORDER BY a.privilege_type)
          INTO v_privs
          FROM aclexplode(COALESCE(
              (SELECT relacl FROM pg_class WHERE oid = to_regclass(format('public.%I', v_tbl))),
              NULL::aclitem[])) a
         WHERE a.grantee = v_oid;
        IF v_privs IS DISTINCT FROM 'DELETE,INSERT,SELECT,UPDATE' THEN
            v_issues := v_issues || format(E'\n  - %s privileges for %s are %s (must be exactly DELETE,INSERT,SELECT,UPDATE); remediation: REVOKE ALL ON %s FROM %s, then GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO %s',
                                           v_tbl, p_role, COALESCE(v_privs, 'none'), v_tbl, p_role, v_tbl, p_role);
            v_count  := v_count + 1;
        END IF;
        IF EXISTS (
            SELECT 1
              FROM aclexplode(COALESCE(
                  (SELECT relacl FROM pg_class WHERE oid = to_regclass(format('public.%I', v_tbl))),
                  NULL::aclitem[])) a
             WHERE a.grantee IN (v_oid, 0::oid) AND a.is_grantable
        ) THEN
            v_issues := v_issues || format(E'\n  - %s privileges carry grant option (checked for %s and PUBLIC); remediation: REVOKE ALL ON %s FROM %s, then GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO %s; REVOKE GRANT OPTION FOR SELECT ON %s FROM PUBLIC',
                                           v_tbl, p_role, v_tbl, p_role, v_tbl, p_role, v_tbl);
            v_count  := v_count + 1;
        END IF;
        FOR v_row IN
            SELECT a.privilege_type
              FROM aclexplode(COALESCE(
                  (SELECT relacl FROM pg_class WHERE oid = to_regclass(format('public.%I', v_tbl))),
                  NULL::aclitem[])) a
             WHERE a.grantee = 0::oid AND a.privilege_type <> 'SELECT'
             ORDER BY a.privilege_type
        LOOP
            v_issues := v_issues || format(E'\n  - PUBLIC holds %s on %s (write access must not leak via PUBLIC); remediation: REVOKE %s ON %s FROM PUBLIC',
                                           v_row.privilege_type, v_tbl, v_row.privilege_type, v_tbl);
            v_count  := v_count + 1;
        END LOOP;
        FOR v_row IN
            SELECT pa.attname
            FROM pg_attribute pa
            WHERE pa.attrelid = to_regclass(format('public.%I', v_tbl))
              AND pa.attnum > 0 AND NOT pa.attisdropped AND pa.attacl IS NOT NULL
              AND EXISTS (SELECT 1 FROM aclexplode(pa.attacl) ca WHERE ca.grantee IN (v_oid, 0::oid))
            ORDER BY pa.attname
        LOOP
            v_issues := v_issues || format(E'\n  - column-level grant on %s.%s; remediation: REVOKE ALL ON COLUMN %s.%s FROM %s, PUBLIC',
                                           v_tbl, v_row.attname, v_tbl, v_row.attname, p_role);
            v_count  := v_count + 1;
        END LOOP;
    END LOOP;

    -- [B9] 禁止 default ACL 把未来对象自动授予 sem_app / PUBLIC
    --      （否则新迁移一旦漏写 GRANT 语句，边界会被静默放宽）。
    FOR v_row IN
        SELECT pg_get_userbyid(d.defaclrole) AS creator,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee_name,
               d.defaclobjtype, a.privilege_type
        FROM pg_default_acl d
        CROSS JOIN LATERAL aclexplode(COALESCE(d.defaclacl, NULL::aclitem[])) a
        WHERE a.grantee IN (v_oid, 0::oid)
        ORDER BY 1, 2
    LOOP
        v_issues := v_issues || format(E'\n  - default ACL: objects newly created by %s would carry %s for %s (object type %s); remediation: ALTER DEFAULT PRIVILEGES FOR ROLE %s REVOKE ALL ON TABLES FROM %s (repeat for other object types as listed)',
                                       v_row.creator, v_row.privilege_type, v_row.grantee_name, v_row.defaclobjtype, v_row.creator, v_row.grantee_name);
        v_count  := v_count + 1;
    END LOOP;

    -- [B10] session_replication_role 不得被固定在角色级 / 库级，也不得把该
    --       参数的 SET 权限授予 sem_app / PUBLIC（replica 模式禁用普通触发器）。
    FOR v_row IN
        SELECT cfg FROM pg_roles r
        CROSS JOIN LATERAL unnest(COALESCE(r.rolconfig, ARRAY[]::text[])) cfg
        WHERE r.oid = v_oid AND cfg LIKE 'session_replication_role=%'
    LOOP
        v_issues := v_issues || format(E'\n  - role-level %s is pinned; remediation: ALTER ROLE %s RESET session_replication_role',
                                       v_row.cfg, p_role);
        v_count  := v_count + 1;
    END LOOP;
    FOR v_row IN
        SELECT CASE WHEN s.setrole = 0 THEN 'database-wide' ELSE 'role-in-database' END AS scope,
               CASE WHEN s.setdatabase = 0 THEN 'all databases' ELSE (SELECT datname FROM pg_database WHERE oid = s.setdatabase) END AS db_name,
               cfg
        FROM pg_db_role_setting s
        CROSS JOIN LATERAL unnest(COALESCE(s.setconfig, ARRAY[]::text[])) cfg
        WHERE s.setrole IN (0::oid, v_oid)
          -- 只看影响本库的固定：全部数据库（setdatabase=0）或当前数据库；
          -- 其他数据库上的固定不影响本库会话，不属于本库边界。
          AND (s.setdatabase = 0::oid
               OR s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database()))
          AND cfg LIKE 'session_replication_role=%'
    LOOP
        v_issues := v_issues || format(E'\n  - %s session_replication_role pinned (%s) for database %s; remediation: ALTER DATABASE %s RESET session_replication_role (or ALTER ROLE %s IN DATABASE ... RESET)',
                                       v_row.scope, v_row.cfg, v_row.db_name, v_row.db_name, p_role);
        v_count  := v_count + 1;
    END LOOP;
    IF to_regclass('pg_catalog.pg_parameter_acl') IS NOT NULL THEN
        FOR v_row IN
            SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee_name
            FROM pg_parameter_acl p
            CROSS JOIN LATERAL aclexplode(COALESCE(p.paracl, NULL::aclitem[])) a
            WHERE p.parname = 'session_replication_role' AND a.grantee IN (v_oid, 0::oid)
        LOOP
            v_issues := v_issues || format(E'\n  - SET privilege on parameter session_replication_role granted to %s; remediation: REVOKE SET ON PARAMETER session_replication_role FROM %s',
                                           v_row.grantee_name, v_row.grantee_name);
            v_count  := v_count + 1;
        END LOOP;
    END IF;

    -- [B11] 保护触发器必须存在且 ENABLE ALWAYS（'A'）。
    IF to_regclass('public.identity_audit_event') IS NOT NULL THEN
        FOR v_row IN
            SELECT tgname, tgenabled
            FROM pg_trigger
            WHERE tgrelid = 'identity_audit_event'::regclass
              AND tgname IN ('identity_audit_event_no_update_delete', 'identity_audit_event_no_truncate')
            ORDER BY tgname
        LOOP
            IF v_row.tgenabled <> 'A' THEN
                v_issues := v_issues || format(E'\n  - protective trigger %s enabled state is %s (must be ALWAYS); remediation: ALTER TABLE identity_audit_event ENABLE ALWAYS TRIGGER %s',
                                               v_row.tgname, v_row.tgenabled, v_row.tgname);
                v_count  := v_count + 1;
            END IF;
        END LOOP;
        FOR v_row IN
            SELECT t.name
            FROM unnest(ARRAY['identity_audit_event_no_update_delete', 'identity_audit_event_no_truncate']::text[]) AS t(name)
            WHERE NOT EXISTS (
                SELECT 1 FROM pg_trigger
                WHERE tgrelid = 'identity_audit_event'::regclass AND tgname = t.name)
        LOOP
            v_issues := v_issues || format(E'\n  - protective trigger %s is missing on identity_audit_event; remediation: re-run migration 0004/0005 (CREATE TRIGGER) as the migration owner',
                                           v_row.name);
            v_count  := v_count + 1;
        END LOOP;
    END IF;

    -- [B12] 迁移账本 _sqlx_migrations：sem_app ∪ PUBLIC 的表级有效权限必须
    --       恰好 {SELECT}；sem_app / PUBLIC 均不得持有 grant option 或列级
    --       授权。只检查 has_table_privilege(...,'SELECT') 是不够的——它既
    --       不覆盖 PUBLIC 的间接授权，也不拒绝多余的写权限。
    IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
        SELECT string_agg(DISTINCT a.privilege_type, ',' ORDER BY a.privilege_type)
          INTO v_privs
          FROM aclexplode(COALESCE(
              (SELECT relacl FROM pg_class WHERE oid = to_regclass('public._sqlx_migrations')),
              NULL::aclitem[])) a
         WHERE a.grantee IN (v_oid, 0::oid);
        IF v_privs IS DISTINCT FROM 'SELECT' THEN
            v_issues := v_issues || format(E'\n  - _sqlx_migrations effective privileges (for %s and PUBLIC combined) are %s (must be exactly SELECT); remediation: REVOKE ALL ON _sqlx_migrations FROM %s AND PUBLIC, then GRANT SELECT ON _sqlx_migrations TO %s',
                                           p_role, COALESCE(v_privs, 'none'), p_role, p_role);
            v_count  := v_count + 1;
        END IF;
        IF EXISTS (
            SELECT 1
              FROM aclexplode(COALESCE(
                  (SELECT relacl FROM pg_class WHERE oid = to_regclass('public._sqlx_migrations')),
                  NULL::aclitem[])) a
             WHERE a.grantee IN (v_oid, 0::oid) AND a.is_grantable
        ) THEN
            v_issues := v_issues || format(E'\n  - _sqlx_migrations privileges carry grant option; remediation: REVOKE ALL ON _sqlx_migrations FROM %s AND PUBLIC, then GRANT SELECT ON _sqlx_migrations TO %s',
                                           p_role, p_role);
            v_count  := v_count + 1;
        END IF;
        FOR v_row IN
            SELECT pa.attname
            FROM pg_attribute pa
            WHERE pa.attrelid = to_regclass('public._sqlx_migrations')
              AND pa.attnum > 0 AND NOT pa.attisdropped AND pa.attacl IS NOT NULL
              AND EXISTS (SELECT 1 FROM aclexplode(pa.attacl) ca WHERE ca.grantee IN (v_oid, 0::oid))
            ORDER BY pa.attname
        LOOP
            v_issues := v_issues || format(E'\n  - column-level grant on _sqlx_migrations.%s; remediation: REVOKE ALL ON COLUMN _sqlx_migrations.%s FROM %s, PUBLIC',
                                           v_row.attname, v_row.attname, p_role);
            v_count  := v_count + 1;
        END LOOP;
    END IF;

    IF v_count > 0 THEN
        RAISE EXCEPTION
            'runtime-role-boundary: role % violates % runtime boundary check(s): %',
            p_role, v_count, v_issues
            USING HINT = 'resolve every listed violation as instructed, then re-run migration 0005 or SELECT sem_verify_runtime_role_boundary(''<role>'')';
    END IF;
END;
$fn$;

-- ---------------------------------------------------------------------------
-- 收敛（幂等；只触碰 sem_app / PUBLIC 在本库 SEM 自有对象上的授权）
-- ---------------------------------------------------------------------------

-- 审计表：清除 sem_app 与 PUBLIC 的全部表级 / 列级授权，收敛为恰好 S/I。
REVOKE ALL ON TABLE identity_audit_event FROM sem_app;
REVOKE ALL ON TABLE identity_audit_event FROM PUBLIC;
DO $$
DECLARE
    v_row record;
BEGIN
    FOR v_row IN
        SELECT attname FROM pg_attribute
        WHERE attrelid = 'identity_audit_event'::regclass
          AND attnum > 0 AND NOT attisdropped AND attacl IS NOT NULL
    LOOP
        EXECUTE format('REVOKE ALL ON COLUMN identity_audit_event.%I FROM sem_app, PUBLIC', v_row.attname);
    END LOOP;
END
$$;
GRANT SELECT, INSERT ON TABLE identity_audit_event TO sem_app;

-- 业务表：动态枚举 public schema 的用户表（普通表与分区表，不含审计表与
-- 迁移账本）。对每张表：
--   - sem_app：全撤再授，恰好 S/I/U/D，无 grant option；
--   - PUBLIC：只撤销写权限（INSERT/UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER）
--     并剥离 grant option，保留既有只读访问——应用以 sem_app 连接，PUBLIC
--     只读不属于运行时白名单的写面，撤销它会误伤同一库内的只读消费者；
--   - 列级授权（sem_app 与 PUBLIC）一律清除（表级授权已覆盖所需权限）。
DO $$
DECLARE
    v_tbl text;
    v_row record;
BEGIN
    FOR v_tbl IN
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p')
          AND c.relname NOT IN ('identity_audit_event', '_sqlx_migrations')
        ORDER BY c.relname
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM sem_app', v_tbl);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO sem_app', v_tbl);
        EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE public.%I FROM PUBLIC', v_tbl);
        EXECUTE format('REVOKE GRANT OPTION FOR SELECT ON TABLE public.%I FROM PUBLIC', v_tbl);
        FOR v_row IN
            SELECT attname FROM pg_attribute
            WHERE attrelid = to_regclass(format('public.%I', v_tbl))
              AND attnum > 0 AND NOT attisdropped AND attacl IS NOT NULL
        LOOP
            EXECUTE format('REVOKE ALL ON COLUMN public.%I.%I FROM sem_app, PUBLIC', v_tbl, v_row.attname);
        END LOOP;
    END LOOP;
END
$$;

-- sem_app 不得在本库再建对象（迁移只能由 Migration Owner 执行）。
REVOKE CREATE ON SCHEMA public FROM sem_app;

-- 迁移账本 _sqlx_migrations：运行时角色只读。
-- 全撤（表级 + 列级 + grant option，sem_app 与 PUBLIC）后仅授 SELECT。
-- REVOKE 需要表属主/相应授权权：迁移连接不具备时该语句直接失败，
-- 整个迁移回滚（fail-closed），不会静默放行。
DO $$
DECLARE
    v_row record;
BEGIN
    IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
        REVOKE ALL ON TABLE _sqlx_migrations FROM sem_app;
        REVOKE ALL ON TABLE _sqlx_migrations FROM PUBLIC;
        FOR v_row IN
            SELECT attname FROM pg_attribute
            WHERE attrelid = to_regclass('public._sqlx_migrations')
              AND attnum > 0 AND NOT attisdropped AND attacl IS NOT NULL
        LOOP
            EXECUTE format('REVOKE ALL ON COLUMN _sqlx_migrations.%I FROM sem_app, PUBLIC', v_row.attname);
        END LOOP;
        GRANT SELECT ON TABLE _sqlx_migrations TO sem_app;
    END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 最终断言：不满足即本迁移整体回滚（fail-closed，无部分收敛）。
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    PERFORM sem_verify_runtime_role_boundary('sem_app');
END
$$;
