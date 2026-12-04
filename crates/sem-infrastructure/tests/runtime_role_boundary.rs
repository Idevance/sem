//! IR-01 / 运行时角色边界：真实 PostgreSQL 升级、收敛与失败封闭测试。
//!
//! 直接以 SQL 驱动真实迁移（不走应用代码路径），覆盖任务书 IR-01 全部场景：
//! - 预先存在的 sem_app 的升级路径（0004 不重复创建，0005 收敛既有授权）；
//! - 脏升级输入：审计表超额授权（表级/列级/PUBLIC）、危险角色属性、角色
//!   成员关系、拥有审计表、PUBLIC schema CREATE、default ACL、固定的
//!   session_replication_role —— 可收敛的收敛、不可收敛的 fail-closed 且
//!   **整个迁移回滚（无部分收敛）**；
//! - 迁移后边界：审计 INSERT 可用，UPDATE/DELETE/TRUNCATE 42501 拒绝，
//!   业务表 DML 不受影响，DDL / 触发器拆除被拒绝；
//! - 属主 DISABLE 触发器 / DROP 触发器后重跑 0005 自动恢复 ALWAYS 保护；
//! - sem_app 真实登录（密码认证）跑通 redeem → challenge → verify 全流程；
//! - `verify_applied_migrations` 只读校验（校验和篡改 / 版本缺失 / 未知版本 /
//!   失败残留）。
//!
//! 并发纪律：sem_app 是**集群级**角色，被所有测试数据库共享。凡修改它的
//! 测试必须持有 [`SEM_APP_LOCK`]，并在开始时把角色归位（属性/成员/参数清零）；
//! cargo 顺序执行各测试二进制，锁内串行即可避免脏状态泄漏进其他二进制。

use std::sync::Arc;

use sqlx::{Executor, PgConnection, PgPool};
use tower::ServiceExt;

use sem_infrastructure::schema::{verify_applied_migrations, verify_runtime_role_boundary};

/// sem_app 相关测试的全局串行锁（tokio Mutex：跨 .await 持有）。
static SEM_APP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 按版本应用真实迁移（0001..=max_version），不写 _sqlx_migrations
/// （本文件的场景需要手工控制迁移时点；账本校验测试另用 #[sqlx::test] 真跑）。
async fn apply_migrations_through(conn: &mut PgConnection, max_version: i64) {
    let migrator = sqlx::migrate!("../../migrations");
    for migration in migrator.migrations.iter() {
        if migration.version > max_version {
            break;
        }
        conn.execute(migration.sql.as_ref())
            .await
            .unwrap_or_else(|e| panic!("migration {} failed: {e}", migration.version));
    }
}

/// 只应用 0005，失败时返回数据库错误文本（fail-closed 场景断言用）。
async fn try_migration_0005(conn: &mut PgConnection) -> Result<(), String> {
    match apply_single_migration(conn, 5).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let message = e
                .as_database_error()
                .map(|db| db.message().to_string())
                .unwrap_or_else(|| e.to_string());
            Err(message)
        }
    }
}

/// 只应用单个迁移（重放场景：触发器/函数定义在 0004/0005 中幂等）。
async fn apply_single_migration(conn: &mut PgConnection, version: i64) -> Result<(), sqlx::Error> {
    let migrator = sqlx::migrate!("../../migrations");
    let migration = migrator
        .migrations
        .iter()
        .find(|m| m.version == version)
        .unwrap_or_else(|| panic!("migration {version} exists"));
    conn.execute(migration.sql.as_ref()).await.map(|_| ())
}

/// 把集群级 sem_app 归位到干净状态（不存在则创建）。
/// 只清理本测试文件会弄脏的三个方面：属性、成员关系、参数固定。
async fn normalize_sem_app(conn: &mut PgConnection) {
    conn.execute(
        "DO $$
         BEGIN
             IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sem_app') THEN
                 CREATE ROLE sem_app LOGIN;
             END IF;
         END $$;",
    )
    .await
    .expect("ensure sem_app");
    conn.execute(
        "ALTER ROLE sem_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
    )
    .await
    .expect("reset sem_app attributes");
    conn.execute("ALTER ROLE sem_app RESET ALL")
        .await
        .expect("reset sem_app settings");
    let granted: Vec<String> = sqlx::query_scalar(
        "SELECT g.rolname FROM pg_auth_members m \
         JOIN pg_roles g ON g.oid = m.roleid WHERE m.member = 'sem_app'::regrole",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("list memberships");
    for role in granted {
        let sql = format!("REVOKE {role} FROM sem_app");
        conn.execute(sql.as_str())
            .await
            .unwrap_or_else(|e| panic!("revoke membership {role}: {e}"));
    }
    conn.execute("DELETE FROM pg_db_role_setting WHERE setrole = 'sem_app'::regrole")
        .await
        .expect("clear db_role_setting rows");
}

fn assert_contains(haystack: &str, needle: &str) {
    assert!(
        haystack.contains(needle),
        "expected error to contain {needle:?}; got:\n{haystack}"
    );
}

/// 场景：0001–0004 后 sem_app 带脏授权（审计表 UPDATE/DELETE、列级授权、
/// PUBLIC 全权、业务表缺授权）——0005 必须全部收敛到精确边界。
#[sqlx::test(migrations = false)]
async fn dirty_grants_converge_to_exact_boundary(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;
    // 脏输入：审计表超额 + PUBLIC 超额 + 列级授权；业务表只给 INSERT。
    conn.execute("GRANT UPDATE, DELETE ON identity_audit_event TO sem_app")
        .await
        .unwrap();
    conn.execute("GRANT ALL ON identity_audit_event TO PUBLIC")
        .await
        .unwrap();
    conn.execute("GRANT SELECT (operator) ON identity_audit_event TO sem_app")
        .await
        .unwrap();
    conn.execute("REVOKE INSERT ON computer FROM sem_app")
        .await
        .unwrap();

    try_migration_0005(&mut conn)
        .await
        .expect("0005 must converge dirty grants");

    // 审计表有效授权（sem_app ∪ PUBLIC）恰好 {SELECT, INSERT}。
    let audit: String = sqlx::query_scalar(
        "SELECT string_agg(DISTINCT a.privilege_type, ',' ORDER BY a.privilege_type) \
         FROM aclexplode(COALESCE((SELECT relacl FROM pg_class \
         WHERE oid = 'identity_audit_event'::regclass), NULL::aclitem[])) a \
         WHERE a.grantee IN ('sem_app'::regrole, 0::oid)",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(audit, "INSERT,SELECT");

    // 业务表 sem_app 授权恰好 S/I/U/D。
    let business: String = sqlx::query_scalar(
        "SELECT string_agg(DISTINCT a.privilege_type, ',' ORDER BY a.privilege_type) \
         FROM aclexplode(COALESCE((SELECT relacl FROM pg_class \
         WHERE oid = 'computer'::regclass), NULL::aclitem[])) a \
         WHERE a.grantee = 'sem_app'::regrole",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(business, "DELETE,INSERT,SELECT,UPDATE");

    // schema CREATE 已撤销；_sqlx_migrations（手工应用时不存在）可缺。
    assert!(!sqlx::query_scalar::<_, bool>(
        "SELECT has_schema_privilege('sem_app', 'public', 'CREATE')"
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap());

    // 运行时视角：追加可用，改写/清除被权限拒绝。
    conn.execute("SET ROLE sem_app").await.unwrap();
    use uuid::Uuid;
    let insert = sqlx::query(
        "INSERT INTO identity_audit_event (event_id, action, operator, detail) \
         VALUES ($1, 'computer.created', 'ir01', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .execute(&mut *conn)
    .await;
    assert!(insert.is_ok(), "audit INSERT must work for sem_app");
    for sql in [
        "UPDATE identity_audit_event SET operator = 'tampered'",
        "DELETE FROM identity_audit_event",
        "TRUNCATE identity_audit_event",
    ] {
        let err = conn
            .execute(sql)
            .await
            .expect_err(sql)
            .into_database_error()
            .expect("db error");
        assert_eq!(err.code().as_deref(), Some("42501"), "{sql}");
    }
    let computer_id = Uuid::new_v4();
    let business_dml = sqlx::query(
        "INSERT INTO computer (computer_id, status, display_name) \
         VALUES ($1, 'active', 'ir01-boundary')",
    )
    .bind(computer_id)
    .execute(&mut *conn)
    .await;
    assert!(business_dml.is_ok(), "business INSERT must work");
    let update = sqlx::query("UPDATE computer SET display_name = 'renamed' WHERE computer_id = $1")
        .bind(computer_id)
        .execute(&mut *conn)
        .await;
    assert!(update.is_ok(), "business UPDATE must work");
    let delete = sqlx::query("DELETE FROM computer WHERE computer_id = $1")
        .bind(computer_id)
        .execute(&mut *conn)
        .await;
    assert!(delete.is_ok(), "business DELETE must work");
    conn.execute("RESET ROLE").await.unwrap();
}

/// 场景：预先存在的 sem_app 带危险属性 CREATEROLE —— 0005 fail-closed，
/// 错误含逐项 remediation，且**回滚**（库内可收敛项也不得生效）；
/// 修复属性后重跑同一迁移即可收敛。
#[sqlx::test(migrations = false)]
async fn dangerous_attribute_fails_closed_and_rolls_back(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;
    conn.execute("ALTER ROLE sem_app CREATEROLE").await.unwrap();
    // 同时埋一个库内可收敛的脏授权：若 0005 部分生效，它会被收敛掉。
    conn.execute("GRANT UPDATE ON identity_audit_event TO sem_app")
        .await
        .unwrap();

    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("must fail closed");
    assert_contains(&message, "runtime-role-boundary:");
    assert_contains(&message, "CREATEROLE");
    assert_contains(&message, "ALTER ROLE sem_app NOCREATEROLE");

    // 回滚证明：库内收敛没有发生（UPDATE 仍在），属性仍在。
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT has_table_privilege('sem_app', 'identity_audit_event', 'UPDATE')"
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap());
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT rolcreaterole FROM pg_roles WHERE rolname = 'sem_app'"
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap());

    // 操作员修复后重跑：成功且边界收敛。
    conn.execute("ALTER ROLE sem_app NOCREATEROLE")
        .await
        .unwrap();
    try_migration_0005(&mut conn)
        .await
        .expect("retry converges");
    assert!(!sqlx::query_scalar::<_, bool>(
        "SELECT has_table_privilege('sem_app', 'identity_audit_event', 'UPDATE')"
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap());
    verify_runtime_role_boundary(&pool, "sem_app")
        .await
        .expect("boundary holds after remediation");
}

/// 场景：sem_app 被加入其他角色（继承/SET 途径）—— fail-closed 并指名成员关系。
#[sqlx::test(migrations = false)]
async fn role_membership_fails_closed(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;
    conn.execute("CREATE ROLE sem_boundary_probe_member NOLOGIN")
        .await
        .unwrap();
    conn.execute("GRANT sem_boundary_probe_member TO sem_app")
        .await
        .unwrap();

    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("must fail closed");
    assert_contains(&message, "member of role sem_boundary_probe_member");
    assert_contains(&message, "REVOKE sem_boundary_probe_member FROM sem_app");

    // 清理集群级残留（成员关系跨库共享）。
    conn.execute("REVOKE sem_boundary_probe_member FROM sem_app")
        .await
        .unwrap();
    conn.execute("DROP ROLE sem_boundary_probe_member")
        .await
        .unwrap();
    // 修复后同库重跑必须通过。
    try_migration_0005(&mut conn)
        .await
        .expect("clean rerun passes");
}

/// 场景：sem_app 拥有审计表 —— fail-closed（自动 REASSIGN 会掩盖授权事故）。
#[sqlx::test(migrations = false)]
async fn audit_table_ownership_fails_closed(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;
    conn.execute("ALTER TABLE identity_audit_event OWNER TO sem_app")
        .await
        .unwrap();

    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("must fail closed");
    assert_contains(&message, "owns object public.identity_audit_event");
    assert_contains(&message, "REASSIGN OWNED BY sem_app");
}

/// 场景：PUBLIC 的 schema CREATE —— fail-closed（影响本库所有角色，不自动撤销）；
/// sem_app 自己的 schema CREATE —— 由迁移收敛撤销。
#[sqlx::test(migrations = false)]
async fn public_schema_create_fails_closed_but_sem_app_create_converges(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;
    conn.execute("GRANT CREATE ON SCHEMA public TO sem_app")
        .await
        .unwrap();
    conn.execute("GRANT CREATE ON SCHEMA public TO PUBLIC")
        .await
        .unwrap();

    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("must fail closed");
    assert_contains(&message, "CREATE on schema public via grantee PUBLIC");
    assert_contains(&message, "REVOKE CREATE ON SCHEMA public FROM PUBLIC");

    // 回滚证明：sem_app 的 CREATE 收敛未生效。
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT has_schema_privilege('sem_app', 'public', 'CREATE')"
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap());

    // 操作员确认后撤销 PUBLIC 的 CREATE，重跑：sem_app 的 CREATE 被收敛。
    conn.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        .await
        .unwrap();
    try_migration_0005(&mut conn)
        .await
        .expect("rerun converges");
    assert!(!sqlx::query_scalar::<_, bool>(
        "SELECT has_schema_privilege('sem_app', 'public', 'CREATE')"
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap());
    verify_runtime_role_boundary(&pool, "sem_app")
        .await
        .expect("boundary holds");
}

/// 场景：default ACL 把未来对象自动授予 sem_app —— fail-closed。
#[sqlx::test(migrations = false)]
async fn default_acl_fails_closed(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;
    conn.execute(
        "ALTER DEFAULT PRIVILEGES FOR ROLE current_user IN SCHEMA public \
         GRANT UPDATE ON TABLES TO sem_app",
    )
    .await
    .unwrap();

    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("must fail closed");
    assert_contains(&message, "default ACL");
    assert_contains(&message, "ALTER DEFAULT PRIVILEGES FOR ROLE");
}

/// 场景：session_replication_role 被固定（角色级 / 库级）与参数 SET 权限
/// 授予 sem_app —— 三种途径都 fail-closed。
#[sqlx::test(migrations = false)]
async fn pinned_session_replication_role_fails_closed(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;

    // 角色级固定。
    conn.execute("ALTER ROLE sem_app SET session_replication_role = 'replica'")
        .await
        .unwrap();
    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("role-level pinned");
    assert_contains(&message, "session_replication_role");
    assert_contains(
        &message,
        "ALTER ROLE sem_app RESET session_replication_role",
    );
    conn.execute("ALTER ROLE sem_app RESET session_replication_role")
        .await
        .unwrap();

    // 库级固定（对本库所有会话生效，包括 sem_app）。测试库名含大写字母，
    // 必须带引号（标识符折叠会把混合大小写名折叠成小写而找不到库）。
    let dbname: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let sql = format!("ALTER DATABASE \"{dbname}\" SET session_replication_role = 'replica'");
    conn.execute(sql.as_str()).await.unwrap();
    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("database-wide pinned");
    assert_contains(&message, "database-wide session_replication_role pinned");
    let sql = format!("ALTER DATABASE \"{dbname}\" RESET session_replication_role");
    conn.execute(sql.as_str()).await.unwrap();

    // PG15+ 参数级 SET 权限授予 sem_app。
    conn.execute("GRANT SET ON PARAMETER session_replication_role TO sem_app")
        .await
        .unwrap();
    let message = try_migration_0005(&mut conn)
        .await
        .expect_err("parameter grant");
    assert_contains(&message, "parameter session_replication_role");
    conn.execute("REVOKE SET ON PARAMETER session_replication_role FROM sem_app")
        .await
        .unwrap();

    try_migration_0005(&mut conn)
        .await
        .expect("clean rerun passes");
}

/// 场景：属主 DISABLE / DROP 保护触发器后，重跑 0005 必须恢复 ALWAYS 保护；
/// 属主以 session_replication_role=replica 绕过也被 ALWAYS 触发器挡住。
#[sqlx::test(migrations = false)]
async fn tampered_triggers_are_restored_by_migration(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    let mut conn = pool.acquire().await.unwrap();
    normalize_sem_app(&mut conn).await;

    apply_migrations_through(&mut conn, 4).await;
    // 行级 BEFORE UPDATE 触发器对零行 UPDATE 不触发：先追加一行审计事件。
    sqlx::query(
        "INSERT INTO identity_audit_event (event_id, action, operator, detail)          VALUES ($1, 'computer.created', 'ir01-triggers', '{}'::jsonb)",
    )
    .bind(uuid::Uuid::new_v4())
    .execute(&mut *conn)
    .await
    .unwrap();

    // 属主 DISABLE 行级触发器：绕过成立（0004 已声明的属主残余风险）。
    conn.execute(
        "ALTER TABLE identity_audit_event DISABLE TRIGGER identity_audit_event_no_update_delete",
    )
    .await
    .unwrap();
    conn.execute("UPDATE identity_audit_event SET operator = 'owner-bypass'")
        .await
        .expect("disabled trigger lets the owner mutate");
    // 属主 DROP 语句级触发器。
    conn.execute("DROP TRIGGER identity_audit_event_no_truncate ON identity_audit_event")
        .await
        .unwrap();

    // 重跑 0005：触发器按 0004 的定义恢复并强制 ALWAYS。
    try_migration_0005(&mut conn)
        .await
        .expect("restore triggers");

    let enabled: Vec<(String, String)> = sqlx::query_as(
        "SELECT tgname, tgenabled::text FROM pg_trigger \
         WHERE tgrelid = 'identity_audit_event'::regclass \
         AND tgname IN ('identity_audit_event_no_update_delete', 'identity_audit_event_no_truncate')",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(enabled.len(), 2, "both protective triggers restored");
    for (name, state) in enabled {
        assert_eq!(state, "A", "trigger {name} must be ALWAYS-enabled");
    }

    let update = conn
        .execute("UPDATE identity_audit_event SET operator = 'tampered'")
        .await;
    let message = update
        .expect_err("protection restored")
        .into_database_error()
        .expect("db error")
        .message()
        .to_string();
    assert_contains(&message, "append-only");
    let truncate = conn.execute("TRUNCATE identity_audit_event").await;
    assert!(truncate.is_err(), "TRUNCATE must stay blocked");

    // 属主 replica 模式也绕不过 ALWAYS 触发器。
    conn.execute("SET session_replication_role = replica")
        .await
        .unwrap();
    let bypass = conn
        .execute("UPDATE identity_audit_event SET operator = 'replica-bypass'")
        .await;
    assert!(bypass.is_err(), "ENABLE ALWAYS survives replica mode");
    conn.execute("RESET session_replication_role")
        .await
        .unwrap();
}

/// 场景：干净库全链迁移后，`verify_runtime_role_boundary` 对 sem_app 通过、
/// 对超级用户连接角色失败（restricted 策略的库内依据）；Rust 侧错误分类正确。
#[sqlx::test(migrations = "../../migrations")]
async fn boundary_verifies_sem_app_and_rejects_superuser(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    verify_runtime_role_boundary(&pool, "sem_app")
        .await
        .expect("clean migrated database must satisfy the boundary");

    let superuser: String = sqlx::query_scalar("SELECT current_user")
        .fetch_one(&pool)
        .await
        .unwrap();
    let error = verify_runtime_role_boundary(&pool, &superuser)
        .await
        .expect_err("superuser must fail the boundary");
    let text = error.to_string();
    assert_contains(&text, "runtime-role-boundary:");
    assert_contains(&text, "SUPERUSER");

    // 未迁移的库：边界函数不存在 → 明确指向迁移 0005。
    let empty = pool.acquire().await.unwrap();
    let mut conn = empty;
    conn.execute("DROP FUNCTION sem_verify_runtime_role_boundary(text)")
        .await
        .unwrap();
    let error = verify_runtime_role_boundary(&pool, "sem_app")
        .await
        .expect_err("missing function");
    assert!(
        matches!(
            error,
            sem_infrastructure::schema::SchemaError::BoundaryFunctionMissing
        ),
        "unexpected error: {error}"
    );
    // 恢复（同库内重建，避免影响后续测试）。
    let mut conn = pool.acquire().await.unwrap();
    apply_single_migration(&mut conn, 5)
        .await
        .expect("re-apply migration 0005 restores the boundary function");
}

/// 场景：`verify_applied_migrations` 只读校验 —— 通过/校验和篡改/版本缺失/
/// 未知版本/失败残留逐项命中。
///
/// 迁移在锁内手动执行：`#[sqlx::test]` 的 setup 迁移会在持锁的脏 sem_app
/// 状态下并发触发 0005 的边界断言（setup 发生在测试体拿锁之前）。
#[sqlx::test(migrations = false)]
async fn migration_ledger_verification_detects_tampering(pool: PgPool) {
    let _guard = SEM_APP_LOCK.lock().await;
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("apply the real migration chain");
    verify_applied_migrations(&pool)
        .await
        .expect("freshly migrated database must verify");

    let original: Vec<u8> =
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 2")
            .fetch_one(&pool)
            .await
            .unwrap();

    // 校验和篡改。
    sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\xdeadbeef' WHERE version = 2")
        .execute(&pool)
        .await
        .unwrap();
    let error = verify_applied_migrations(&pool)
        .await
        .expect_err("checksum mismatch");
    assert!(
        matches!(
            error,
            sem_infrastructure::schema::SchemaError::ChecksumMismatch { version: 2, .. }
        ),
        "unexpected error: {error}"
    );
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 2")
        .bind(&original)
        .execute(&pool)
        .await
        .unwrap();

    // 失败残留。
    sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = 1")
        .execute(&pool)
        .await
        .unwrap();
    let error = verify_applied_migrations(&pool).await.expect_err("dirty");
    assert!(
        matches!(
            error,
            sem_infrastructure::schema::SchemaError::DirtyMigration { version: 1 }
        ),
        "unexpected error: {error}"
    );
    sqlx::query("UPDATE _sqlx_migrations SET success = true WHERE version = 1")
        .execute(&pool)
        .await
        .unwrap();

    // 版本缺失（库落后）。
    let row: (
        i64,
        Vec<u8>,
        bool,
        String,
        chrono::DateTime<chrono::Utc>,
        i64,
    ) = sqlx::query_as(
        "SELECT version, checksum, success, description, installed_on, execution_time \
         FROM _sqlx_migrations WHERE version = 3",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 3")
        .execute(&pool)
        .await
        .unwrap();
    let error = verify_applied_migrations(&pool).await.expect_err("behind");
    assert!(
        matches!(error, sem_infrastructure::schema::SchemaError::MissingMigrations { ref versions }
            if versions.as_slice() == [3]),
        "unexpected error: {error}"
    );
    sqlx::query(
        "INSERT INTO _sqlx_migrations \
         (version, checksum, success, description, installed_on, execution_time) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(row.0)
    .bind(row.1)
    .bind(row.2)
    .bind(row.3)
    .bind(row.4)
    .bind(row.5)
    .execute(&pool)
    .await
    .unwrap();

    // 未知版本（库领先于该二进制）。
    sqlx::query(
        "INSERT INTO _sqlx_migrations \
         (version, checksum, success, description, installed_on, execution_time) \
         VALUES (999, '\\x00', true, 'future', now(), 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let error = verify_applied_migrations(&pool).await.expect_err("ahead");
    assert!(
        matches!(error, sem_infrastructure::schema::SchemaError::UnknownMigrations { ref versions }
            if versions.as_slice() == [999]),
        "unexpected error: {error}"
    );
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 999")
        .execute(&pool)
        .await
        .unwrap();

    verify_applied_migrations(&pool)
        .await
        .expect("restored ledger verifies");
}

/// 场景：从迁移账本缺失的空库校验 → 明确报 MigrationLedgerMissing。
#[sqlx::test(migrations = false)]
async fn empty_database_reports_missing_ledger(pool: PgPool) {
    let error = verify_applied_migrations(&pool)
        .await
        .expect_err("no ledger");
    assert!(
        matches!(
            error,
            sem_infrastructure::schema::SchemaError::MigrationLedgerMissing
        ),
        "unexpected error: {error}"
    );
}

/// 场景：sem_app 真实登录（密码认证、独立连接池）跑通
/// redeem → challenge → verify 全流程 —— 收敛后的授权足以支撑全部运行时 DML。
#[sqlx::test(migrations = "../../migrations")]
async fn sem_app_real_login_serves_the_runner_channel(pool: PgPool) {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
    use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
    use sem_application::identity_ports::IdentityPorts;
    use sem_infrastructure::identity::crypto::{
        Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
        Sha256CodeHasher, SystemClock,
    };
    use sem_infrastructure::identity::service_key::ServiceIdentityKey;
    use sem_infrastructure::identity::store::PgIdentityTx;
    use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};

    let _guard = SEM_APP_LOCK.lock().await;

    // 以独立角色真实登录：密码 + 与测试库同主机的独立连接池。
    sqlx::query("ALTER ROLE sem_app WITH LOGIN PASSWORD 'ir01-real-login'")
        .execute(&pool)
        .await
        .unwrap();
    let dbname: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let base = url::Url::parse(
        &std::env::var("DATABASE_URL").expect("DATABASE_URL is required by sqlx::test"),
    )
    .expect("parse DATABASE_URL");
    let mut login = base.clone();
    login.set_username("sem_app").expect("static user");
    login
        .set_password(Some("ir01-real-login"))
        .expect("static password");
    login.set_path(&dbname);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(login.as_str())
        .await
        .expect("sem_app must be able to log in");

    // 迁移 0005 收敛后的角色直接跑运行时：不需要也不允许任何 DDL。
    let service_key: Arc<ServiceIdentityKey> = {
        let dir = std::env::temp_dir().join(format!(
            "sem-ir01-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
    };
    let ports = Arc::new(IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(Arc::clone(&service_key))),
    });
    let state = RunnerChannelState {
        mode: ChannelMode::Https,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".into()),
        authority: Some(CanonicalAuthority::parse("sem.internal:8080").unwrap()),
        ports,
        pool: pool.clone(),
    };
    let app = sem_infrastructure::identity::router(Arc::new(state));

    async fn post_json(
        app: &axum::Router,
        path: &str,
        body: serde_json::Value,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let request = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri(path)
            .header("content-type", "application/json")
            .header("host", "sem.internal:8080")
            .header(
                "x-sem-trusted-ingress-token",
                "test-ingress-token-0123456789abcdef",
            )
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.expect("responds");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::String(
                String::from_utf8_lossy(&bytes).to_string(),
            ))
        };
        (status, value)
    }

    // 签发注册码（走 sem_app 连接；审计追加也走 sem_app）。
    let issuer_ports = Arc::new(IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(Arc::clone(&service_key))),
    });
    let mut tx = PgIdentityTx::begin(&pool).await.expect("tx as sem_app");
    let issued = issue_enrollment(
        &mut tx,
        &issuer_ports,
        IssueEnrollmentCommand {
            display_name: "ir01-real-login".into(),
            operator: "it".into(),
            ttl_seconds: None,
        },
    )
    .await
    .expect("issue enrollment as sem_app");
    tx.commit().await.expect("commit");

    // redeem。
    let k1 = SigningKey::from_bytes(&[0x5a; 32]);
    let (status, result) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        serde_json::json!({
            "message_type": "runner.enrollment.redeem",
            "schema_version": 1,
            "request_id": uuid::Uuid::new_v4(),
            "payload": {
                "computer_id": issued.computer_id,
                "enrollment_code": issued.code,
                "public_key": STANDARD.encode(k1.verifying_key().to_bytes()),
                "algorithm": "ed25519",
                "runner_metadata": {}
            }
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "{result}");

    // challenge → verify。
    let (status, challenge) = post_json(
        &app,
        "/internal/runner/v1/auth/challenges",
        serde_json::json!({
            "message_type": "runner.auth.challenge",
            "schema_version": 1,
            "request_id": uuid::Uuid::new_v4(),
            "payload": { "computer_id": issued.computer_id, "purpose": "authenticate" }
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{challenge}");
    let envelope: sem_protocol::ChallengeEnvelope =
        serde_json::from_value(challenge["envelope"].clone()).expect("envelope");
    let signed = sem_protocol::auth_signed_bytes(&envelope, "sem.internal:8080", None).unwrap();
    let signature = STANDARD.encode(k1.sign(&signed).to_bytes());
    let (status, verified) = post_json(
        &app,
        "/internal/runner/v1/auth/verifications",
        serde_json::json!({
            "message_type": "runner.auth.verify",
            "schema_version": 1,
            "request_id": uuid::Uuid::new_v4(),
            "payload": {
                "challenge_id": envelope.challenge_id,
                "nonce": envelope.nonce,
                "signature": signature
            }
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{verified}");
    assert_eq!(verified["key_version"], 1);
    assert!(verified["assertion_canonical"].as_str().is_some());

    // SEM 签发的 challenge 信封确实可用注册的公钥材料验证（客户端防钓鱼面）。
    let sem_signature = challenge["sem_service"]["signature"].as_str().unwrap();
    let sem_bytes =
        sem_protocol::challenge_envelope_signed_bytes(&envelope, "sem.internal:8080").unwrap();
    VerifyingKey::from_bytes(service_key.public_key_bytes())
        .unwrap()
        .verify(
            &sem_bytes,
            &Signature::from_slice(&STANDARD.decode(sem_signature).unwrap()).unwrap(),
        )
        .expect("challenge envelope signature verifies");

    // 审计链确实以 sem_app 身份在追加。
    let audited: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM identity_audit_event \
         WHERE action = 'enrollment.issued' AND operator = 'it')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(audited, "audit trail must be appended by the runtime role");
}
