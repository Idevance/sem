//! identity_audit_event 数据库级 append-only 保护（PR #13 P2 整改）。
//!
//! 用真 PostgreSQL 以 SQL 直击验证（不经过任何应用代码路径）：
//! - INSERT 正常可用（追加语义不受影响）；
//! - UPDATE / DELETE / TRUNCATE 对任何角色都是硬错误；
//! - 运行时角色 sem_app 只授予 SELECT/INSERT，无 DDL 权限，
//!   不能修改、清除审计，也不能禁用或删除保护触发器；
//! - 保护不误伤业务表（业务表 UPDATE 仍然可用）；
//! - 如实记录边界：表属主仍可 DISABLE 触发器（PostgreSQL 限制，
//!   由部署侧凭证管理承担，见迁移 0004 头注释）。

use sqlx::{Executor, PgConnection, PgPool};
use uuid::Uuid;

/// 直接 INSERT 一条审计事件（不走应用层），返回 event_id。
async fn insert_audit_event(conn: &mut PgConnection) -> Uuid {
    let event_id = Uuid::new_v4();
    let result = sqlx::query(
        "INSERT INTO identity_audit_event (event_id, action, operator, detail) \
         VALUES ($1, 'computer.created', 'audit-append-only-test', '{}'::jsonb)",
    )
    .bind(event_id)
    .execute(conn)
    .await
    .expect("正常 INSERT 审计事件必须成功");
    assert_eq!(result.rows_affected(), 1);
    event_id
}

fn database_error_message<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    result
        .expect_err("受保护操作必须失败")
        .into_database_error()
        .expect("必须是数据库错误")
        .message()
        .to_string()
}

#[sqlx::test(migrations = "../../migrations")]
async fn audit_insert_succeeds_and_is_readable(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let event_id = insert_audit_event(&mut conn).await;

    let (action, operator): (String, String) =
        sqlx::query_as("SELECT action, operator FROM identity_audit_event WHERE event_id = $1")
            .bind(event_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(action, "computer.created");
    assert_eq!(operator, "audit-append-only-test");
}

#[sqlx::test(migrations = "../../migrations")]
async fn update_delete_truncate_are_hard_errors_even_for_owner(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let event_id = insert_audit_event(&mut conn).await;

    let update = sqlx::query("UPDATE identity_audit_event SET operator = 'tampered'")
        .execute(&mut *conn)
        .await;
    let message = database_error_message(update);
    assert!(
        message.contains("append-only"),
        "错误信息必须说明 append-only：{message}"
    );

    let delete = sqlx::query("DELETE FROM identity_audit_event WHERE event_id = $1")
        .bind(event_id)
        .execute(&mut *conn)
        .await;
    let message = database_error_message(delete);
    assert!(message.contains("append-only"), "错误信息：{message}");

    let truncate = conn.execute("TRUNCATE identity_audit_event").await;
    let message = database_error_message(truncate);
    assert!(message.contains("append-only"), "错误信息：{message}");
}

/// 运行时角色边界：sem_app 无 UPDATE/DELETE/TRUNCATE/DDL 权限，
/// 不能禁用或删除保护触发器；INSERT/SELECT 正常。
#[sqlx::test(migrations = "../../migrations")]
async fn runtime_role_sem_app_cannot_mutate_or_disable_triggers(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    insert_audit_event(&mut conn).await;

    sqlx::query("SET ROLE sem_app")
        .execute(&mut *conn)
        .await
        .expect("测试用户必须能切换到运行时角色");

    // 追加路径可用。
    let insert = sqlx::query(
        "INSERT INTO identity_audit_event (event_id, action, detail) \
         VALUES ($1, 'enrollment.issued', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .execute(&mut *conn)
    .await;
    assert!(
        insert.is_ok(),
        "运行时角色必须能追加审计事件：{:?}",
        insert.err()
    );

    // 修改/清除路径：权限拒绝（授权层面在触发器之前拦截）。
    for sql in [
        "UPDATE identity_audit_event SET operator = 'tampered'",
        "DELETE FROM identity_audit_event",
        "TRUNCATE identity_audit_event",
    ] {
        let err = sqlx::query(sql)
            .execute(&mut *conn)
            .await
            .expect_err("运行时角色必须被拒绝")
            .into_database_error()
            .expect("必须是数据库错误");
        assert_eq!(
            err.code().as_deref(),
            Some("42501"),
            "{sql} 必须以权限拒绝（42501）失败：{}",
            err.message()
        );
    }

    // 触发器防护不能被运行时角色拆除。
    for sql in [
        "ALTER TABLE identity_audit_event DISABLE TRIGGER identity_audit_event_no_update_delete",
        "DROP TRIGGER identity_audit_event_no_truncate ON identity_audit_event",
    ] {
        let err = sqlx::query(sql)
            .execute(&mut *conn)
            .await
            .expect_err("运行时角色不能拆除保护触发器")
            .into_database_error()
            .expect("必须是数据库错误");
        assert_eq!(
            err.code().as_deref(),
            Some("42501"),
            "{sql} 必须以权限拒绝（42501）失败：{}",
            err.message()
        );
    }

    sqlx::query("RESET ROLE").execute(&mut *conn).await.unwrap();
}

/// PostgreSQL 的如实边界：表属主可以 DISABLE 触发器后改写审计。
/// 该残余风险无法在库内对属主消除（见迁移 0004 头注释），
/// 由部署侧把 Migration Owner 凭证与运行时凭证分离来控制。
#[sqlx::test(migrations = "../../migrations")]
async fn owner_trigger_bypass_remains_possible_documented_limitation(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let _event_id = insert_audit_event(&mut conn).await;

    sqlx::query(
        "ALTER TABLE identity_audit_event DISABLE TRIGGER identity_audit_event_no_update_delete",
    )
    .execute(&mut *conn)
    .await
    .expect("表属主可以禁用触发器（已声明的残余风险）");
    sqlx::query("UPDATE identity_audit_event SET operator = 'owner-bypassed'")
        .execute(&mut *conn)
        .await
        .expect("禁用触发器后属主绕过成立");
    sqlx::query(
        "ALTER TABLE identity_audit_event ENABLE TRIGGER identity_audit_event_no_update_delete",
    )
    .execute(&mut *conn)
    .await
    .expect("恢复触发器");

    // 恢复后保护重新生效。
    let update = sqlx::query("UPDATE identity_audit_event SET operator = 'x'")
        .execute(&mut *conn)
        .await;
    let message = database_error_message(update);
    assert!(message.contains("append-only"), "错误信息：{message}");
}

/// 保护不误伤业务表：业务表 UPDATE/DELETE 正常可用。
#[sqlx::test(migrations = "../../migrations")]
async fn business_tables_are_not_affected(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();

    let computer_id = Uuid::new_v4();
    sqlx::query("INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'audit-boundary-test')")
        .bind(computer_id)
        .execute(&mut *conn)
        .await
        .unwrap();

    let update = sqlx::query("UPDATE computer SET display_name = 'renamed' WHERE computer_id = $1")
        .bind(computer_id)
        .execute(&mut *conn)
        .await
        .expect("业务表 UPDATE 不能被审计保护误伤");
    assert_eq!(update.rows_affected(), 1);

    let delete = sqlx::query("DELETE FROM computer WHERE computer_id = $1")
        .bind(computer_id)
        .execute(&mut *conn)
        .await
        .expect("业务表 DELETE 不能被审计保护误伤");
    assert_eq!(delete.rows_affected(), 1);
}
