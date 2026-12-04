//! `sem-server admin identity runtime-role verify` 与 serve 启动策略的
//! 进程级集成测试（IR-01）：真二进制、真 PostgreSQL。
//!
//! - 对未迁移的库 verify → 明确指向"迁移 0005 未安装"；
//! - 对完整迁移的库 `--role sem_app` → 通过；
//! - 默认（超级用户连接角色）→ 拒绝并说明 SUPERUSER 违规；
//! - `SEM_RUNTIME_ROLE_POLICY=restricted` 与自动迁移 → 配置冲突，拒绝启动。

use std::process::{Command, Output};

fn run_admin(args: &[&str], database_url: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sem-server"))
        .args(["admin", "identity", "runtime-role"])
        .args(args)
        .env("SEM_DATABASE_URL", database_url)
        .output()
        .expect("spawn sem-server")
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// 由测试运行时的 DATABASE_URL 与当前测试库名拼出 CLI 用的连接串
///（用户/密码沿用原 URL，仅替换库名）。
fn url_for_database(dbname: &str) -> String {
    let mut url =
        url::Url::parse(&std::env::var("DATABASE_URL").expect("DATABASE_URL is required"))
            .expect("parse DATABASE_URL");
    url.set_path(dbname);
    url.to_string()
}

async fn current_database(pool: &sqlx::PgPool) -> String {
    sqlx::query_scalar::<_, String>("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("current_database")
}

#[sqlx::test(migrations = false)]
async fn verify_reports_missing_boundary_function(pool: sqlx::PgPool) {
    let database_url = url_for_database(&current_database(&pool).await);
    let output = run_admin(&["verify", "--role", "sem_app"], &database_url);
    assert!(!output.status.success(), "{}", combined(&output));
    let text = combined(&output);
    assert!(text.contains("migration 0005"), "{text}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn verify_accepts_sem_app_and_rejects_superuser(pool: sqlx::PgPool) {
    let database_url = url_for_database(&current_database(&pool).await);

    // sem_app 满足边界 → 成功并列出检查面。
    let output = run_admin(&["verify", "--role", "sem_app"], &database_url);
    assert!(output.status.success(), "{}", combined(&output));
    let text = combined(&output);
    assert!(text.contains("runtime role boundary OK: sem_app"), "{text}");
    assert!(text.contains("identity_audit_event"), "{text}");

    // 默认角色 = 测试连接的超级用户 → 拒绝（restricted 策略的库内依据）。
    let output = run_admin(&["verify"], &database_url);
    assert!(!output.status.success(), "{}", combined(&output));
    let text = combined(&output);
    assert!(text.contains("runtime-role-boundary:"), "{text}");
    assert!(text.contains("SUPERUSER"), "{text}");

    // 未知角色 → 拒绝并给出创建提示。
    let output = run_admin(&["verify", "--role", "no_such_role_xyz"], &database_url);
    assert!(!output.status.success(), "{}", combined(&output));
    assert!(
        combined(&output).contains("does not exist"),
        "{}",
        combined(&output)
    );
}

#[test]
fn restricted_policy_conflicts_with_migrate_on_start_at_startup() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sem-server"));
    command
        .env("SEM_RUNTIME_ROLE_POLICY", "restricted")
        // 与自动迁移冲突：必须在连接数据库之前就报错（URL 指向必然不可达的端口）。
        .env(
            "SEM_DATABASE_URL",
            "postgres://nobody:nothing@127.0.0.1:1/none",
        );
    let output = command.output().expect("spawn sem-server serve");
    assert!(!output.status.success());
    let text = combined(&output);
    assert!(text.contains("conflicts"), "{text}");
    assert!(text.contains("SEM_MIGRATE_ON_START"), "{text}");
}

#[test]
fn invalid_runtime_role_policy_value_is_rejected_at_startup() {
    for bad in ["ANY", "strict", ""] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sem-server"));
        command.env("SEM_RUNTIME_ROLE_POLICY", bad).env(
            "SEM_DATABASE_URL",
            "postgres://nobody:nothing@127.0.0.1:1/none",
        );
        let output = command.output().expect("spawn sem-server serve");
        assert!(!output.status.success(), "{bad:?}");
        let text = combined(&output);
        assert!(text.contains("SEM_RUNTIME_ROLE_POLICY"), "{bad:?}: {text}");
    }
}
