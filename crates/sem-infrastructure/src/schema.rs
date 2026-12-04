//! 数据库 schema 与运行时角色边界的只读校验（IR-01 / 独立评审整改 R2）。
//!
//! 两条独立路径，均**只读**（不执行迁移、不写业务表）：
//! - [`verify_applied_migrations`]：把 `_sqlx_migrations` 里的版本与校验和
//!   与编译期内嵌的迁移源逐一比对。`SEM_MIGRATE_ON_START=false` 的启动路径
//!   用它替代自动迁移，防止"库和代码不一致还继续跑"。
//! - [`verify_runtime_role_boundary`]：调用迁移 0005 安装的
//!   `sem_verify_runtime_role_boundary(role)`，断言连接角色满足 V1 运行时
//!   边界（无危险属性/成员关系/属主对象/超额授权，保护触发器 ALWAYS 生效）。
//!   `SEM_RUNTIME_ROLE_POLICY=restricted` 的启动路径用它断言当前连接角色。

use sqlx::PgPool;

/// Schema / 角色边界校验失败的分类。
///
/// [`Display`](std::fmt::Display) 给出操作员可读的完整说明；
/// [`Debug`](std::fmt::Debug) 与 Display 等价，因此 `Box<dyn Error>` 打印
/// （`Error: ...`）也输出同样的文本。
pub enum SchemaError {
    /// `_sqlx_migrations` 不存在：该数据库从未被迁移过。
    MigrationLedgerMissing,
    /// 存在 `success = false` 的迁移记录（上次迁移失败残留，库处于未知状态）。
    DirtyMigration { version: i64 },
    /// 数据库落后于源码：源码中存在未应用的迁移。
    MissingMigrations { versions: Vec<i64> },
    /// 数据库领先于源码：存在源码中没有的迁移记录（回滚过的二进制？）。
    UnknownMigrations { versions: Vec<i64> },
    /// 已应用的迁移与源码内容不一致（校验和不匹配）。
    ChecksumMismatch {
        version: i64,
        expected: String,
        actual: String,
    },
    /// 迁移 0005 的边界函数尚未安装（旧库，迁移未跑到 0005）。
    BoundaryFunctionMissing,
    /// 角色边界验证失败：消息含逐条违规与 remediation 提示。
    BoundaryViolated(String),
    /// 其他数据库错误。
    Database(sqlx::Error),
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MigrationLedgerMissing => write!(
                f,
                "schema verification failed: _sqlx_migrations does not exist; \
                 the database has never been migrated — run migrations first"
            ),
            Self::DirtyMigration { version } => write!(
                f,
                "schema verification failed: migration {version} is marked failed \
                 (success = false); the database is in a partially migrated state — \
                 investigate and repair before starting"
            ),
            Self::MissingMigrations { versions } => write!(
                f,
                "schema verification failed: database is BEHIND the binary; \
                 migrations not applied: {versions:?} — run migrations before serving"
            ),
            Self::UnknownMigrations { versions } => write!(
                f,
                "schema verification failed: database has migrations UNKNOWN to this \
                 binary: {versions:?} — a newer binary migrated it; refuse to serve"
            ),
            Self::ChecksumMismatch {
                version,
                expected,
                actual,
            } => write!(
                f,
                "schema verification failed: migration {version} checksum mismatch \
                 (applied {actual}, source {expected}) — the migration file changed \
                 after it was applied; do not edit applied migrations"
            ),
            Self::BoundaryFunctionMissing => write!(
                f,
                "runtime role boundary cannot be verified: \
                 function sem_verify_runtime_role_boundary is not installed — \
                 migration 0005 has not been applied to this database"
            ),
            Self::BoundaryViolated(detail) => {
                write!(f, "runtime role boundary rejected: {detail}")
            }
            Self::Database(e) => write!(f, "schema verification failed: {e}"),
        }
    }
}

impl std::error::Error for SchemaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(e) => Some(e),
            _ => None,
        }
    }
}

impl std::fmt::Debug for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Debug 与 Display 等价：`Box<dyn Error>` 走 Debug 打印（`Error: ...`），
        // 操作员看到的是同样的可读文本而不是枚举内部表示。
        std::fmt::Display::fmt(self, f)
    }
}

impl From<sqlx::Error> for SchemaError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e)
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// 只读比对：`_sqlx_migrations` 与编译期内嵌的迁移源必须完全一致。
///
/// 与 `Migrator::run` 不同，这里**不**应用任何迁移、不写任何表；
/// 版本缺失（库落后）、未知版本（库领先）、校验和不匹配（迁移文件在应用后
/// 被修改）、`success = false`（迁移失败残留）全部拒绝。
pub async fn verify_applied_migrations(pool: &PgPool) -> Result<(), SchemaError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;
    if !exists {
        return Err(SchemaError::MigrationLedgerMissing);
    }

    let rows: Vec<(i64, Vec<u8>, bool)> =
        sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?;
    for (version, _, success) in &rows {
        if !success {
            return Err(SchemaError::DirtyMigration { version: *version });
        }
    }

    let migrator = sqlx::migrate!("../../migrations");
    let mut unknown = Vec::new();
    for (applied_version, applied_checksum, _) in &rows {
        let Some(source) = migrator
            .migrations
            .iter()
            .find(|m| m.version == *applied_version)
        else {
            unknown.push(*applied_version);
            continue;
        };
        if source.checksum.as_ref() != applied_checksum.as_slice() {
            return Err(SchemaError::ChecksumMismatch {
                version: *applied_version,
                expected: hex(source.checksum.as_ref()),
                actual: hex(applied_checksum),
            });
        }
    }
    if !unknown.is_empty() {
        return Err(SchemaError::UnknownMigrations { versions: unknown });
    }

    let applied_versions: std::collections::HashSet<i64> =
        rows.iter().map(|(v, _, _)| *v).collect();
    let missing: Vec<i64> = migrator
        .migrations
        .iter()
        .map(|m| m.version)
        .filter(|v| !applied_versions.contains(v))
        .collect();
    if !missing.is_empty() {
        return Err(SchemaError::MissingMigrations { versions: missing });
    }
    Ok(())
}

/// 断言 `role` 满足 V1 运行时角色边界（迁移 0005 安装的库内函数）。
///
/// 违规时返回 [`SchemaError::BoundaryViolated`]，文本包含每条违规与
/// remediation 提示；函数未安装时返回 [`SchemaError::BoundaryFunctionMissing`]。
pub async fn verify_runtime_role_boundary(pool: &PgPool, role: &str) -> Result<(), SchemaError> {
    let result = sqlx::query("SELECT sem_verify_runtime_role_boundary($1)")
        .bind(role)
        .execute(pool)
        .await;
    match result {
        Ok(_) => Ok(()),
        Err(e) => {
            if let Some(db) = e.as_database_error() {
                let message = db.message();
                if message.contains("function sem_verify_runtime_role_boundary")
                    && message.contains("does not exist")
                {
                    return Err(SchemaError::BoundaryFunctionMissing);
                }
                if message.contains("runtime-role-boundary:") {
                    return Err(SchemaError::BoundaryViolated(message.to_string()));
                }
            }
            Err(SchemaError::Database(e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encodes_lowercase() {
        assert_eq!(hex(&[0x0f, 0xa0, 0x01]), "0fa001");
        assert!(hex(&[]).is_empty());
    }

    #[test]
    fn boundary_function_missing_is_named_for_the_operator() {
        let e = SchemaError::BoundaryFunctionMissing;
        let text = e.to_string();
        assert!(text.contains("migration 0005"), "{text}");
    }
}
