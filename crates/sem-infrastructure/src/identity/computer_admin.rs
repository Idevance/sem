//! admin `computer delete`（DEV-TASK-145 T-2）：orphan Computer 删除。
//!
//! 安全语义（任务契约，Owner 2026-12-25 裁决 ④ → DEV-TASK-145）：
//! - 仅允许删除**无 active runner 且无未消费注册码**的 computer（缺一拒绝；
//!   `consumed_at`/`revoked_at` 双空 = 未消费，过期不豁免——expired 且从未
//!   消费/撤销的码必须先经 `admin enrollment revoke` 再删除）；
//! - 默认 dry-run：只产出删除计划（行 + 全部引用计数），零写入；显式
//!   `--force` 才实删；
//! - 删除动作写 identity audit（action `computer.deleted`，actor = operator，
//!   迁移 0015 扩展 action CHECK）；
//! - 级联策略（migrations 0002/0006/0012/0013 引用面核对）：全部 FK 均为
//!   默认 `NO ACTION`，**不改任何表的 ON DELETE 行为**——应用层在单事务内
//!   按依赖序先删子行再删父行（child-first 显式枚举；dry-run 计数与实删
//!   语句同 WHERE，数字一一对应）；
//! - 保留面（无 FK 的事实/账本，删除后不动）：`identity_audit_event`（保护
//!   触发器禁 UPDATE/DELETE，computer_id 为无 FK 事实列）、
//!   `runner_install_audit`（command_id/runner_id 均无 FK，安装史保留）、
//!   `execution`（runner_id 无 FK，绑定事实保留）、`inbox`/`release_log`/
//!   `execution_allocation_outbox`（无 runner/computer 引用）、
//!   `runner_guidance_template`（模板库，非 per-computer）。
//!
//! 引用面（核对 migrations）：
//! - FK → `computer`：`runner`、`computer_enrollment_code`；
//! - FK → `runner`：`runner_public_key`、`runner_auth_challenge`、
//!   `runner_key_rotation`、`runner_data_session`、`runner_heartbeat_state`、
//!   `runner_resource_report`、`execution_delivery`、`runner_install_command`、
//!   `runner_setup_ticket`、`runner_discovery_report`；
//! - FK → `computer_enrollment_code`：`runner_enrollment_request`；
//! - FK → `runner_install_command`：`runner_install_progress`、
//!   `runner_install_result`、`runner_discovery_report.command_id`；
//! - `execution_observation.delivery_id` → `execution_delivery`（删投递前
//!   必须先删观测）。
//!
//! 串行化锚：`SELECT ... FOR UPDATE` 锁 computer 行。并发 enroll/redeem/
//! runner 注册经由 FK `KEY SHARE` 锁与 `FOR UPDATE` 冲突而阻塞，锁释放后
//! 守卫读到的是终态——删除与并发注册互斥（fail-closed）。

use chrono::{DateTime, Utc};
use sem_application::identity_ports::audit_actions;
use sqlx::PgPool;
use uuid::Uuid;

/// 单条 runner 引用（dry-run 行级列出）。
#[derive(Debug, Clone)]
pub struct RunnerRef {
    pub runner_id: Uuid,
    pub status: String,
    pub current_key_version: i64,
    pub created_at: DateTime<Utc>,
}

/// 单条注册码引用（dry-run 行级列出）。
#[derive(Debug, Clone)]
pub struct EnrollmentCodeRef {
    pub enrollment_code_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// 将随 computer 一起删除的子行计数（与实删语句同 WHERE，dry-run == force）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ChildRowsToDelete {
    pub runner_discovery_report: i64,
    pub runner_setup_ticket: i64,
    pub runner_install_progress: i64,
    pub runner_install_result: i64,
    pub runner_install_command: i64,
    pub execution_observation: i64,
    pub execution_delivery: i64,
    pub runner_data_session: i64,
    pub runner_heartbeat_state: i64,
    pub runner_resource_report: i64,
    pub runner_public_key: i64,
    pub runner_auth_challenge: i64,
    pub runner_key_rotation: i64,
    pub runner: i64,
    pub runner_enrollment_request: i64,
    pub computer_enrollment_code: i64,
    pub computer: i64,
}

impl ChildRowsToDelete {
    /// 删除的子行总数（含 computer 行本身）。
    pub fn total(&self) -> i64 {
        self.runner_discovery_report
            + self.runner_setup_ticket
            + self.runner_install_progress
            + self.runner_install_result
            + self.runner_install_command
            + self.execution_observation
            + self.execution_delivery
            + self.runner_data_session
            + self.runner_heartbeat_state
            + self.runner_resource_report
            + self.runner_public_key
            + self.runner_auth_challenge
            + self.runner_key_rotation
            + self.runner
            + self.runner_enrollment_request
            + self.computer_enrollment_code
            + self.computer
    }
}

/// 删除后保留的引用（dry-run 呈现，供操作员核对遗留事实）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetainedReferences {
    /// identity_audit_event 中引用该 computer 的事件数（追加式账本，保留）。
    pub identity_audit_events: i64,
    /// runner_install_audit 中引用该 computer 任一 runner 的事件数（无 FK，保留）。
    pub runner_install_audit_events: i64,
    /// execution 中 runner_id 指向该 computer 任一 runner 的行数（无 FK 事实列，保留）。
    pub executions_bound_to_runner: i64,
}

/// 删除计划（dry-run 产出物；force 模式在事务内重算同一计划）。
#[derive(Debug, Clone)]
pub struct ComputerDeletePlan {
    pub computer_id: Uuid,
    pub status: String,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
    pub runners: Vec<RunnerRef>,
    pub enrollment_codes: Vec<EnrollmentCodeRef>,
    pub child_rows: ChildRowsToDelete,
    pub retained: RetainedReferences,
}

impl ComputerDeletePlan {
    /// 守卫一：仍处 active 状态的 runner（缺一拒绝）。
    pub fn active_runner_ids(&self) -> Vec<Uuid> {
        self.runners
            .iter()
            .filter(|r| r.status == "active")
            .map(|r| r.runner_id)
            .collect()
    }

    /// 守卫二：未消费注册码（`consumed_at`/`revoked_at` 双空；过期不豁免）。
    pub fn unconsumed_code_ids(&self) -> Vec<Uuid> {
        self.enrollment_codes
            .iter()
            .filter(|c| c.consumed_at.is_none() && c.revoked_at.is_none())
            .map(|c| c.enrollment_code_id)
            .collect()
    }

    /// 两守卫全过 = 可删除。
    pub fn is_deletable(&self) -> bool {
        self.active_runner_ids().is_empty() && self.unconsumed_code_ids().is_empty()
    }
}

/// 删除回执（实删成功后返回）。
#[derive(Debug, Clone)]
pub struct ComputerDeleteReceipt {
    pub computer_id: Uuid,
    pub deleted: ChildRowsToDelete,
    pub audit_event_id: Uuid,
}

#[derive(Debug)]
pub enum ComputerDeleteError {
    ComputerUnknown,
    /// 守卫一拒绝：列出的 runner 仍 active。
    ActiveRunnerPresent(Vec<Uuid>),
    /// 守卫二拒绝：列出的注册码未消费（双空）。
    UnconsumedCodePresent(Vec<Uuid>),
    /// operator 为空（审计 actor 纪律）。
    EmptyOperator,
    Storage(sqlx::Error),
}

impl std::fmt::Display for ComputerDeleteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComputerDeleteError::ComputerUnknown => write!(f, "computer unknown"),
            ComputerDeleteError::ActiveRunnerPresent(ids) => write!(
                f,
                "computer still has active runner(s): {} (revoke via \
                 `admin runner revoke` first)",
                ids.iter()
                    .map(Uuid::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ComputerDeleteError::UnconsumedCodePresent(ids) => write!(
                f,
                "computer still has unconsumed enrollment code(s): {} (revoke via \
                 `admin enrollment revoke` first; expired-but-unrevoked codes count \
                 as unconsumed)",
                ids.iter()
                    .map(Uuid::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ComputerDeleteError::EmptyOperator => {
                write!(f, "operator must be non-empty (audit actor)")
            }
            ComputerDeleteError::Storage(e) => write!(f, "storage: {e}"),
        }
    }
}

impl std::error::Error for ComputerDeleteError {}

/// 单条 DELETE 语句：`$1` = runner_id 数组或 computer_id。
async fn run_bound(
    sql: &str,
    runner_ids: Option<&[Uuid]>,
    computer_id: Option<Uuid>,
    conn: &mut sqlx::PgConnection,
) -> Result<(), sqlx::Error> {
    let mut query = sqlx::query(sql);
    if let Some(ids) = runner_ids {
        query = query.bind(ids.to_vec());
    }
    if let Some(cid) = computer_id {
        query = query.bind(cid);
    }
    query.execute(conn).await?;
    Ok(())
}

/// 单条 count 语句：`$1` = runner_id 数组或 computer_id。
async fn count_bound(
    sql: &'static str,
    runner_ids: Option<&[Uuid]>,
    computer_id: Option<Uuid>,
    conn: &mut sqlx::PgConnection,
) -> Result<i64, sqlx::Error> {
    let mut query = sqlx::query_scalar::<_, i64>(sql);
    if let Some(ids) = runner_ids {
        query = query.bind(ids.to_vec());
    }
    if let Some(cid) = computer_id {
        query = query.bind(cid);
    }
    query.fetch_one(conn).await
}

/// 汇集删除计划（行 + 全部引用计数）。`None` = computer 不存在。
/// 只读，零写入——dry-run 面直接使用。
pub async fn plan_computer_delete(
    pool: &PgPool,
    computer_id: Uuid,
) -> Result<Option<ComputerDeletePlan>, ComputerDeleteError> {
    let Some((status, display_name, created_at, retired_at)) =
        sqlx::query_as::<_, (String, String, DateTime<Utc>, Option<DateTime<Utc>>)>(
            "SELECT status, display_name, created_at, retired_at \
         FROM computer WHERE computer_id = $1",
        )
        .bind(computer_id)
        .fetch_optional(pool)
        .await
        .map_err(ComputerDeleteError::Storage)?
    else {
        return Ok(None);
    };

    let runners = sqlx::query_as::<_, (Uuid, String, i64, DateTime<Utc>)>(
        "SELECT runner_id, status, current_key_version, created_at \
         FROM runner WHERE computer_id = $1 ORDER BY created_at, runner_id",
    )
    .bind(computer_id)
    .fetch_all(pool)
    .await
    .map_err(ComputerDeleteError::Storage)?
    .into_iter()
    .map(
        |(runner_id, status, current_key_version, created_at)| RunnerRef {
            runner_id,
            status,
            current_key_version,
            created_at,
        },
    )
    .collect::<Vec<_>>();

    let enrollment_codes = sqlx::query_as::<
        _,
        (
            Uuid,
            DateTime<Utc>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
        ),
    >(
        "SELECT enrollment_code_id, created_at, expires_at, consumed_at, revoked_at \
         FROM computer_enrollment_code WHERE computer_id = $1 \
         ORDER BY created_at, enrollment_code_id",
    )
    .bind(computer_id)
    .fetch_all(pool)
    .await
    .map_err(ComputerDeleteError::Storage)?
    .into_iter()
    .map(
        |(enrollment_code_id, created_at, expires_at, consumed_at, revoked_at)| EnrollmentCodeRef {
            enrollment_code_id,
            created_at,
            expires_at,
            consumed_at,
            revoked_at,
        },
    )
    .collect::<Vec<_>>();

    let runner_ids = runners.iter().map(|r| r.runner_id).collect::<Vec<_>>();
    let mut conn = pool.acquire().await.map_err(ComputerDeleteError::Storage)?;
    let child_rows = count_child_rows(&mut conn, &runner_ids, computer_id).await?;
    let retained = count_retained(pool, &runner_ids, computer_id).await?;

    Ok(Some(ComputerDeletePlan {
        computer_id,
        status,
        display_name,
        created_at,
        retired_at,
        runners,
        enrollment_codes,
        child_rows,
        retained,
    }))
}

/// 子行计数（与 [`delete_child_rows`] 的 DELETE 同 WHERE——dry-run 数字 ==
/// 实删行数）。runner_ids 为空时 `= ANY($1)` 空数组自然归零。
async fn count_child_rows(
    conn: &mut sqlx::PgConnection,
    runner_ids: &[Uuid],
    computer_id: Uuid,
) -> Result<ChildRowsToDelete, ComputerDeleteError> {
    Ok(ChildRowsToDelete {
        runner_discovery_report: count_bound(
            "SELECT count(*) FROM runner_discovery_report WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_setup_ticket: count_bound(
            "SELECT count(*) FROM runner_setup_ticket WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_install_progress: count_bound(
            "SELECT count(*) FROM runner_install_progress WHERE command_id IN \
             (SELECT command_id FROM runner_install_command WHERE runner_id = ANY($1))",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_install_result: count_bound(
            "SELECT count(*) FROM runner_install_result WHERE command_id IN \
             (SELECT command_id FROM runner_install_command WHERE runner_id = ANY($1))",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_install_command: count_bound(
            "SELECT count(*) FROM runner_install_command WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        execution_observation: count_bound(
            "SELECT count(*) FROM execution_observation WHERE delivery_id IN \
             (SELECT delivery_id FROM execution_delivery WHERE runner_id = ANY($1))",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        execution_delivery: count_bound(
            "SELECT count(*) FROM execution_delivery WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_data_session: count_bound(
            "SELECT count(*) FROM runner_data_session WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_heartbeat_state: count_bound(
            "SELECT count(*) FROM runner_heartbeat_state WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_resource_report: count_bound(
            "SELECT count(*) FROM runner_resource_report WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_public_key: count_bound(
            "SELECT count(*) FROM runner_public_key WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_auth_challenge: count_bound(
            "SELECT count(*) FROM runner_auth_challenge WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_key_rotation: count_bound(
            "SELECT count(*) FROM runner_key_rotation WHERE runner_id = ANY($1)",
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner: count_bound(
            "SELECT count(*) FROM runner WHERE computer_id = $1",
            None,
            Some(computer_id),
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        runner_enrollment_request: count_bound(
            "SELECT count(*) FROM runner_enrollment_request WHERE enrollment_code_id IN \
             (SELECT enrollment_code_id FROM computer_enrollment_code WHERE computer_id = $1)",
            None,
            Some(computer_id),
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        computer_enrollment_code: count_bound(
            "SELECT count(*) FROM computer_enrollment_code WHERE computer_id = $1",
            None,
            Some(computer_id),
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?,
        computer: 1,
    })
}

/// 保留面计数。
async fn count_retained(
    pool: &PgPool,
    runner_ids: &[Uuid],
    computer_id: Uuid,
) -> Result<RetainedReferences, ComputerDeleteError> {
    let (identity_audit_events,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM identity_audit_event WHERE computer_id = $1")
            .bind(computer_id)
            .fetch_one(pool)
            .await
            .map_err(ComputerDeleteError::Storage)?;
    let (runner_install_audit_events,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM runner_install_audit WHERE runner_id = ANY($1)")
            .bind(runner_ids.to_vec())
            .fetch_one(pool)
            .await
            .map_err(ComputerDeleteError::Storage)?;
    let (executions_bound_to_runner,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM execution WHERE runner_id = ANY($1)")
            .bind(runner_ids.to_vec())
            .fetch_one(pool)
            .await
            .map_err(ComputerDeleteError::Storage)?;
    Ok(RetainedReferences {
        identity_audit_events,
        runner_install_audit_events,
        executions_bound_to_runner,
    })
}

/// 实删 orphan computer（单事务；守卫复核 + 依赖序删除 + 审计留痕）。
/// 守卫拒绝时事务回滚，零行变更。
pub async fn delete_computer(
    pool: &PgPool,
    computer_id: Uuid,
    operator: &str,
    reason: Option<&str>,
) -> Result<ComputerDeleteReceipt, ComputerDeleteError> {
    if operator.trim().is_empty() {
        return Err(ComputerDeleteError::EmptyOperator);
    }
    let mut tx = pool.begin().await.map_err(ComputerDeleteError::Storage)?;

    // 串行化锚：锁 computer 行（FK KEY SHARE 与 FOR UPDATE 冲突 → 并发
    // enroll/redeem/runner 注册在锁上排队，锁释放后守卫读到终态）。
    let Some((_status, display_name)) = sqlx::query_as::<_, (String, String)>(
        "SELECT status, display_name FROM computer WHERE computer_id = $1 FOR UPDATE",
    )
    .bind(computer_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(ComputerDeleteError::Storage)?
    else {
        return Err(ComputerDeleteError::ComputerUnknown);
    };

    let runner_rows = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT runner_id, status FROM runner WHERE computer_id = $1",
    )
    .bind(computer_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(ComputerDeleteError::Storage)?;
    let active_runners = runner_rows
        .iter()
        .filter(|(_, status)| status == "active")
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();
    if !active_runners.is_empty() {
        return Err(ComputerDeleteError::ActiveRunnerPresent(active_runners));
    }

    let code_rows = sqlx::query_as::<_, (Uuid, Option<DateTime<Utc>>, Option<DateTime<Utc>>)>(
        "SELECT enrollment_code_id, consumed_at, revoked_at \
         FROM computer_enrollment_code WHERE computer_id = $1",
    )
    .bind(computer_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(ComputerDeleteError::Storage)?;
    let unconsumed = code_rows
        .iter()
        .filter(|(_, consumed, revoked)| consumed.is_none() && revoked.is_none())
        .map(|(id, _, _)| *id)
        .collect::<Vec<_>>();
    if !unconsumed.is_empty() {
        return Err(ComputerDeleteError::UnconsumedCodePresent(unconsumed));
    }

    let runner_ids = runner_rows.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    // 事务内计数（审计 detail 与回执用；与 dry-run 口径一致）。
    let deleted = count_child_rows(&mut tx, &runner_ids, computer_id).await?;

    // 依赖序删除（child-first；FK 全为 NO ACTION，顺序错误即 FK 失败回滚）。
    delete_child_rows(&mut tx, &runner_ids, computer_id).await?;

    // 审计留痕（追加式；保护触发器只禁 UPDATE/DELETE，INSERT 合法）。
    let audit_event_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO identity_audit_event \
         (event_id, action, computer_id, operator, detail) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(audit_event_id)
    .bind(audit_actions::COMPUTER_DELETED)
    .bind(computer_id)
    .bind(operator.trim())
    .bind(serde_json::json!({
        "reason": reason,
        "display_name": display_name,
        "runners": runner_ids,
        "enrollment_codes": code_rows
            .iter()
            .map(|(id, _, _)| id)
            .collect::<Vec<_>>(),
        "guards": ["no_active_runner", "no_unconsumed_enrollment_code"],
        "deleted": serde_json::to_value(&deleted).unwrap_or(serde_json::Value::Null),
    }))
    .execute(&mut *tx)
    .await
    .map_err(ComputerDeleteError::Storage)?;

    sqlx::query("DELETE FROM computer WHERE computer_id = $1")
        .bind(computer_id)
        .execute(&mut *tx)
        .await
        .map_err(ComputerDeleteError::Storage)?;

    tx.commit().await.map_err(ComputerDeleteError::Storage)?;
    Ok(ComputerDeleteReceipt {
        computer_id,
        deleted,
        audit_event_id,
    })
}

/// 依赖序删除（child-first；FK 全为 NO ACTION，顺序错误即 FK 失败回滚）。
async fn delete_child_rows(
    conn: &mut sqlx::PgConnection,
    runner_ids: &[Uuid],
    computer_id: Uuid,
) -> Result<(), ComputerDeleteError> {
    // 1) discovery 报告（FK runner + FK install_command）
    run_bound(
        "DELETE FROM runner_discovery_report WHERE runner_id = ANY($1)",
        Some(runner_ids),
        None,
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    // 2) setup ticket（FK runner）
    run_bound(
        "DELETE FROM runner_setup_ticket WHERE runner_id = ANY($1)",
        Some(runner_ids),
        None,
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    // 3/4) install 命令的子事实（FK command）
    for table in ["runner_install_progress", "runner_install_result"] {
        run_bound(
            &format!(
                "DELETE FROM {table} WHERE command_id IN \
                 (SELECT command_id FROM runner_install_command WHERE runner_id = ANY($1))"
            ),
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?;
    }
    // 5) install 命令（FK runner）
    run_bound(
        "DELETE FROM runner_install_command WHERE runner_id = ANY($1)",
        Some(runner_ids),
        None,
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    // 6) 观测（FK delivery——必须先于投递）
    run_bound(
        "DELETE FROM execution_observation WHERE delivery_id IN \
         (SELECT delivery_id FROM execution_delivery WHERE runner_id = ANY($1))",
        Some(runner_ids),
        None,
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    // 7) 投递（FK runner）
    run_bound(
        "DELETE FROM execution_delivery WHERE runner_id = ANY($1)",
        Some(runner_ids),
        None,
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    // 8-10) 会话 / 心跳 / 资源快照（FK runner）
    for table in [
        "runner_data_session",
        "runner_heartbeat_state",
        "runner_resource_report",
    ] {
        run_bound(
            &format!("DELETE FROM {table} WHERE runner_id = ANY($1)"),
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?;
    }
    // 11-13) 公钥 / challenge / 轮换锚（FK runner）
    for table in [
        "runner_public_key",
        "runner_auth_challenge",
        "runner_key_rotation",
    ] {
        run_bound(
            &format!("DELETE FROM {table} WHERE runner_id = ANY($1)"),
            Some(runner_ids),
            None,
            conn,
        )
        .await
        .map_err(ComputerDeleteError::Storage)?;
    }
    // 14) runner 行（FK computer）
    run_bound(
        "DELETE FROM runner WHERE computer_id = $1",
        None,
        Some(computer_id),
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    // 15) 兑换幂等锚（FK enrollment_code——必须先于注册码）
    run_bound(
        "DELETE FROM runner_enrollment_request WHERE enrollment_code_id IN \
         (SELECT enrollment_code_id FROM computer_enrollment_code WHERE computer_id = $1)",
        None,
        Some(computer_id),
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    // 16) 注册码（FK computer）
    run_bound(
        "DELETE FROM computer_enrollment_code WHERE computer_id = $1",
        None,
        Some(computer_id),
        conn,
    )
    .await
    .map_err(ComputerDeleteError::Storage)?;
    Ok(())
}
