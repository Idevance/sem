//! `/ops/sem/v1/runners` 六维状态读端点（D-13 §3；V1 数据映射定案见
//! DEV-TASK-089b/092 档案）。
//!
//! V1 数据源（0006 数据通道）：`runner_data_session`（连接）、
//! `runner_heartbeat_state`（心跳：liveness/admission 输入/supervisor）、
//! `runner_resource_report`（资源样本）、`DataDispatchPolicy` 新鲜度窗口。
//!
//! V1 映射裁决（2026-12-21，控制会话，记录于任务档案）：
//! - `connection_id` = 当前活跃（未过期未撤销）数据会话 id；`connection_epoch`
//!   = 该会话按签发时间的序数（该 runner 第几代连接；从未连接 = 0——draft
//!   schema min 已同步放宽为 0）；
//! - `liveness`：无心跳 → stale；≤ liveness_seconds → healthy；≤ 2× →
//!   suspect；否则 stale；
//! - `admission`：draining → draining；accepting_work=false → draining（V1
//!   无 admin 停用/隔离状态源，disabled/quarantined 保留）；无心跳 → unknown
//!   （draft 枚举增量）；accepting_work 且未 draining → accepting；
//! - `capacity`：V1 资源载荷为自由 JSON（cpu/memory/disks/runner_load，无
//!   结构化 execution_capacity）→ 一律 `unknown`（绝不伪造可用/受限）；
//! - `dispatch_eligibility`（V1 有界谓词）：活跃会话 + 心跳 healthy +
//!   supervisor healthy + accepting 且未 draining → eligible；否则 ineligible
//!   携带 reason（`no_active_session` / `heartbeat_stale` / `draining` /
//!   `not_accepting_work` / `supervisor_unhealthy`）；资源与 prompt 尺寸由
//!   claim-time 裁决（0009 分配器），不在本读面重复；
//! - `process_registry_state`：V1 心跳无此字段 → `unknown`；
//! - `display_summary`：SEM 预计算（online ⇔ connected ∧ healthy）。
//!
//! host_env/device_id 修订（2026-12-23，IVP-SEM-RUNNER-DATA-001 additive）：
//! - `device_id` = runner 归属的真实 `computer_id`（uuid 字符串；不再恒 null）；
//! - `host_env`：心跳上报的主机环境（ip/os/os_version/arch）原样透出，
//!   四列全 NULL（从未上报）→ null；detail 继承 summary，无需另改。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::identity::DataDispatchPolicy;
use crate::ops::auth::OpPrincipal;
use crate::ops::problem::{not_found, server_error};
use crate::ops::rate::RateKind;
use crate::ops::routes::{parsed_limit, rate_check, require_scope};
use crate::ops::{OpsState, SCOPE_READ};

#[derive(Debug, sqlx::FromRow)]
#[allow(dead_code)] // SQL 行结构完整对齐查询列；部分列仅 detail 语义保留
struct RunnerRuntimeRow {
    runner_id: Uuid,
    computer_id: Uuid,
    runner_status: String,
    created_at: DateTime<Utc>,
    last_authenticated_at: Option<DateTime<Utc>>,
    last_beat_at: Option<DateTime<Utc>>,
    supervisor_state: Option<String>,
    accepting_work: Option<bool>,
    draining: Option<bool>,
    active_execution_count: Option<i32>,
    boot_id: Option<Uuid>,
    host_ip: Option<String>,
    os_name: Option<String>,
    os_version: Option<String>,
    arch: Option<String>,
    session_id: Option<Uuid>,
    session_issued_at: Option<DateTime<Utc>>,
    session_last_seen: Option<DateTime<Utc>>,
    connection_epoch: Option<i64>,
    resource_payload: Option<Value>,
    resource_received_at: Option<DateTime<Utc>>,
}

/// 与 serve 启动同源的窗口参数（45s/120s；env 覆盖经 DataDispatchPolicy 解析）。
fn dispatch_policy() -> DataDispatchPolicy {
    DataDispatchPolicy::from_env().unwrap_or_default()
}

fn freshness_class(
    at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    window_secs: i64,
) -> &'static str {
    match at {
        None => "unknown",
        Some(at) => {
            let age = (now - at).num_seconds();
            if age <= window_secs {
                "fresh"
            } else {
                "stale"
            }
        }
    }
}

fn liveness_class(
    last_beat_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    window_secs: i64,
) -> &'static str {
    match last_beat_at {
        None => "stale",
        Some(at) => {
            let age = (now - at).num_seconds();
            if age <= window_secs {
                "healthy"
            } else if age <= window_secs * 2 {
                "suspect"
            } else {
                "stale"
            }
        }
    }
}

fn admission_class(draining: Option<bool>, accepting_work: Option<bool>) -> &'static str {
    match (draining, accepting_work) {
        (Some(true), _) => "draining",
        (_, Some(false)) => "draining",
        (_, Some(true)) => "accepting",
        // 无心跳（从未接入数据通道）→ unknown（draft 枚举增量）。
        _ => "unknown",
    }
}

fn supervision_class(supervisor_state: Option<&str>) -> &'static str {
    match supervisor_state {
        Some("healthy") => "healthy",
        Some("degraded") => "degraded",
        Some("failed") => "failed",
        _ => "unknown",
    }
}

fn dispatch_eligibility(
    has_session: bool,
    liveness: &str,
    admission: &str,
    supervision: &str,
) -> (bool, Option<&'static str>) {
    if !has_session {
        return (false, Some("no_active_session"));
    }
    if liveness != "healthy" {
        return (false, Some("heartbeat_stale"));
    }
    if supervision == "degraded" || supervision == "failed" {
        return (false, Some("supervisor_unhealthy"));
    }
    if admission == "draining" {
        return (false, Some("draining"));
    }
    if admission == "unknown" {
        return (false, Some("no_heartbeat"));
    }
    (true, None)
}

fn summary_view(row: &RunnerRuntimeRow, now: DateTime<Utc>, policy: &DataDispatchPolicy) -> Value {
    let has_session = row.session_id.is_some();
    let transport = if has_session {
        "connected"
    } else {
        "disconnected"
    };
    let liveness = liveness_class(row.last_beat_at, now, policy.liveness_seconds);
    let admission = admission_class(row.draining, row.accepting_work);
    let supervision = supervision_class(row.supervisor_state.as_deref());
    let (eligible, reason) = dispatch_eligibility(has_session, liveness, admission, supervision);
    let display_summary = if transport == "connected" && liveness == "healthy" {
        "online"
    } else if transport == "disconnected" {
        "offline"
    } else {
        "degraded"
    };
    // 主机环境（心跳上报，原样存储）：四列全 NULL = 从未上报 → null；
    // 任一有值才输出对象（字段级 NULL = 该项未采集，absent→null 语义一致）。
    let host_env = if row.host_ip.is_none()
        && row.os_name.is_none()
        && row.os_version.is_none()
        && row.arch.is_none()
    {
        Value::Null
    } else {
        json!({
            "ip": row.host_ip,
            "os": row.os_name,
            "os_version": row.os_version,
            "arch": row.arch,
        })
    };
    json!({
        "runner_id": row.runner_id,
        "device_id": row.computer_id,
        "connection_id": row.session_id,
        "connection_epoch": row.connection_epoch.unwrap_or(0),
        "supervision_mode": Value::Null,
        "connected_at": row.session_issued_at,
        "last_seen_at": row.last_beat_at.or(row.session_last_seen).or(Some(row.created_at)),
        "capabilities": [],
        "transport": transport,
        "liveness": liveness,
        "admission": admission,
        "capacity": "unknown",
        "dispatch_eligibility": { "eligible": eligible, "reason": reason },
        "supervisor_state": supervision,
        "display_summary": display_summary,
        "host_env": host_env,
    })
}

fn snapshot_view(row: &RunnerRuntimeRow, now: DateTime<Utc>, policy: &DataDispatchPolicy) -> Value {
    let freshness = freshness_class(row.resource_received_at, now, policy.resource_ttl_seconds);
    json!({
        "freshness": freshness,
        "observed_at": row.resource_received_at,
        "boot_id": row.boot_id,
        "sample_seq": Value::Null,
        // V1 载荷为自由 JSON（cpu/memory/disks/runner_load）；结构化
        // execution_capacity/workspace_volume 尚无 V1 数据源 → null（绝不伪造）。
        "cpu": row.resource_payload.as_ref().and_then(|p| p.get("cpu")).cloned().unwrap_or(Value::Null),
        "memory": row.resource_payload.as_ref().and_then(|p| p.get("memory")).cloned().unwrap_or(Value::Null),
        "workspace_volume": Value::Null,
        "execution_capacity": Value::Null,
    })
}

fn detail_view(row: &RunnerRuntimeRow, now: DateTime<Utc>, policy: &DataDispatchPolicy) -> Value {
    let mut detail = summary_view(row, now, policy);
    let object = detail.as_object_mut().expect("summary is an object");
    object.insert(
        "resource_snapshot".to_owned(),
        snapshot_view(row, now, policy),
    );
    object.insert(
        "active_execution_count".to_owned(),
        json!(row.active_execution_count.unwrap_or(0)),
    );
    object.insert("process_registry_state".to_owned(), json!("unknown"));
    detail
}

const RUNNER_RUNTIME_SQL: &str =
    "SELECT r.runner_id, r.computer_id, r.status::text AS runner_status, \
    r.created_at, r.last_authenticated_at, \
    hb.last_beat_at, hb.supervisor_state, hb.accepting_work, hb.draining, \
    hb.active_execution_count, hb.boot_id, hb.host_ip, hb.os_name, hb.os_version, hb.arch, \
    s.session_id, s.issued_at AS session_issued_at, s.last_seen_at AS session_last_seen, \
    (SELECT COUNT(*)::bigint FROM runner_data_session x \
      WHERE x.runner_id = r.runner_id AND x.issued_at <= s.issued_at) AS connection_epoch, \
    rr.payload AS resource_payload, rr.received_at AS resource_received_at \
    FROM runner r \
    LEFT JOIN runner_heartbeat_state hb ON hb.runner_id = r.runner_id \
    LEFT JOIN LATERAL (SELECT ds.session_id, ds.issued_at, ds.last_seen_at \
        FROM runner_data_session ds \
        WHERE ds.runner_id = r.runner_id AND ds.revoked_at IS NULL AND ds.expires_at > now() \
        ORDER BY ds.issued_at DESC LIMIT 1) s ON true \
    LEFT JOIN LATERAL (SELECT rr2.payload, rr2.received_at \
        FROM runner_resource_report rr2 \
        WHERE rr2.runner_id = r.runner_id ORDER BY rr2.received_at DESC LIMIT 1) rr ON true";

/// GET /runners — Runner 六维状态清单（升序 runner_id，limit ≤ 200）。
pub async fn list_runners(
    State(state): State<Arc<OpsState>>,
    Extension(principal): Extension<OpPrincipal>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if let Some(response) = require_scope(&principal, SCOPE_READ) {
        return response;
    }
    if let Some(response) = rate_check(&state, &principal, RateKind::General).await {
        return response;
    }
    let limit = match parsed_limit(&params, 100, 200) {
        Ok(limit) => limit,
        Err(boxed) => return *boxed,
    };
    let policy = dispatch_policy();
    let now = Utc::now();
    let rows: Result<Vec<RunnerRuntimeRow>, _> = sqlx::query_as(&format!(
        "{RUNNER_RUNTIME_SQL} ORDER BY r.runner_id LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(&state.pool)
    .await;
    let Ok(rows) = rows else {
        return server_error();
    };
    let runners: Vec<Value> = rows
        .iter()
        .map(|row| summary_view(row, now, &policy))
        .collect();
    Json(json!({ "runners": runners })).into_response()
}

/// GET /runners/{runner_id} — 单 Runner 详情（含资源快照）。
pub async fn get_runner(
    State(state): State<Arc<OpsState>>,
    Extension(principal): Extension<OpPrincipal>,
    Path(runner_id): Path<Uuid>,
) -> Response {
    if let Some(response) = require_scope(&principal, SCOPE_READ) {
        return response;
    }
    if let Some(response) = rate_check(&state, &principal, RateKind::General).await {
        return response;
    }
    let policy = dispatch_policy();
    let now = Utc::now();
    let row: Result<Option<RunnerRuntimeRow>, _> = sqlx::query_as(&format!(
        "{RUNNER_RUNTIME_SQL} WHERE r.runner_id = $1 LIMIT 1"
    ))
    .bind(runner_id)
    .fetch_optional(&state.pool)
    .await;
    let Ok(Some(row)) = row else {
        return not_found("runner unknown to SEM");
    };
    Json(detail_view(&row, now, &policy)).into_response()
}
