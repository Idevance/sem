//! `/ops/sem/v1` 路由实现（6/8 端点；`/runners` 列表与详情按 089 状态日志
//! 记录的连接身份映射决策暂缓，见 `DEV-TASK-089`）。
//!
//! 语义基线：协议 IVP-SEM-OPS-001 v0.2.0；写面冲突/幂等映射 =
//! D-15 §4.4（problem.rs::map_identity_error）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, Request as HttpRequest, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use sem_application::identity::{
    issue_enrollment, issue_enrollment_for_computer, revoke_enrollment, revoke_runner,
    IssueEnrollmentCommand, IssueEnrollmentForComputerCommand, RevokeEnrollmentCommand,
    RevokeRunnerCommand,
};
use sem_domain::identity::{
    clamp_enrollment_ttl, ENROLLMENT_TTL_MAX_SECONDS, ENROLLMENT_TTL_MIN_SECONDS,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::identity::store::PgIdentityTx;
use crate::ops::auth::{AuthError, OpPrincipal};
use crate::ops::problem::{
    auth_source_unavailable, forbidden, invalid_body, map_identity_error, not_found, problem,
    rate_limited, server_error, unauthorized,
};
use crate::ops::rate::RateKind;
use crate::ops::{OpsState, SCOPE_READ, SCOPE_WRITE};

// ---------------------------------------------------------------------------
// 方法守卫（外层中间件，先于认证）
// ---------------------------------------------------------------------------

/// 路由模式表：`(pattern, allowed_method)`。`*` 匹配任意单段。
/// 语义 = 协议 IVP-SEM-OPS-001 §4 / D-13 §5 扩展：对已存在路径使用非约定
/// 方法 → 405（带 Allow 头）**先于认证**；未匹配路径（真 404）直接放行给
/// 路由层（认证 route_layer 不包裹 fallback，故 404 匿名，可接受——协议
/// 的 404 语义针对"认证后的未知资源 id"，非未知路径）。
const ROUTE_METHODS: &[(&str, axum::http::Method)] = &[
    ("/ops/sem/v1/health", axum::http::Method::GET),
    ("/ops/sem/v1/computers", axum::http::Method::GET),
    ("/ops/sem/v1/computers/*/audit", axum::http::Method::GET),
    ("/ops/sem/v1/enrollments", axum::http::Method::POST),
    (
        "/ops/sem/v1/enrollments/*/revocation",
        axum::http::Method::POST,
    ),
    (
        "/ops/sem/v1/computers/*/runners/revocation",
        axum::http::Method::POST,
    ),
];

fn pattern_matches(pattern: &str, path: &str) -> bool {
    let mut pattern_segments = pattern.split('/');
    let mut path_segments = path.split('/');
    loop {
        match (pattern_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(expected), Some(actual)) if expected == actual || expected == "*" => continue,
            _ => return false,
        }
    }
}

pub async fn method_guard(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let method = request.method().clone();
    for (pattern, allowed) in ROUTE_METHODS {
        if pattern_matches(pattern, path) {
            if *allowed == method {
                return next.run(request).await;
            }
            let mut response = problem(
                StatusCode::METHOD_NOT_ALLOWED,
                "method-not-allowed",
                "Method Not Allowed",
                Some(format!("this ops endpoint accepts {allowed} only")),
            );
            if let Ok(value) = axum::http::HeaderValue::from_str(allowed.as_str()) {
                response.headers_mut().insert(header::ALLOW, value);
            }
            return response;
        }
    }
    next.run(request).await
}

// ---------------------------------------------------------------------------
// 认证中间件（仅认证；scope 检查在各 handler 内执行）
// ---------------------------------------------------------------------------

pub async fn auth_middleware(
    State(state): State<Arc<OpsState>>,
    request: HttpRequest<axum::body::Body>,
    next: Next,
) -> Response {
    let Some(raw) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return unauthorized(
            "unauthorized",
            "missing bearer token; ops surface requires an operator JWT with audience \
             `sem-ops`",
        );
    };
    let principal = match state.authenticator.authenticate(raw).await {
        Ok(principal) => principal,
        Err(AuthError::KeySourceUnavailable) => return auth_source_unavailable(),
        Err(error) => {
            return unauthorized(
                error.problem_type(),
                match error {
                    AuthError::Expired => "token expired",
                    AuthError::WrongAudience => "token audience does not include `sem-ops`",
                    AuthError::IssuerMismatch => {
                        "token issuer is not the configured operator issuer"
                    }
                    AuthError::MissingSubject => {
                        "token carries no usable subject (operator attribution required)"
                    }
                    _ => "token rejected (signature, algorithm allowlist or kid)",
                },
            )
        }
    };
    let mut request = request;
    request.extensions_mut().insert(principal);
    next.run(request).await
}

pub(crate) fn require_scope(principal: &OpPrincipal, scope: &str) -> Option<Response> {
    if principal.has_scope(scope) {
        None
    } else {
        Some(forbidden())
    }
}

pub(crate) async fn rate_check(
    state: &OpsState,
    principal: &OpPrincipal,
    kind: RateKind,
) -> Option<Response> {
    state
        .rate
        .check(&principal.subject, kind)
        .err()
        .map(rate_limited)
}

// ---------------------------------------------------------------------------
// 读端点（scope: sem-ops-read）
// ---------------------------------------------------------------------------

/// GET /health — 服务存活 + 组件就绪摘要（D-13 §SemHealth；V1 仅报告有真实
/// 检查来源的组件：persistence（SELECT 1）与 ops_api。其余组件在获得真实
/// 就绪信号前不输出，绝不伪造 ready）。
pub async fn health(
    State(state): State<Arc<OpsState>>,
    Extension(principal): Extension<OpPrincipal>,
) -> Response {
    if let Some(response) = require_scope(&principal, SCOPE_READ) {
        return response;
    }
    if let Some(response) = rate_check(&state, &principal, RateKind::General).await {
        return response;
    }
    let persistence_ready: Result<Option<i32>, _> = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_optional(&state.pool)
        .await;
    let persistence = match persistence_ready {
        Ok(Some(_)) => "ready",
        _ => "not_ready",
    };
    let status = if persistence == "ready" {
        "alive"
    } else {
        "degraded"
    };
    Json(json!({
        "status": status,
        "components": [
            { "component": "persistence", "readiness": persistence },
            { "component": "ops_api", "readiness": "ready" },
        ],
        "observed_at": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    }))
    .into_response()
}

#[derive(Deserialize, sqlx::FromRow)]
struct ComputerSummaryRow {
    computer_id: Uuid,
    display_name: String,
    state: String,
    created_at: DateTime<Utc>,
    current_runner_id: Option<Uuid>,
    current_runner_state: Option<String>,
    key_version: Option<i64>,
    last_authenticated_at: Option<DateTime<Utc>>,
    unconsumed_code_count: i64,
}

/// GET /computers — SEM 自有身份事实清单（协议 §4；六维 Runner 状态在
/// /runners，暂缓见任务档案）。
pub async fn list_computers(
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
    let rows: Result<Vec<ComputerSummaryRow>, _> = sqlx::query_as(
        "SELECT c.computer_id, c.display_name, c.status::text AS state, c.created_at, \
                r.runner_id AS current_runner_id, \
                r.status::text AS current_runner_state, \
                r.current_key_version AS key_version, \
                r.last_authenticated_at, \
                (SELECT COUNT(*) FROM computer_enrollment_code e \
                  WHERE e.computer_id = c.computer_id \
                    AND e.consumed_at IS NULL AND e.revoked_at IS NULL) \
                  AS unconsumed_code_count \
         FROM computer c \
         LEFT JOIN runner r ON r.computer_id = c.computer_id AND r.status = 'active' \
         ORDER BY c.computer_id \
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&state.pool)
    .await;
    let Ok(rows) = rows else {
        return server_error();
    };
    let computers: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "computer_id": row.computer_id,
                "display_name": row.display_name,
                "state": row.state,
                "created_at": row.created_at,
                "current_runner_id": row.current_runner_id,
                "current_runner_state": row.current_runner_state,
                "key_version": row.key_version,
                "last_authenticated_at": row.last_authenticated_at,
                "unconsumed_code_count": row.unconsumed_code_count,
            })
        })
        .collect();
    Json(json!({ "computers": computers })).into_response()
}

#[derive(Deserialize, sqlx::FromRow)]
struct AuditEventRow {
    event_id: Uuid,
    occurred_at: DateTime<Utc>,
    action: String,
    computer_id: Option<Uuid>,
    runner_id: Option<Uuid>,
    enrollment_code_id: Option<Uuid>,
    key_version: Option<i64>,
    operator: Option<String>,
    detail: serde_json::Value,
}

/// GET /computers/{computer_id}/audit — 追加式身份审计时间线（升序，
/// (occurred_at, event_id) 元组键集分页；`after` 为上一页末尾 event_id）。
pub async fn computer_audit(
    State(state): State<Arc<OpsState>>,
    Extension(principal): Extension<OpPrincipal>,
    Path(computer_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if let Some(response) = require_scope(&principal, SCOPE_READ) {
        return response;
    }
    if let Some(response) = rate_check(&state, &principal, RateKind::General).await {
        return response;
    }
    let limit = match parsed_limit(&params, 100, 500) {
        Ok(limit) => limit,
        Err(boxed) => return *boxed,
    };
    let after = params.get("after").filter(|v| !v.is_empty());
    let cursor: Option<(DateTime<Utc>, Uuid)> = match after {
        None => None,
        Some(raw) => match Uuid::parse_str(raw) {
            Err(_) => return invalid_body("after must be a UUID audit event id"),
            Ok(event_id) => {
                let occurred_at: Result<Option<DateTime<Utc>>, _> = sqlx::query_scalar(
                    "SELECT occurred_at FROM identity_audit_event WHERE event_id = $1",
                )
                .bind(event_id)
                .fetch_optional(&state.pool)
                .await;
                match occurred_at {
                    Ok(Some(occurred_at)) => Some((occurred_at, event_id)),
                    Ok(None) => return not_found("audit cursor event unknown to SEM"),
                    Err(_) => return server_error(),
                }
            }
        },
    };
    let exists: Result<Option<i32>, _> =
        sqlx::query_scalar("SELECT 1 FROM computer WHERE computer_id = $1")
            .bind(computer_id)
            .fetch_optional(&state.pool)
            .await;
    if !matches!(exists, Ok(Some(_))) {
        return not_found("computer unknown to SEM");
    }
    let rows: Result<Vec<AuditEventRow>, _> = sqlx::query_as(
        "SELECT event_id, occurred_at, action, computer_id, runner_id, \
                enrollment_code_id, key_version, operator, detail \
         FROM identity_audit_event \
         WHERE computer_id = $1 \
           AND ($2::timestamptz IS NULL OR (occurred_at, event_id) > ($2, $3)) \
         ORDER BY occurred_at ASC, event_id ASC \
         LIMIT $4",
    )
    .bind(computer_id)
    .bind(cursor.as_ref().map(|(at, _)| *at))
    .bind(cursor.as_ref().map(|(_, id)| *id))
    .bind(limit)
    .fetch_all(&state.pool)
    .await;
    let Ok(rows) = rows else {
        return server_error();
    };
    let has_more = (rows.len() as i64) == limit;
    let events: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            json!({
                "event_id": row.event_id,
                "occurred_at": row.occurred_at,
                "action": row.action,
                "computer_id": row.computer_id,
                "runner_id": row.runner_id,
                "enrollment_code_id": row.enrollment_code_id,
                "key_version": row.key_version,
                "operator": row.operator,
                "detail": row.detail,
            })
        })
        .collect();
    let next_after = if has_more {
        rows.last()
            .map(|row| json!(row.event_id))
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Json(json!({
        "computer_id": computer_id,
        "events": events,
        "next_after": next_after,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// 写端点（scope: sem-ops-write；同一应用服务命令 + 同事务审计）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IssueBody {
    display_name: Option<String>,
    computer_id: Option<Uuid>,
    ttl_seconds: Option<i64>,
}

/// POST /enrollments — 签发一次性注册码（D-15 §4.1；非幂等）。
pub async fn issue_enrollment_handler(
    State(state): State<Arc<OpsState>>,
    Extension(principal): Extension<OpPrincipal>,
    body: Bytes,
) -> Response {
    if let Some(response) = require_scope(&principal, SCOPE_WRITE) {
        return response;
    }
    if let Some(response) = rate_check(&state, &principal, RateKind::Issue).await {
        return response;
    }
    let parsed: IssueBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(error) => {
            return invalid_body(&format!("request body is not valid for issue: {error}"))
        }
    };
    if let Err(detail) = validate_issue_body(&parsed) {
        return invalid_body(&detail);
    }
    if let Err(response) = validate_ttl(parsed.ttl_seconds).map_err(|detail| invalid_body(&detail))
    {
        return response;
    }
    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(_) => return server_error(),
    };
    let issued = match parsed.computer_id {
        Some(computer_id) => {
            issue_enrollment_for_computer(
                &mut tx,
                &state.ports,
                IssueEnrollmentForComputerCommand {
                    computer_id,
                    operator: principal.subject.clone(),
                    ttl_seconds: parsed.ttl_seconds,
                },
            )
            .await
        }
        None => {
            issue_enrollment(
                &mut tx,
                &state.ports,
                IssueEnrollmentCommand {
                    display_name: parsed.display_name.unwrap_or_default(),
                    operator: principal.subject.clone(),
                    ttl_seconds: parsed.ttl_seconds,
                },
            )
            .await
        }
    };
    let issued = match issued {
        Ok(issued) => issued,
        Err(error) => {
            let response = map_identity_error(error);
            let _ = tx.rollback().await;
            return response;
        }
    };
    if tx.commit().await.is_err() {
        return server_error();
    }
    // 明文码只出现在本响应；绝不记录日志（runbook/协议 §5.4 纪律）。
    (
        StatusCode::CREATED,
        Json(json!({
            "computer_id": issued.computer_id,
            "enrollment_code_id": issued.enrollment_code_id,
            "code": issued.code,
            "expires_at": issued.expires_at,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct RevokeReasonBody {
    reason: Option<String>,
}

/// POST /enrollments/{id}/revocation — 撤销未消费注册码（D-15 §4.2：
/// 非幂等；已撤销 → 409）。
pub async fn revoke_enrollment_code(
    State(state): State<Arc<OpsState>>,
    Extension(principal): Extension<OpPrincipal>,
    Path(enrollment_code_id): Path<Uuid>,
    body: Bytes,
) -> Response {
    if let Some(response) = require_scope(&principal, SCOPE_WRITE) {
        return response;
    }
    if let Some(response) = rate_check(&state, &principal, RateKind::General).await {
        return response;
    }
    let parsed: RevokeReasonBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(error) => return invalid_body(&format!("request body is not valid: {error}")),
    };
    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(_) => return server_error(),
    };
    let revocation = revoke_enrollment(
        &mut tx,
        &state.ports,
        RevokeEnrollmentCommand {
            enrollment_code_id,
            operator: principal.subject.clone(),
            reason: parsed.reason,
        },
    )
    .await;
    let revocation = match revocation {
        Ok(revocation) => revocation,
        Err(error) => {
            let response = map_identity_error(error);
            let _ = tx.rollback().await;
            return response;
        }
    };
    if tx.commit().await.is_err() {
        return server_error();
    }
    Json(json!({
        "enrollment_code_id": revocation.enrollment_code_id,
        "revoked_at": revocation.revoked_at,
        "operator": principal.subject,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RunnerRevocationBody {
    expected_runner_id: Uuid,
    reason: Option<String>,
}

/// POST /computers/{computer_id}/runners/revocation — CAS 撤销 Runner
/// （D-15 §4.3；世代回放幂等；同事务撤销全部未消费码）。
pub async fn revoke_runner_handler(
    State(state): State<Arc<OpsState>>,
    Extension(principal): Extension<OpPrincipal>,
    Path(computer_id): Path<Uuid>,
    body: Bytes,
) -> Response {
    if let Some(response) = require_scope(&principal, SCOPE_WRITE) {
        return response;
    }
    if let Some(response) = rate_check(&state, &principal, RateKind::General).await {
        return response;
    }
    let parsed: RunnerRevocationBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(error) => return invalid_body(&format!("request body is not valid: {error}")),
    };
    let Some(reason) = parsed
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    else {
        return invalid_body("reason is required and must not be empty");
    };
    let mut tx = match PgIdentityTx::begin(&state.pool).await {
        Ok(tx) => tx,
        Err(_) => return server_error(),
    };
    let outcome = revoke_runner(
        &mut tx,
        &state.ports,
        RevokeRunnerCommand {
            computer_id,
            expected_runner_id: parsed.expected_runner_id,
            operator: principal.subject.clone(),
            reason: reason.to_owned(),
        },
    )
    .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            let response = map_identity_error(error);
            let _ = tx.rollback().await;
            return response;
        }
    };
    if tx.commit().await.is_err() {
        return server_error();
    }
    Json(json!({
        "computer_id": outcome.computer_id,
        "runner_id": outcome.runner_id,
        "revocation_event_id": outcome.revocation_event_id,
        "invalidated_enrollment_codes": outcome.invalidated_enrollment_codes,
        "replay": outcome.replay,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// 公共小工具
// ---------------------------------------------------------------------------

type LimitCheck = Result<i64, Box<Response>>;

pub(crate) fn parsed_limit(params: &HashMap<String, String>, default: i64, max: i64) -> LimitCheck {
    let Some(raw) = params.get("limit") else {
        return Ok(default);
    };
    match raw.parse::<i64>() {
        Ok(value) if (1..=max).contains(&value) => Ok(value),
        _ => Err(Box::new(invalid_body(&format!(
            "limit must be an integer in 1..={max}"
        )))),
    }
}

fn validate_issue_body(body: &IssueBody) -> Result<(), String> {
    match (&body.computer_id, &body.display_name) {
        (Some(_), _) => Ok(()),
        (None, Some(name)) if !name.trim().is_empty() => Ok(()),
        (None, _) => Err("display_name is required when computer_id is absent".to_owned()),
    }
}

fn validate_ttl(ttl: Option<i64>) -> Result<i64, String> {
    clamp_enrollment_ttl(ttl).map_err(|_| {
        format!(
            "ttl_seconds outside configured bounds ({}-{})",
            ENROLLMENT_TTL_MIN_SECONDS, ENROLLMENT_TTL_MAX_SECONDS
        )
    })
}
