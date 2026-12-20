//! RFC 9457 `application/problem+json` 响应构造与错误映射。
//!
//! problem `type` 取值与协议 IVP-SEM-OPS-001 §7 一致；写面 IdentityError →
//! status/type 映射以 D-15 §4.4 定稿表为准（实现证据逐条背书）。

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sem_domain::error::IdentityError;
use serde_json::json;

pub fn problem(
    status: StatusCode,
    problem_type: &str,
    title: &str,
    detail: Option<String>,
) -> Response {
    let body = json!({
        "type": problem_type,
        "title": title,
        "status": status.as_u16(),
        "detail": detail,
    });
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

pub fn unauthorized(kind: &str, detail: &str) -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        kind,
        "Unauthorized",
        Some(detail.to_owned()),
    )
}

pub fn forbidden() -> Response {
    problem(
        StatusCode::FORBIDDEN,
        "forbidden",
        "Forbidden",
        Some("authenticated principal lacks the required scope".to_owned()),
    )
}

pub fn not_found(detail: &str) -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "not-found",
        "Not Found",
        Some(detail.to_owned()),
    )
}

pub fn conflict(detail: &str) -> Response {
    problem(
        StatusCode::CONFLICT,
        "conflict",
        "Conflict",
        Some(detail.to_owned()),
    )
}

pub fn invalid_body(detail: &str) -> Response {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid-body",
        "Invalid Body",
        Some(detail.to_owned()),
    )
}

pub fn rate_limited(retry_after_seconds: u64) -> Response {
    let mut response = problem(
        StatusCode::TOO_MANY_REQUESTS,
        "rate-limited",
        "Rate Limited",
        Some("per-principal rate limit exceeded".to_owned()),
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(&retry_after_seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

pub fn server_error() -> Response {
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server-error",
        "Server Error",
        Some("internal error; no state change is guaranteed either way".to_owned()),
    )
}

pub fn auth_source_unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "sem-ops-auth-source-unavailable",
        "Auth Source Unavailable",
        Some("JWKS source unreachable; failing closed".to_owned()),
    )
}

/// IdentityError → ops 写面 HTTP 映射（D-15 §4.4 定稿表；runner 通道的
/// wire code 仅作 runner 协议参照，ops 面用 RFC 9457 problem type 表达）。
pub fn map_identity_error(error: IdentityError) -> Response {
    match error {
        IdentityError::CodeUnknown => not_found("enrollment code unknown to SEM"),
        IdentityError::CodeMalformed | IdentityError::CodeComputerMismatch => problem(
            StatusCode::BAD_REQUEST,
            "invalid-body",
            "Invalid Body",
            Some("enrollment code malformed or not bound to the given computer".to_owned()),
        ),
        IdentityError::CodeRevoked => conflict("enrollment code already revoked (non-idempotent)"),
        IdentityError::CodeAlreadyConsumed => conflict("enrollment code already consumed"),
        IdentityError::CodeExpired => problem(
            StatusCode::GONE,
            "gone",
            "Gone",
            Some("enrollment code expired".to_owned()),
        ),
        IdentityError::ComputerUnknown => not_found("computer unknown to SEM"),
        IdentityError::ComputerRetired => conflict("computer is retired"),
        IdentityError::ComputerOccupied => {
            conflict("computer already has an active runner; revoke it first")
        }
        IdentityError::RunnerUnknown => not_found("no active runner on the given computer"),
        IdentityError::RunnerNotActive => conflict("runner registration is not active"),
        IdentityError::RunnerIdMismatch => {
            conflict("active runner does not match expected_runner_id (CAS)")
        }
        IdentityError::TtlOutOfBounds => invalid_body("ttl_seconds outside configured bounds"),
        IdentityError::StoreConflict(reason) => {
            if reason.contains("required") {
                invalid_body(&reason)
            } else {
                server_error()
            }
        }
        // 其余变体经 ops 写面不可达（redeem/挑战/轮换专属）或纯内部态：
        // 一律 500 且不外泄内部细节。
        _ => server_error(),
    }
}
