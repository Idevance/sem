//! SEM 浏览器运维面 `/ops/sem/v1`（协议 IVP-SEM-OPS-001 已批准 v0.2.0；
//! 设计 D-13/D-15，写面语义以 D-15 §4.4 定稿表为准）。
//!
//! - 认证：操作员短时 JWT（`aud=sem-ops`，scope `sem-ops-read`/`sem-ops-write`），
//!   JWKS 验签 fail-closed（JWKS 源不可用 → 503，绝不放行）。
//! - 方法守卫：GET 只挂读路由、POST 只挂写路由；405 产生于路由层，先于
//!   认证（axum `route_layer` 只包裹已匹配方法）。
//! - 写路径与 admin CLI 共用同一应用服务层命令；审计与业务变更同事务。
//! - 传输：internal-http 明文（TLS 延期至 SEM 2.0，仓库 AGENTS 规则 2）；
//!   部署必须做入网限制。残留风险如实记录于 D-15 §7。
//!
//! 启用方式：设置 `SEM_OPS_JWKS_URL` 即挂载本路由；未设置则不挂载（启动
//! 日志明示）。配置非法一律拒绝启动（fail-closed，不静默回退）。

pub mod auth;
pub mod problem;
pub mod rate;
pub mod routes;
pub mod runners;

use std::sync::Arc;

use axum::routing::{get, post};
use axum::{middleware, Router};
use sqlx::PgPool;
use tower_http::cors::CorsLayer;

use sem_application::identity_ports::IdentityPorts;

pub const OPS_API_PREFIX: &str = "/ops/sem/v1";
pub const OPS_AUDIENCE: &str = "sem-ops";
pub const SCOPE_READ: &str = "sem-ops-read";
pub const SCOPE_WRITE: &str = "sem-ops-write";

/// ops 面共享状态。`ports` 与 Runner 通道共享同一应用服务端口集
///（同一服务密钥签发者/同一时钟），保证 CLI 与 ops 写面行为逐字一致。
pub struct OpsState {
    pub pool: PgPool,
    pub ports: Arc<IdentityPorts>,
    pub authenticator: auth::OpsAuthenticator,
    pub rate: rate::RateLimiter,
    pub cors_origins: Vec<String>,
}

/// 从环境解析 ops 配置并构建状态。
///
/// - `SEM_OPS_JWKS_URL`：未设置/为空 → `Ok(None)`（ops 面不挂载）；默认值
///   即平台 token-service 内网端点（`auth::DEFAULT_JWKS_URL`）；
/// - `SEM_OPS_ISSUER`：期望 iss，**默认 `superpowers-token-service`**（与
///   gateway `api-gateway.toml` 一致）；
/// - `SEM_OPS_EXPECT_AUD`：期望 aud，默认 `coder-micro-services`（平台
///   token-service 权威受众，TBD ① 已定案，见 auth.rs 顶部注记）；
/// - `SEM_OPS_READ_ROLES`：授予 `sem-ops-read` 的平台角色（逗号分隔，
///   `*`=任意已认证主体），默认 `*`；
/// - `SEM_OPS_WRITE_ROLES`：授予 `sem-ops-write` 的平台角色，默认 `admin`；
/// - `SEM_OPS_RATE_LIMIT_PER_MIN`：每主体常规限流（60s 固定窗），默认 120；
/// - `SEM_OPS_ISSUE_CAP_PER_HOUR`：每主体签发上限（3600s 固定窗），默认 10
///   （D-15 §6）；
/// - `SEM_OPS_CORS_ORIGINS`：逗号分隔的显式 origin 白名单，无通配；
///   经 api-gateway 前置时通常不需要（同源转发）。
///
/// 配置非法一律返回 `Err` 拒绝启动（fail-closed，不静默回退默认值）。
pub async fn ops_state_from_env(
    pool: PgPool,
    ports: Arc<IdentityPorts>,
) -> Result<Option<OpsState>, String> {
    let Some(jwks_url) = std::env::var("SEM_OPS_JWKS_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
    else {
        tracing::info!("ops surface disabled: SEM_OPS_JWKS_URL is not set");
        return Ok(None);
    };
    let issuer = Some(
        std::env::var("SEM_OPS_ISSUER")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| auth::DEFAULT_EXPECTED_ISSUER.to_owned()),
    );
    let expected_aud = Some(
        std::env::var("SEM_OPS_EXPECT_AUD")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| auth::DEFAULT_EXPECTED_AUD.to_owned()),
    );
    let read_roles = parse_role_list(
        std::env::var("SEM_OPS_READ_ROLES")
            .unwrap_or_else(|_| auth::DEFAULT_READ_ROLES.to_owned())
            .as_str(),
    )?;
    let write_roles = parse_role_list(
        std::env::var("SEM_OPS_WRITE_ROLES")
            .unwrap_or_else(|_| auth::DEFAULT_WRITE_ROLES.to_owned())
            .as_str(),
    )?;
    let general_per_min = parse_u32("SEM_OPS_RATE_LIMIT_PER_MIN", 120)?;
    let issue_per_hour = parse_u32("SEM_OPS_ISSUE_CAP_PER_HOUR", 10)?;
    let cors_origins: Vec<String> = std::env::var("SEM_OPS_CORS_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    let authenticator = auth::OpsAuthenticator::from_jwks_url(
        jwks_url,
        issuer,
        expected_aud,
        read_roles,
        write_roles,
    )
    .map_err(|e| format!("SEM ops auth config rejected: {e}"))?;
    tracing::info!(
        issuer = ?authenticator.expected_iss(),
        expect_aud = ?authenticator.expected_aud(),
        "ops surface enabled"
    );

    Ok(Some(OpsState::new(
        pool,
        ports,
        authenticator,
        general_per_min,
        issue_per_hour,
        cors_origins,
    )))
}

impl OpsState {
    pub fn new(
        pool: PgPool,
        ports: Arc<IdentityPorts>,
        authenticator: auth::OpsAuthenticator,
        general_per_min: u32,
        issue_per_hour: u32,
        cors_origins: Vec<String>,
    ) -> Self {
        Self {
            pool,
            ports,
            authenticator,
            rate: rate::RateLimiter::new(general_per_min, issue_per_hour),
            cors_origins,
        }
    }

    /// ops 路由。所有路由挂在认证 `route_layer` 之后（405 由路由层先于
    /// 认证产生）；scope 检查在各 handler 内执行（读 `sem-ops-read`、
    /// 写 `sem-ops-write`）。
    pub fn router(self: &Arc<Self>) -> Router {
        let cors = if self.cors_origins.is_empty() {
            None
        } else {
            let mut layer = CorsLayer::new();
            for raw in &self.cors_origins {
                match axum::http::HeaderValue::from_str(raw) {
                    Ok(origin) => layer = layer.allow_origin(origin),
                    Err(_) => {
                        tracing::warn!(origin = %raw, "SEM_OPS_CORS_ORIGINS entry is not a valid header value; ignored");
                    }
                }
            }
            // 跨域浏览器 JS 只能读到 Access-Control-Expose-Headers 列出的响应头；
            // 429 的 Retry-After 是运维台倒计时提示的契约字段（IVP-SEM-OPS-001
            // §7/D-13 §5），必须显式暴露，否则前端永远读到 null。
            layer = layer.expose_headers([axum::http::header::RETRY_AFTER]);
            Some(layer)
        };
        let app = Router::new()
            .route(&format!("{OPS_API_PREFIX}/health"), get(routes::health))
            .route(
                &format!("{OPS_API_PREFIX}/computers"),
                get(routes::list_computers),
            )
            .route(
                &format!("{OPS_API_PREFIX}/runners"),
                get(runners::list_runners),
            )
            .route(
                &format!("{OPS_API_PREFIX}/runners/{{runner_id}}"),
                get(runners::get_runner),
            )
            .route(
                &format!("{OPS_API_PREFIX}/computers/{{computer_id}}/audit"),
                get(routes::computer_audit),
            )
            .route(
                &format!("{OPS_API_PREFIX}/enrollments"),
                post(routes::issue_enrollment_handler),
            )
            .route(
                &format!("{OPS_API_PREFIX}/enrollments/{{enrollment_code_id}}/revocation"),
                post(routes::revoke_enrollment_code),
            )
            .route(
                &format!("{OPS_API_PREFIX}/computers/{{computer_id}}/runners/revocation"),
                post(routes::revoke_runner_handler),
            )
            .route_layer(middleware::from_fn_with_state(
                self.clone(),
                routes::auth_middleware,
            ))
            .with_state(self.clone())
            .layer(middleware::from_fn(routes::method_guard));
        match cors {
            Some(layer) => app.layer(layer),
            None => app,
        }
    }
}

/// 逗号分隔的角色清单；`*` 合法（任意已认证主体）。空串 → 空清单（该
/// scope 无任何角色可得——显式收紧必须显式写 `*`）。
fn parse_role_list(raw: &str) -> Result<Vec<String>, String> {
    Ok(raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

fn parse_u32(name: &str, default: u32) -> Result<u32, String> {
    match std::env::var(name) {
        Err(_) => Ok(default),
        Ok(raw) if raw.trim().is_empty() => Ok(default),
        Ok(raw) => raw
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("{name} must be a non-negative integer (got {raw:?})")),
    }
}
