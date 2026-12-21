//! 操作员 JWT 验证——复用平台统一件 `idevance_common_jwt`（与 api-gateway、
//! pm-api 同源：JWKS 缓存 + kid 严格验证 + 冷却式按需刷新 + 防刷新风暴），
//! 不在 SEM 内重造 JWT/JWKS 机制。
//!
//! - 每请求：Bearer 解析 → `verify_token_with_issuer`（RS256、exp/nbf、
//!   可选 aud/iss）→ `sub` 非空 + scope 解析。
//! - JWKS 源失败（拉取/解析/构造）→ [`AuthError::KeySourceUnavailable`] →
//!   503，绝不 fail-open。
//! - TBD ① 定案（2026-12-21，DEV-TASK-092）：平台令牌为标准形态——
//!   issuer 权威盖写 `scope="access"`、`aud="coder-micro-services"`（业务
//!   claims 覆盖不了，且网关拒绝 scope≠access 的令牌），操作员授权来自
//!   iam 注入的 `roles` claim。SEM 因此：期望 aud 默认 `coder-micro-services`
//!   （`SEM_OPS_EXPECT_AUD` 可覆盖）；有效 ops scope = **roles→scope 映射**
//!   （`SEM_OPS_WRITE_ROLES` 默认 `admin`、`SEM_OPS_READ_ROLES` 默认 `*`
//!   即任意已认证主体）∪ 令牌显式 `sem-ops-*` scope 声明（未来签发路径兼容）。
//!
//! 测试：`with_pem` 以静态 PEM 构建验证器（`from_pem`，kid=`default`），
//! 令牌用 `idevance_common_jwt::sign_token` 签发，零 HTTP。

use std::collections::HashSet;
use std::sync::Arc;

use idevance_common_jwt::{verify_token_with_issuer, JWKSCache, JwksConfig, VerifyError};
use serde_json::Value;

/// 单条 JWT 上的操作员身份（scope 集合由 handler 逐操作检查）。
#[derive(Debug, Clone)]
pub struct OpPrincipal {
    pub subject: String,
    pub scopes: HashSet<String>,
}

impl OpPrincipal {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }
}

#[derive(Debug)]
pub enum AuthError {
    MissingToken,
    /// 存在 Bearer 但无法解析/签名错/kid 未知。
    InvalidToken,
    Expired,
    WrongAudience,
    IssuerMismatch,
    /// `sub` 缺失或为空——审计 operator 必须可归因，绝不放行。
    MissingSubject,
    KeySourceUnavailable,
}

impl AuthError {
    pub fn status(&self) -> axum::http::StatusCode {
        match self {
            AuthError::KeySourceUnavailable => axum::http::StatusCode::SERVICE_UNAVAILABLE,
            _ => axum::http::StatusCode::UNAUTHORIZED,
        }
    }

    pub fn problem_type(&self) -> &'static str {
        match self {
            AuthError::KeySourceUnavailable => "sem-ops-auth-source-unavailable",
            AuthError::Expired => "expired",
            AuthError::WrongAudience => "wrong-audience",
            AuthError::IssuerMismatch => "issuer-mismatch",
            _ => "unauthorized",
        }
    }
}

pub struct OpsAuthenticator {
    cache: Arc<JWKSCache>,
    expected_aud: Option<String>,
    expected_iss: Option<String>,
    /// 拥有任一列出角色 → 授予 `sem-ops-read`；`*` = 任意已认证主体。
    read_roles: Vec<String>,
    /// 拥有任一列出角色 → 授予 `sem-ops-write`；`*` = 任意已认证主体。
    write_roles: Vec<String>,
}

impl OpsAuthenticator {
    /// 生产构造：JWKS 经 HTTP 拉取并缓存（与 gateway 同款 `JwksConfig` 语义；
    /// 默认 URL 即平台 token-service 内网端点）。
    pub fn from_jwks_url(
        jwks_url: String,
        issuer: Option<String>,
        expected_aud: Option<String>,
        read_roles: Vec<String>,
        write_roles: Vec<String>,
    ) -> Result<Self, String> {
        let config = JwksConfig {
            url: jwks_url,
            ..JwksConfig::default()
        };
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("ops JWKS client rejected: {e}"))?;
        Ok(Self {
            cache: Arc::new(JWKSCache::new(config, http)),
            expected_aud,
            expected_iss: issuer,
            read_roles,
            write_roles,
        })
    }

    /// 测试构造：静态 PEM 公钥（kid 固定 `default`，与平台 legacy 签名语义一致）。
    pub fn with_pem(
        public_pem: &str,
        issuer: Option<String>,
        expected_aud: Option<String>,
        read_roles: Vec<String>,
        write_roles: Vec<String>,
    ) -> Self {
        Self {
            cache: Arc::new(JWKSCache::from_pem(public_pem).expect("static PEM key")),
            expected_aud,
            expected_iss: issuer,
            read_roles,
            write_roles,
        }
    }

    pub fn expected_iss(&self) -> Option<&String> {
        self.expected_iss.as_ref()
    }

    pub fn expected_aud(&self) -> Option<&String> {
        self.expected_aud.as_ref()
    }

    /// 验证 Bearer token；成功返回操作员身份。
    pub async fn authenticate(&self, token: &str) -> Result<OpPrincipal, AuthError> {
        let claims: Value = verify_token_with_issuer(
            token,
            &self.cache,
            self.expected_aud.as_deref(),
            self.expected_iss.as_deref(),
        )
        .await
        .map_err(|error| match error {
            VerifyError::Expired => AuthError::Expired,
            VerifyError::AudienceMismatch { .. } => AuthError::WrongAudience,
            VerifyError::Jwks(_) => AuthError::KeySourceUnavailable,
            VerifyError::SignatureInvalid | VerifyError::Malformed(_) => AuthError::InvalidToken,
        })?;
        let Some(subject) = claims
            .get("sub")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            return Err(AuthError::MissingSubject);
        };
        // 平台令牌 scope 由 issuer 权威盖写为 "access"（语义=网关通行），
        // 不携带 sem-ops 粒度——有效 ops scope 从 roles 映射派生；令牌若显式
        // 声明 sem-ops-* scope（未来签发路径）则一并并入。
        let mut scopes = HashSet::new();
        if let Some(scope) = claims.get("scope").and_then(Value::as_str) {
            scopes.extend(
                scope
                    .split_whitespace()
                    .filter(|s| s.starts_with("sem-ops-"))
                    .map(str::to_owned),
            );
        }
        let roles: Vec<String> = match claims.get("roles") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(Value::String(raw)) => raw.split_whitespace().map(str::to_owned).collect(),
            _ => Vec::new(),
        };
        let has_role = |wanted: &[String]| -> bool {
            wanted.iter().any(|r| r == "*") || roles.iter().any(|r| wanted.contains(r))
        };
        if has_role(&self.read_roles) {
            scopes.insert(super::SCOPE_READ.to_owned());
        }
        if has_role(&self.write_roles) {
            scopes.insert(super::SCOPE_WRITE.to_owned());
        }
        Ok(OpPrincipal { subject, scopes })
    }
}

/// 默认 issuer：平台 token-service（与 gateway `api-gateway.toml` 的
/// `issuer = "superpowers-token-service"` 一致）。
pub const DEFAULT_EXPECTED_ISSUER: &str = "superpowers-token-service";

/// 默认期望 aud：平台用户令牌的固定受众（token-service issuer 权威值）。
pub const DEFAULT_EXPECTED_AUD: &str = "coder-micro-services";

/// 默认读角色：`*` = 任意已认证平台主体可读运维状态。
pub const DEFAULT_READ_ROLES: &str = "*";

/// 默认写角色：平台管理员（`admin`）。
pub const DEFAULT_WRITE_ROLES: &str = "admin";

/// 默认 JWKS URL（与 `JwksConfig::default()` 一致；部署用网关同款内网端点）。
pub const DEFAULT_JWKS_URL: &str = "http://token-service:8082/.well-known/jwks.json";
