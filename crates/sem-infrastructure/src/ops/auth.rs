//! 操作员 JWT 验证——复用平台统一件 `idevance_common_jwt`（与 api-gateway、
//! pm-api 同源：JWKS 缓存 + kid 严格验证 + 冷却式按需刷新 + 防刷新风暴），
//! 不在 SEM 内重造 JWT/JWKS 机制。
//!
//! - 每请求：Bearer 解析 → `verify_token_with_issuer`（RS256、exp/nbf、
//!   可选 aud/iss）→ `sub` 非空 + scope 解析。
//! - JWKS 源失败（拉取/解析/构造）→ [`AuthError::KeySourceUnavailable`] →
//!   503，绝不 fail-open。
//! - `aud` 语义（协议 §6 `aud=sem-ops`）：平台令牌的 audience 机制未定案
//!   （TBD ①，T5/DEV-TASK-092），部署经 `SEM_OPS_EXPECT_AUD` 显式配置；
//!   未配置时不校验 aud（签名 + issuer + exp 仍然逐请求强制）。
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
}

impl OpsAuthenticator {
    /// 生产构造：JWKS 经 HTTP 拉取并缓存（与 gateway 同款 `JwksConfig` 语义；
    /// 默认 URL 即平台 token-service 内网端点）。
    pub fn from_jwks_url(
        jwks_url: String,
        issuer: Option<String>,
        expected_aud: Option<String>,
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
        })
    }

    /// 测试构造：静态 PEM 公钥（kid 固定 `default`，与平台 legacy 签名语义一致）。
    pub fn with_pem(
        public_pem: &str,
        issuer: Option<String>,
        expected_aud: Option<String>,
    ) -> Self {
        Self {
            cache: Arc::new(JWKSCache::from_pem(public_pem).expect("static PEM key")),
            expected_aud,
            expected_iss: issuer,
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
        let mut scopes = HashSet::new();
        if let Some(scope) = claims.get("scope").and_then(Value::as_str) {
            scopes.extend(scope.split_whitespace().map(str::to_owned));
        }
        if let Some(many) = claims.get("scopes").and_then(Value::as_array) {
            scopes.extend(many.iter().filter_map(Value::as_str).map(str::to_owned));
        }
        Ok(OpPrincipal { subject, scopes })
    }
}

/// 默认 issuer：平台 token-service（与 gateway `api-gateway.toml` 的
/// `issuer = "superpowers-token-service"` 一致）。
pub const DEFAULT_EXPECTED_ISSUER: &str = "superpowers-token-service";

/// 默认 JWKS URL（与 `JwksConfig::default()` 一致；部署用网关同款内网端点）。
pub const DEFAULT_JWKS_URL: &str = "http://token-service:8082/.well-known/jwks.json";
