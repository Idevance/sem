//! Runner 通道可信 ingress 门禁（PR #16 范围，部署前的自动化边界）。
//!
//! 真路由器 + 真 PostgreSQL 验证门禁语义：
//! - disabled（默认）→ 503 fail-closed；
//! - https + 未配置令牌 → 503；配置弱令牌（<32B）→ 503（纵深防御）；
//! - https + 缺失/错误令牌 → 403；正确令牌 → 放行到业务层（400 = 越过门禁）；
//! - internal-http 明文模式不读取 ingress 令牌（显式声明的受控内网模式）。
//!
//! 真实 TLS 终结、网络隔离与 header 剥离属于部署验证，
//! 见 docs/integration/runner-identity-trusted-ingress-deployment-verification.md，
//! 本文件不宣称已验证这些能力。

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::identity::crypto::ServiceKeySignerAdapter;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
use sqlx::PgPool;
use tower::ServiceExt;

const TOKEN: &str = "test-ingress-token-0123456789abcdef";

fn test_authority() -> CanonicalAuthority {
    CanonicalAuthority::parse("sem.internal:8080").expect("canonical authority")
}

fn service_key() -> Arc<ServiceIdentityKey> {
    let dir = std::env::temp_dir().join(format!(
        "sem-ingress-gate-it-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
}

fn ports() -> Arc<IdentityPorts> {
    Arc::new(IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(service_key())),
    })
}

fn app(pool: PgPool, mode: ChannelMode, trusted_ingress_token: Option<&str>) -> axum::Router {
    sem_infrastructure::identity::router(Arc::new(RunnerChannelState {
        mode,
        trusted_ingress_token: trusted_ingress_token.map(str::to_string),
        authority: Some(test_authority()),
        ports: ports(),
        pool,
        dispatch: Default::default(),
        install: Default::default(),
    }))
}

/// 空 body 的 redeem 请求：门禁放行后业务层返回 400（缺字段）；
/// 门禁本身以 503/403 拒绝。
async fn redeem_status(app: &axum::Router, token_header: Option<&str>) -> StatusCode {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/internal/runner/v1/enrollments/redeem")
        .header("content-type", "application/json")
        .header("host", "sem.internal:8080");
    if let Some(token) = token_header {
        builder = builder.header("x-sem-trusted-ingress-token", token);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from("{}")).unwrap())
        .await
        .expect("router responds");
    response.status()
}

#[sqlx::test(migrations = "../../migrations")]
async fn disabled_mode_fails_closed_by_default(pool: PgPool) {
    let app = app(pool, ChannelMode::Disabled, None);
    assert_eq!(
        redeem_status(&app, None).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn https_without_configured_token_fails_closed(pool: PgPool) {
    let app = app(pool, ChannelMode::Https, None);
    assert_eq!(
        redeem_status(&app, None).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn https_with_weak_configured_token_fails_closed(pool: PgPool) {
    // 纵深防御：即便装配绕过启动校验，通道自身也拒绝 <32 字节令牌。
    let weak = "short-token";
    let app = app(pool, ChannelMode::Https, Some(weak));
    assert_eq!(
        redeem_status(&app, Some(weak)).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "弱令牌必须 fail-closed，而不是放行"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn https_rejects_missing_or_wrong_token(pool: PgPool) {
    let app = app(pool, ChannelMode::Https, Some(TOKEN));
    assert_eq!(redeem_status(&app, None).await, StatusCode::FORBIDDEN);
    assert_eq!(
        redeem_status(&app, Some("wrong-token-0123456789abcdef000")).await,
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn https_with_correct_token_reaches_business_layer(pool: PgPool) {
    let app = app(pool, ChannelMode::Https, Some(TOKEN));
    // 400：门禁已放行，业务层因 body 非法拒绝。
    assert_eq!(
        redeem_status(&app, Some(TOKEN)).await,
        StatusCode::BAD_REQUEST
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn internal_http_does_not_require_ingress_token(pool: PgPool) {
    let app = app(pool, ChannelMode::InternalHttp, None);
    assert_eq!(
        redeem_status(&app, None).await,
        StatusCode::BAD_REQUEST,
        "internal-http 是显式声明的受控内网明文模式，不读取 ingress 令牌"
    );
}
