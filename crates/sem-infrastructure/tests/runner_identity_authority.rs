//! Runner 通道 Host / authority 边界（RIV1-P2-02 / IR-05 整改）。
//!
//! 真 HTTP 路由 + 真 PostgreSQL 验证：
//! - transcript 的 authority 只来自配置的 canonical authority；请求 Host 必须
//!   与之**逐字节相同**，服务端不做大小写/端口/尾点/IDNA 归一化；
//! - Host 缺失、重复、非法或不匹配 → `400 AUTHORITY_MISMATCH`，对全部四个
//!   端点生效，且不产生任何数据库副作用；
//! - `X-Forwarded-Host` / `Forwarded` 等代理头永不读取、永不信任；
//! - 通道启用但未配置 canonical authority → `503 AUTHORITY_NOT_CONFIGURED`；
//! - Challenge / Verify / Rotation 的 authority 不一致 → 签名无法验证或幂等冲突；
//! - 跨 origin / authority confusion：别的 origin 的 Host 直接被拒。

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::identity::crypto::ServiceKeySignerAdapter;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
use sem_protocol::ChallengeEnvelope;

const AUTHORITY: &str = "sem.internal:8080";
const OTHER_AUTHORITY: &str = "runner.example.net:8443";
const TOKEN: &str = "test-ingress-token-0123456789abcdef";

const REDEEM: &str = "/internal/runner/v1/enrollments/redeem";
const CHALLENGES: &str = "/internal/runner/v1/auth/challenges";
const VERIFICATIONS: &str = "/internal/runner/v1/auth/verifications";
const ROTATIONS: &str = "/internal/runner/v1/keys/rotations";

fn service_key() -> Arc<ServiceIdentityKey> {
    let dir = std::env::temp_dir().join(format!(
        "sem-authority-it-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
}

fn app(
    pool: PgPool,
    key: Arc<ServiceIdentityKey>,
    mode: ChannelMode,
    authority: Option<&str>,
    token: Option<&str>,
) -> axum::Router {
    let state = RunnerChannelState {
        mode,
        trusted_ingress_token: token.map(str::to_string),
        authority: authority.map(|raw| CanonicalAuthority::parse(raw).expect("canonical")),
        ports: Arc::new(IdentityPorts {
            clock: Arc::new(SystemClock),
            ids: Arc::new(OsIdGenerator),
            random: Arc::new(OsRandomSource),
            hasher: Arc::new(Sha256CodeHasher),
            verifier: Arc::new(Ed25519RunnerKeyVerifier),
            signer: Arc::new(ServiceKeySignerAdapter::new(key)),
        }),
        pool,
    };
    sem_infrastructure::identity::router(Arc::new(state))
}

/// 常规部署形态：https + 可信 ingress 令牌 + canonical authority。
fn standard_app(pool: PgPool, key: Arc<ServiceIdentityKey>) -> axum::Router {
    app(pool, key, ChannelMode::Https, Some(AUTHORITY), Some(TOKEN))
}

struct Req<'a> {
    path: &'a str,
    body: Value,
    host: Option<&'a str>,
    /// 额外头（`host` 以外的代理/转发头、令牌）。
    headers: Vec<(&'static str, String)>,
}

impl<'a> Req<'a> {
    fn new(path: &'a str, body: Value) -> Self {
        Self {
            path,
            body,
            host: Some(AUTHORITY),
            headers: vec![("x-sem-trusted-ingress-token", TOKEN.to_string())],
        }
    }

    fn host(mut self, host: Option<&'a str>) -> Self {
        self.host = host;
        self
    }

    fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_string()));
        self
    }

    /// 不带默认的可信 ingress 令牌（用于伪造/缺失令牌场景）。
    fn without_default_token(mut self) -> Self {
        self.headers.clear();
        self
    }
}

/// 手工构造带重复头的请求（`Request::builder` 可能合并同名头，这里用
/// `HeaderMap::append` 明确制造两个值）。
async fn send_with_headers(
    app: &axum::Router,
    path: &str,
    body: Value,
    host: Option<&str>,
    headers: &[(&'static str, String)],
) -> (StatusCode, Value) {
    let mut map = axum::http::HeaderMap::new();
    if let Some(host) = host {
        map.append("host", host.parse().unwrap());
    }
    for (name, value) in headers {
        map.append(*name, value.parse().unwrap());
    }
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (mut parts, body) = request.into_parts();
    parts.headers = map;
    let request = Request::from_parts(parts, body);
    let response = app.clone().oneshot(request).await.expect("router responds");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn send(app: &axum::Router, req: Req<'_>) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(req.path)
        .header("content-type", "application/json");
    if let Some(host) = req.host {
        builder = builder.header("host", host);
    }
    for (name, value) in &req.headers {
        builder = builder.header(*name, value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(req.body.to_string())).unwrap())
        .await
        .expect("router responds");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).to_string()))
    };
    (status, value)
}

async fn send_with_duplicate_host(
    app: &axum::Router,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    send_with_headers(
        app,
        path,
        body,
        None,
        &[
            ("host", AUTHORITY.to_string()),
            ("host", OTHER_AUTHORITY.to_string()),
            ("x-sem-trusted-ingress-token", TOKEN.to_string()),
        ],
    )
    .await
}

fn challenge_body(computer_id: uuid::Uuid) -> Value {
    json!({
        "message_type": "runner.auth.challenge",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": { "computer_id": computer_id, "purpose": "authenticate" }
    })
}

fn redeem_body(computer_id: uuid::Uuid) -> Value {
    json!({
        "message_type": "runner.enrollment.redeem",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "computer_id": computer_id,
            "enrollment_code": "not-a-code",
            "public_key": STANDARD.encode([0x11; 32]),
            "algorithm": "ed25519"
        }
    })
}

fn verify_body(envelope: &ChallengeEnvelope, signature: &str) -> Value {
    json!({
        "message_type": "runner.auth.verify",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "signature": signature
        }
    })
}

fn rotation_body(envelope: &ChallengeEnvelope, request_id: uuid::Uuid, signature: &str) -> Value {
    // 格式合法的占位凭证：authority 边界与签名校验先于凭证核验，
    // 占位值不影响本文件断言的错误码。
    json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": envelope.computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": STANDARD.encode([0x77; 32]),
            "new_key_version": 2,
            "signature": signature,
            "rotation_credential":
                sem_protocol::format_rotation_credential(request_id, &[1u8; 32])
        }
    })
}

fn rotation_fields(request_id: uuid::Uuid) -> sem_protocol::RotationTranscriptFields {
    sem_protocol::RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode([0x77; 32]),
        new_key_version: 2,
    }
}

/// 一个签名占位（长度合法的 base64，内容随意——authority 校验在签名之前）。
fn placeholder_signature() -> String {
    STANDARD.encode([0u8; 64])
}

/// SQL 直播种子：active computer + active runner（真实 Ed25519 密钥）。
async fn seed_runner(pool: &PgPool, seed: u8) -> (uuid::Uuid, uuid::Uuid, SigningKey) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let computer_id = uuid::Uuid::new_v4();
    let runner_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'authority-it')")
        .bind(computer_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runner (runner_id, computer_id, status, current_key_version) VALUES ($1, $2, 'active', 1)")
        .bind(runner_id)
        .bind(computer_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runner_public_key (runner_id, key_version, algorithm, public_key, status) VALUES ($1, 1, 'ed25519', $2, 'active')")
        .bind(runner_id)
        .bind(key.verifying_key().to_bytes())
        .execute(pool)
        .await
        .unwrap();
    (computer_id, runner_id, key)
}

fn envelope_from(value: &Value) -> ChallengeEnvelope {
    serde_json::from_value(value["envelope"].clone()).expect("envelope")
}

fn sign_auth(envelope: &ChallengeEnvelope, authority: &str, key: &SigningKey) -> String {
    let bytes = sem_protocol::auth_signed_bytes(envelope, authority, None).expect("bytes");
    STANDARD.encode(key.sign(&bytes).to_bytes())
}

async fn issue_challenge(app: &axum::Router, computer_id: uuid::Uuid) -> ChallengeEnvelope {
    let (status, value) = send(app, Req::new(CHALLENGES, challenge_body(computer_id))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    envelope_from(&value)
}

async fn challenge_row_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM runner_auth_challenge")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// 请求 Host 必须与配置的 canonical authority **逐字节**相同。
/// 大小写、尾点、显式/省略端口、空白、路径、别的 origin 一律拒绝——服务端
/// 不做任何归一化。
#[sqlx::test(migrations = "../../migrations")]
async fn host_must_be_byte_identical_to_configured_authority(pool: PgPool) {
    let app = standard_app(pool.clone(), service_key());
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x21).await;

    for wrong_host in [
        // 大小写。
        "SEM.INTERNAL:8080",
        "Sem.Internal:8080",
        // 显式默认端口 / 尾点 / 空白。
        "sem.internal:8080.",
        " sem.internal:8080",
        "sem.internal:8080 ",
        // 端口不同或省略。
        "sem.internal",
        "sem.internal:8443",
        "sem.internal:08080",
        // 非法 authority / 非法字符。
        "sem.internal:8080/",
        "sem.internal:8080?x=1",
        "sem.internal:8080#f",
        "sem.internal:abc",
        "sem.internal:8080:1",
        "sem internal:8080",
        "user@sem.internal:8080",
        "https://sem.internal:8080",
        // 别的 origin（跨 origin / authority confusion）。
        "runner.example.net:8443",
        "evil.example.net",
        "127.0.0.1:8080",
        "[::1]:8080",
    ] {
        let (status, value) = send(
            &app,
            Req::new(CHALLENGES, challenge_body(computer_id)).host(Some(wrong_host)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "Host {wrong_host:?} 必须被拒绝：{value}"
        );
        assert_eq!(
            value["error"]["code"], "AUTHORITY_MISMATCH",
            "{wrong_host:?}"
        );
        assert_eq!(value["error"]["retryable"], false);
        // 错误详情不回显请求的 Host 值（可能是代理注入的外部值）。
        let detail = value["error"]["detail"].as_str().unwrap();
        assert!(
            !detail.contains(wrong_host.trim()),
            "不得回显 Host：{detail}"
        );
    }
    // 被拒的 challenge 请求零副作用。
    assert_eq!(challenge_row_count(&pool).await, 0);

    // 逐字节相同的 Host 才放行。
    let (_, value) = send(&app, Req::new(CHALLENGES, challenge_body(computer_id))).await;
    assert!(value["envelope"].is_object(), "{value}");
}

#[sqlx::test(migrations = "../../migrations")]
async fn missing_or_duplicate_host_is_rejected(pool: PgPool) {
    let app = standard_app(pool.clone(), service_key());
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x22).await;

    let (status, value) = send(
        &app,
        Req::new(CHALLENGES, challenge_body(computer_id)).host(None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"]["code"], "AUTHORITY_MISMATCH");

    let (status, value) =
        send_with_duplicate_host(&app, CHALLENGES, challenge_body(computer_id)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"]["code"], "AUTHORITY_MISMATCH");
    assert_eq!(challenge_row_count(&pool).await, 0);
}

/// 代理传入的外部值永不读取：正确的 Host + 任意 forwarded 头 → 放行；
/// 错误的 Host + "正确"的 forwarded 头 → 仍然拒绝。
#[sqlx::test(migrations = "../../migrations")]
async fn forwarded_host_headers_are_never_trusted(pool: PgPool) {
    let app = standard_app(pool.clone(), service_key());
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x23).await;

    // 正确 Host + 伪造/无关的 forwarded 头：不读取，照常放行。
    let (status, value) = send(
        &app,
        Req::new(CHALLENGES, challenge_body(computer_id))
            .header("x-forwarded-host", "evil.example.net")
            .header("x-original-host", "evil.example.net:443")
            .header(
                "forwarded",
                "for=203.0.113.9;host=evil.example.net;proto=https",
            )
            .header("x-rewrite-url", "/internal/runner/v1/auth/challenges"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let transcript: Value =
        serde_json::from_str(value["canonical_transcript"].as_str().unwrap()).unwrap();
    assert_eq!(
        transcript["authority"], AUTHORITY,
        "transcript 的 authority 只能是配置值"
    );

    // 错误 Host + 自称正确的 forwarded 头：不信任 forwarded，仍然拒绝。
    let (status, value) = send(
        &app,
        Req::new(CHALLENGES, challenge_body(computer_id))
            .host(Some("evil.example.net"))
            .header("x-forwarded-host", AUTHORITY)
            .header("forwarded", "host=sem.internal:8080"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"]["code"], "AUTHORITY_MISMATCH");
    assert_eq!(
        challenge_row_count(&pool).await,
        1,
        "被拒绝的请求不得签发 challenge"
    );
}

/// Host 边界对全部四个端点生效，且不留下任何数据库副作用。
#[sqlx::test(migrations = "../../migrations")]
async fn authority_boundary_applies_to_every_endpoint(pool: PgPool) {
    let app = standard_app(pool.clone(), service_key());
    let (computer_id, _runner_id, key) = seed_runner(&pool, 0x24).await;
    let envelope = issue_challenge(&app, computer_id).await;

    let rotations = rotation_body(&envelope, uuid::Uuid::new_v4(), &placeholder_signature());
    for (path, body) in [
        (REDEEM, redeem_body(computer_id)),
        (CHALLENGES, challenge_body(computer_id)),
        (
            VERIFICATIONS,
            verify_body(&envelope, &sign_auth(&envelope, AUTHORITY, &key)),
        ),
        (ROTATIONS, rotations.clone()),
    ] {
        let (status, value) = send(
            &app,
            Req::new(path, body.clone()).host(Some("evil.example.net")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {value}");
        assert_eq!(value["error"]["code"], "AUTHORITY_MISMATCH", "{path}");
    }

    // 什么都没发生：challenge 未被消费、没有 runner 注册、没有轮换。
    let consumed: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT consumed_at FROM runner_auth_challenge WHERE challenge_id = $1")
            .bind(envelope.challenge_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(consumed, None);
    let runners: i64 = sqlx::query_scalar("SELECT count(*) FROM runner")
        .fetch_one(&pool)
        .await
        .unwrap();
    let rotations_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM runner_key_rotation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((runners, rotations_rows), (1, 0));
}

/// 通道启用但未配置 canonical authority → fail-closed（即使令牌与 Host 都"正确"）。
#[sqlx::test(migrations = "../../migrations")]
async fn enabled_channel_without_configured_authority_fails_closed(pool: PgPool) {
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x25).await;

    for mode in [ChannelMode::Https, ChannelMode::InternalHttp] {
        let token = (mode == ChannelMode::Https).then_some(TOKEN);
        let app = app(pool.clone(), service_key(), mode, None, token);
        let (status, value) = send(&app, Req::new(CHALLENGES, challenge_body(computer_id))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
        assert_eq!(value["error"]["code"], "AUTHORITY_NOT_CONFIGURED");
    }
    assert_eq!(challenge_row_count(&pool).await, 0);
}

/// disabled 通道先报 disabled（不因缺 authority 而改写错误语义）。
#[sqlx::test(migrations = "../../migrations")]
async fn disabled_channel_reports_disabled_before_authority(pool: PgPool) {
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x26).await;
    let app = app(
        pool.clone(),
        service_key(),
        ChannelMode::Disabled,
        None,
        None,
    );
    let (status, value) = send(
        &app,
        Req::new(CHALLENGES, challenge_body(computer_id)).host(Some("evil.example.net")),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
    assert_eq!(value["error"]["code"], "RUNNER_CHANNEL_DISABLED");
}

/// 传输门禁先于 authority 校验：没有可信 ingress 令牌的请求不会先拿到
/// authority 判定（不向未认证的直连调用方泄露 Host 配置信息）。
#[sqlx::test(migrations = "../../migrations")]
async fn ingress_token_gate_precedes_authority_check(pool: PgPool) {
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x27).await;
    let app = standard_app(pool.clone(), service_key());

    let (status, value) = send(
        &app,
        Req::new(CHALLENGES, challenge_body(computer_id))
            .host(Some("evil.example.net"))
            .without_default_token()
            .header(
                "x-sem-trusted-ingress-token",
                "forged-token-0123456789abcdef000",
            ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(value["error"]["code"], "TRUSTED_INGRESS_REQUIRED");

    // 令牌正确后才进入 authority 判定。
    let (status, value) = send(
        &app,
        Req::new(CHALLENGES, challenge_body(computer_id)).host(Some("evil.example.net")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"]["code"], "AUTHORITY_MISMATCH");
    assert_eq!(challenge_row_count(&pool).await, 0);
}

/// 可信 ingress 必须替换同名头：重复的令牌头（无论伪造值在前还是在后、
/// 甚至两个都是正确值）一律 fail-closed 403，不取"第一个值"碰运气。
#[sqlx::test(migrations = "../../migrations")]
async fn duplicate_ingress_token_headers_fail_closed(pool: PgPool) {
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x27).await;
    let app = standard_app(pool.clone(), service_key());
    let forged = "forged-token-0123456789abcdef000".to_string();
    let token = TOKEN.to_string();

    for headers in [
        vec![
            ("x-sem-trusted-ingress-token", forged.clone()),
            ("x-sem-trusted-ingress-token", token.clone()),
        ],
        vec![
            ("x-sem-trusted-ingress-token", token.clone()),
            ("x-sem-trusted-ingress-token", forged.clone()),
        ],
        vec![
            ("x-sem-trusted-ingress-token", token.clone()),
            ("x-sem-trusted-ingress-token", token.clone()),
        ],
    ] {
        let (status, value) = send_with_headers(
            &app,
            CHALLENGES,
            challenge_body(computer_id),
            Some(AUTHORITY),
            &headers,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{headers:?}: {value}");
        assert_eq!(value["error"]["code"], "TRUSTED_INGRESS_REQUIRED");
    }
    // 单一正确令牌 → 正常。
    let (status, value) = send_with_headers(
        &app,
        CHALLENGES,
        challenge_body(computer_id),
        Some(AUTHORITY),
        &[("x-sem-trusted-ingress-token", token)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
}

/// SEM 签名的 challenge 用**配置的** authority 验签通过；Runner 用同一
/// authority 签名的 proof 通过。客户端若按别的 authority 重建 transcript，
/// canonical_transcript 字节比对与签名验证都必须失败。
#[sqlx::test(migrations = "../../migrations")]
async fn challenge_transcript_is_bound_to_the_configured_authority(pool: PgPool) {
    let key = service_key();
    let app = standard_app(pool.clone(), Arc::clone(&key));
    let (computer_id, _runner_id, runner_key) = seed_runner(&pool, 0x28).await;

    let (status, value) = send(&app, Req::new(CHALLENGES, challenge_body(computer_id))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let envelope = envelope_from(&value);
    let canonical_transcript = value["canonical_transcript"].as_str().unwrap();

    // SEM 签名覆盖的 challenge-envelope transcript 用配置 authority 验签通过。
    let sem_bytes =
        sem_protocol::challenge_envelope_signed_bytes(&envelope, AUTHORITY).expect("bytes");
    let sem_signature = Signature::from_slice(
        &STANDARD
            .decode(value["sem_service"]["signature"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    VerifyingKey::from_bytes(key.public_key_bytes())
        .unwrap()
        .verify(&sem_bytes, &sem_signature)
        .expect("SEM challenge signature verifies under the configured authority");

    // 客户端按配置 authority 重建 base transcript → 字节一致。
    let rebuilt = String::from_utf8(
        sem_protocol::canonical::canonical_json(&sem_protocol::auth_transcript(
            &envelope, AUTHORITY, None,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rebuilt, canonical_transcript);

    // 按别的 authority 重建 → 不一致（跨 origin 的 challenge 不可用）。
    let other = String::from_utf8(
        sem_protocol::canonical::canonical_json(&sem_protocol::auth_transcript(
            &envelope,
            OTHER_AUTHORITY,
            None,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_ne!(other, canonical_transcript);

    // 用配置 authority 签名 → 200。
    let (status, result) = send(
        &app,
        Req::new(
            VERIFICATIONS,
            verify_body(&envelope, &sign_auth(&envelope, AUTHORITY, &runner_key)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");

    // 新 challenge：按别的 authority 签名（模拟被诱导到另一个 origin）→ 401。
    let fresh = issue_challenge(&app, computer_id).await;
    let (status, value) = send(
        &app,
        Req::new(
            VERIFICATIONS,
            verify_body(&fresh, &sign_auth(&fresh, OTHER_AUTHORITY, &runner_key)),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
    assert_eq!(value["error"]["code"], "SIGNATURE_INVALID");
}

/// Challenge 与 Verify 的 authority 必须一致：challenge 经 authority A 的部署
/// 签发，proof 在 authority A 下签名，提交到 authority B 的部署（同一数据库、
/// 同一 service key）→ B 用自己的 canonical authority 重建 transcript →
/// 签名无法验证。
#[sqlx::test(migrations = "../../migrations")]
async fn challenge_and_verify_authority_must_match(pool: PgPool) {
    let key = service_key();
    let deployment_a = app(
        pool.clone(),
        Arc::clone(&key),
        ChannelMode::Https,
        Some(AUTHORITY),
        Some(TOKEN),
    );
    let deployment_b = app(
        pool.clone(),
        key,
        ChannelMode::Https,
        Some(OTHER_AUTHORITY),
        Some(TOKEN),
    );
    let (computer_id, _runner_id, runner_key) = seed_runner(&pool, 0x29).await;

    let envelope = issue_challenge(&deployment_a, computer_id).await;
    let proof = sign_auth(&envelope, AUTHORITY, &runner_key);

    // 提交到 B（Host 必须是 B 的 canonical authority）→ 签名在 B 的 authority 下无效。
    let (status, value) = send(
        &deployment_b,
        Req::new(VERIFICATIONS, verify_body(&envelope, &proof)).host(Some(OTHER_AUTHORITY)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
    assert_eq!(value["error"]["code"], "SIGNATURE_INVALID");

    // 回到 A 提交 → 通过（challenge 未被 B 的失败尝试消费）。
    let (status, result) = send(
        &deployment_a,
        Req::new(VERIFICATIONS, verify_body(&envelope, &proof)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
}

/// Rotation 的 authority 同样必须一致：A 签发的 key_rotation challenge + A 下
/// 的旧钥签名，提交到 B → 签名无法验证，challenge 未被消费、密钥不变。
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_authority_must_match(pool: PgPool) {
    let key = service_key();
    let deployment_a = app(
        pool.clone(),
        Arc::clone(&key),
        ChannelMode::Https,
        Some(AUTHORITY),
        Some(TOKEN),
    );
    let deployment_b = app(
        pool.clone(),
        Arc::clone(&key),
        ChannelMode::Https,
        Some(OTHER_AUTHORITY),
        Some(TOKEN),
    );
    let (computer_id, _runner_id, runner_key) = seed_runner(&pool, 0x2A).await;

    // A 签发 key_rotation challenge。
    let (status, value) = send(
        &deployment_a,
        Req::new(
            CHALLENGES,
            json!({
                "message_type": "runner.auth.challenge",
                "schema_version": 1,
                "request_id": uuid::Uuid::new_v4(),
                "payload": { "computer_id": computer_id, "purpose": "key_rotation" }
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let envelope = envelope_from(&value);
    assert_eq!(
        envelope.purpose,
        sem_protocol::ChallengePurpose::KeyRotation
    );
    let request_id = uuid::Uuid::new_v4();
    let rotation = rotation_fields(request_id);
    let rotation_bytes =
        sem_protocol::auth_signed_bytes(&envelope, AUTHORITY, Some(&rotation)).expect("bytes");
    let signature = STANDARD.encode(runner_key.sign(&rotation_bytes).to_bytes());

    let (status, value) = send(
        &deployment_b,
        Req::new(ROTATIONS, rotation_body(&envelope, request_id, &signature))
            .host(Some(OTHER_AUTHORITY)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
    assert_eq!(value["error"]["code"], "SIGNATURE_INVALID");

    // 零副作用：challenge 未消费、密钥仍是 v1。
    let consumed: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT consumed_at FROM runner_auth_challenge WHERE challenge_id = $1")
            .bind(envelope.challenge_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(consumed, None);
    let versions: Vec<(i64, String)> =
        sqlx::query_as("SELECT key_version, status FROM runner_public_key ORDER BY key_version")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(versions, vec![(1, "active".to_string())]);
}

/// internal-http（受控内网明文）模式同样强制 Host 边界：不读取令牌，
/// 但 Host 必须匹配配置。
#[sqlx::test(migrations = "../../migrations")]
async fn internal_http_mode_enforces_the_same_host_boundary(pool: PgPool) {
    let (computer_id, _runner_id, _key) = seed_runner(&pool, 0x2B).await;
    let app = app(
        pool.clone(),
        service_key(),
        ChannelMode::InternalHttp,
        Some(AUTHORITY),
        None,
    );

    let (status, value) = send(
        &app,
        Req::new(CHALLENGES, challenge_body(computer_id)).host(Some("evil.example.net")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["error"]["code"], "AUTHORITY_MISMATCH");

    let (status, value) = send(&app, Req::new(CHALLENGES, challenge_body(computer_id))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
}

/// 非默认端口的 canonical authority 与 IPv4 字面量同样可用（规则对 DNS /
/// IPv4 / IPv6 一致，逐字节匹配）。
#[sqlx::test(migrations = "../../migrations")]
async fn non_default_port_and_ip_literal_authorities_are_supported(pool: PgPool) {
    for (authority, seed) in [
        ("runner.example.net:8443", 0x2Cu8),
        ("127.0.0.1:8080", 0x2D),
        ("[::1]:8080", 0x2E),
    ] {
        let app = app(
            pool.clone(),
            service_key(),
            ChannelMode::InternalHttp,
            Some(authority),
            None,
        );
        let (computer_id, _runner_id, _key) = seed_runner(&pool, seed).await;

        let (status, value) = send(
            &app,
            Req::new(CHALLENGES, challenge_body(computer_id)).host(Some(authority)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{authority}: {value}");
        let transcript: Value =
            serde_json::from_str(value["canonical_transcript"].as_str().unwrap()).unwrap();
        assert_eq!(transcript["authority"], authority);

        // 省略端口 → 拒绝。
        let without_port = authority.rsplit_once(':').map(|(host, _)| host).unwrap();
        let (status, value) = send(
            &app,
            Req::new(CHALLENGES, challenge_body(computer_id)).host(Some(without_port)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{authority}: {value}");
    }
}
