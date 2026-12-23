//! `/ops/sem/v1` 集成测试：真 PostgreSQL + tower oneshot + 静态 JWKS RSA 验签。
//! 验收对照 DEV-TASK-089 A1–A3（D-15 §8 十条中适用于本增量的路径）：
//! 认证 fail-closed 全家族、405 先于认证、签发/撤码/CAS 撤 Runner 语义与
//! 冲突枚举（D-15 §4.4）、审计同事务、一次性码不落库明文、限流 429。

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rand::rngs::StdRng;
use rand::SeedableRng;
use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::RsaPrivateKey;
use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::identity::crypto::ServiceKeySignerAdapter;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::ops::OpsState;
use sem_infrastructure::ops::{auth::OpsAuthenticator, SCOPE_READ};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const KID: &str = "ops-test-key-1";
const ISSUER: &str = "test-iam";

// ---------------------------------------------------------------------------
// 夹具
// ---------------------------------------------------------------------------

fn service_key() -> Arc<ServiceIdentityKey> {
    let dir = std::env::temp_dir().join(format!("sem-ops-it-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("service-key.json")).unwrap()
}

fn test_ports(service_key: Arc<ServiceIdentityKey>) -> Arc<IdentityPorts> {
    Arc::new(IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(service_key)),
    })
}

struct TestKeys {
    public_pem: String,
    private_pem: String,
}

/// 生成一把 RSA 测试密钥：公钥 PEM 供 `OpsAuthenticator::with_pem`（kid=
/// `default`），私钥 PEM 供 `idevance_common_jwt::sign_token`（平台 legacy
/// 签名语义，kid 同为 `default`）。
fn test_keys() -> TestKeys {
    let mut rng = StdRng::seed_from_u64(42);
    let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen");
    let public = rsa::RsaPublicKey::from(&private);
    let private_pem = private
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("private pem")
        .to_string();
    let public_pem = public
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("public pem")
        .to_string();
    TestKeys {
        public_pem,
        private_pem,
    }
}

fn authenticator(keys: &TestKeys) -> OpsAuthenticator {
    // 平台令牌定案语义（TBD ① 已定案）：aud=coder-micro-services（token-service
    // 权威受众）；read=任意已认证主体（*），write=admin 角色。
    OpsAuthenticator::with_pem(
        &keys.public_pem,
        Some(ISSUER.to_owned()),
        Some("coder-micro-services".to_owned()),
        vec!["*".to_owned()],
        vec!["admin".to_owned()],
    )
}

fn authenticator_with_roles(
    keys: &TestKeys,
    read_roles: &[&str],
    write_roles: &[&str],
) -> OpsAuthenticator {
    OpsAuthenticator::with_pem(
        &keys.public_pem,
        Some(ISSUER.to_owned()),
        Some("coder-micro-services".to_owned()),
        read_roles.iter().map(|s: &&str| (*s).to_owned()).collect(),
        write_roles.iter().map(|s: &&str| (*s).to_owned()).collect(),
    )
}

fn mint(keys: &TestKeys, claims: Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("default".to_owned());
    jsonwebtoken::encode(&header, &claims, &encoding_key(keys)).expect("mint")
}

fn encoding_key(keys: &TestKeys) -> EncodingKey {
    EncodingKey::from_rsa_pem(keys.private_pem.as_bytes()).expect("encoding key")
}

#[allow(dead_code)]
fn read_scope() -> &'static str {
    SCOPE_READ
}

fn token(keys: &TestKeys, overrides: Value) -> String {
    // 平台令牌形态（TBD ① 定案）：scope 固定 "access"（issuer 权威），授权
    // 来自 roles；`scope` 参数现仅作为旧调用点标签保留。
    let mut claims = json!({
        "sub": "ops-operator",
        "aud": "coder-micro-services",
        "iss": ISSUER,
        "scope": "access",
        "roles": ["admin"],
        "exp": (chrono::Utc::now() + chrono::Duration::minutes(10)).timestamp(),
    });
    if let (Some(base), Some(extra)) = (claims.as_object_mut(), overrides.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    mint(keys, claims)
}

fn ops_state(pool: PgPool, keys: &TestKeys, issue_cap_per_hour: u32) -> Arc<OpsState> {
    Arc::new(OpsState::new(
        pool,
        test_ports(service_key()),
        authenticator(keys),
        120,
        issue_cap_per_hour,
        vec![],
    ))
}

fn ops_state_with_roles(
    pool: PgPool,
    keys: &TestKeys,
    read_roles: &[&str],
    write_roles: &[&str],
) -> Arc<OpsState> {
    Arc::new(OpsState::new(
        pool,
        test_ports(service_key()),
        authenticator_with_roles(keys, read_roles, write_roles),
        120,
        100,
        vec![],
    ))
}

/// tower oneshot；返回 (status, body json, content-type, retry-after)。
async fn send(
    app: axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String, Option<String>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = match body {
        Some(value) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json, content_type, retry_after)
}

/// 直接以 SQL 造一台有活跃 Runner（含有效密钥）的机器，绕开完整兑换加密
/// 流程——ops 写面经同一应用命令消费这些行。
async fn seed_computer_with_active_runner(pool: &PgPool) -> (uuid::Uuid, uuid::Uuid) {
    let computer_id = uuid::Uuid::new_v4();
    let runner_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'seeded')",
    )
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version) \
         VALUES ($1, $2, 'active', 1)",
    )
    .bind(runner_id)
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_public_key (runner_id, key_version, algorithm, public_key, status) \
         VALUES ($1, 1, 'ed25519', $2, 'active')",
    )
    .bind(runner_id)
    .bind(&[7u8; 32][..])
    .execute(pool)
    .await
    .unwrap();
    (computer_id, runner_id)
}

async fn seed_computer(pool: &PgPool) -> uuid::Uuid {
    let computer_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'seeded')",
    )
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    computer_id
}

// ---------------------------------------------------------------------------
// 认证 fail-closed 家族
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn missing_token_is_unauthorized_problem(pool: PgPool) {
    let keys = test_keys();
    let app = ops_state(pool, &keys, 10).router();
    let (status, body, content_type, _) =
        send(app, Method::GET, "/ops/sem/v1/computers", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        content_type.starts_with("application/problem+json"),
        "got {content_type}"
    );
    assert_eq!(body["type"], "unauthorized");
}

#[sqlx::test(migrations = "../../migrations")]
async fn method_guard_405_comes_before_auth(pool: PgPool) {
    let keys = test_keys();
    let app = ops_state(pool, &keys, 10).router();
    // 写路由只注册 POST：无凭据的 GET 必须拿到 405（证明 405 先于认证）。
    let (status, _, _, _) = send(app, Method::GET, "/ops/sem/v1/enrollments", None, None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[sqlx::test(migrations = "../../migrations")]
async fn expired_wrong_audience_and_issuer_fail_distinctly(pool: PgPool) {
    let keys = test_keys();
    let app = ops_state(pool, &keys, 10).router();

    let expired = token(&keys, json!({ "exp": 1_000_000_000 }));
    let (status, body, _, _) = send(
        app.clone(),
        Method::GET,
        "/ops/sem/v1/computers",
        Some(&expired),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["type"], "expired");

    let wrong_aud = token(&keys, json!({ "aud": "other-service" }));
    let (status, body, _, _) = send(
        app.clone(),
        Method::GET,
        "/ops/sem/v1/computers",
        Some(&wrong_aud),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["type"], "wrong-audience");

    // issuer 不匹配在 idevance_common_jwt 中归并进 Malformed 通道 → 401
    // generic unauthorized（区分度低于 aud/expired，仍 fail-closed）。
    let wrong_iss = token(&keys, json!({ "iss": "someone-else" }));
    let (status, body, _, _) = send(
        app,
        Method::GET,
        "/ops/sem/v1/computers",
        Some(&wrong_iss),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["type"], "unauthorized");
}

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_signing_key_is_rejected(pool: PgPool) {
    let keys = test_keys();
    let app = ops_state(pool, &keys, 10).router();
    // 用另一把密钥签发（kid 相同、签名不同）→ 签名验证失败。
    let other = {
        let mut rng = StdRng::seed_from_u64(7);
        RsaPrivateKey::new(&mut rng, 2048).expect("rsa keygen")
    };
    let pem = other.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).expect("pem");
    let encoding = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KID.to_owned());
    let claims = json!({
        "sub": "ops-operator", "aud": "coder-micro-services", "iss": ISSUER,
        "scope": "access", "roles": ["admin"],
        "exp": (chrono::Utc::now() + chrono::Duration::minutes(10)).timestamp(),
    });
    let forged = jsonwebtoken::encode(&header, &claims, &encoding).unwrap();
    let (status, _, _, _) = send(
        app,
        Method::GET,
        "/ops/sem/v1/computers",
        Some(&forged),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "../../migrations")]
async fn missing_write_scope_is_forbidden(pool: PgPool) {
    let keys = test_keys();
    let app = ops_state(pool, &keys, 10).router();
    // 平台语义：无 admin 角色的已认证主体 → 读可以（*），写 403。
    let read_only = token(&keys, json!({ "roles": ["viewer"] }));
    let (status, body, content_type, _) = send(
        app,
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&read_only),
        Some(json!({ "display_name": "nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(content_type.starts_with("application/problem+json"));
    assert_eq!(body["type"], "forbidden");
}

// ---------------------------------------------------------------------------
// 签发（D-15 §4.1）
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn issue_new_computer_happy_path_audits_and_never_stores_plaintext(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 10);
    let write = token(&keys, json!({}));
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&write),
        Some(json!({ "display_name": "win-dev-01" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let computer_uuid = uuid::Uuid::parse_str(body["computer_id"].as_str().unwrap()).unwrap();
    let code = body["code"].as_str().unwrap();
    assert!(!code.is_empty());

    // 明文码绝不入库：哈希列是 32 字节且与码明文无公共前缀语义。
    let (hash_len, stored_by): (Option<i32>, String) = sqlx::query_as(
        "SELECT octet_length(random_code_hash), created_by FROM computer_enrollment_code \
         WHERE computer_id = $1",
    )
    .bind(computer_uuid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(hash_len, Some(32));
    assert_eq!(stored_by, "ops-operator");

    // 审计与业务变更同事务：computer.created + enrollment.issued（operator=sub）。
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM identity_audit_event WHERE computer_id = $1 \
         AND action IN ('computer.created','enrollment.issued') AND operator = 'ops-operator'",
    )
    .bind(computer_uuid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn issue_ttl_out_of_bounds_is_422(pool: PgPool) {
    let keys = test_keys();
    let app = ops_state(pool, &keys, 10).router();
    let write = token(&keys, json!({}));
    let (status, body, _, _) = send(
        app,
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&write),
        Some(json!({ "display_name": "x", "ttl_seconds": 5 })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["type"], "invalid-body");
}

#[sqlx::test(migrations = "../../migrations")]
async fn issue_for_existing_computer_state_machine(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 10);
    let write = token(&keys, json!({}));

    // 未知 computer → 404。
    let ghost = uuid::Uuid::new_v4();
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&write),
        Some(json!({ "computer_id": ghost })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["type"], "not-found");

    // 无 Runner 的既有机器 → 201（追加码；审计只有 enrollment.issued，无
    // computer.created 重复）。
    let computer_id = seed_computer(&pool).await;
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&write),
        Some(json!({ "computer_id": computer_id })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["computer_id"], json!(computer_id));
    let created_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM identity_audit_event WHERE computer_id = $1 \
         AND action = 'computer.created'",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(created_count.0, 0);

    // 活跃 Runner 存在 → 409 ComputerOccupied（先撤 Runner 再签发）。
    let (occupied_computer, _) = seed_computer_with_active_runner(&pool).await;
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&write),
        Some(json!({ "computer_id": occupied_computer })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["type"], "conflict");
}

#[sqlx::test(migrations = "../../migrations")]
async fn issue_rate_limit_returns_429_with_retry_after(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 1); // 每小时 1 次
    let write = token(&keys, json!({}));
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&write),
        Some(json!({ "display_name": "first" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _, retry_after) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&write),
        Some(json!({ "display_name": "second" })),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(retry_after.is_some(), "429 must carry Retry-After");
}

// ---------------------------------------------------------------------------
// 撤码（D-15 §4.2：非幂等）
// ---------------------------------------------------------------------------

async fn issue_via_ops(
    state: &Arc<OpsState>,
    token_value: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(token_value),
        Some(payload),
    )
    .await;
    (status, body)
}

#[sqlx::test(migrations = "../../migrations")]
async fn revoke_code_paths_are_distinct_and_non_idempotent(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 100);
    let write = token(&keys, json!({}));

    // 未知码 → 404。
    let ghost = uuid::Uuid::new_v4();
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/enrollments/{ghost}/revocation"),
        Some(&write),
        Some(json!({ "reason": "nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 签发 → 撤销 200（审计 enrollment.revoked）→ 再撤销 409（非幂等）。
    let (status, issued) =
        issue_via_ops(&state, &write, json!({ "display_name": "revoke-me" })).await;
    assert_eq!(status, StatusCode::CREATED);
    let code_id = issued["enrollment_code_id"].as_str().unwrap().to_owned();
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/enrollments/{code_id}/revocation"),
        Some(&write),
        Some(json!({ "reason": "lost machine" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let revoked_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM identity_audit_event WHERE enrollment_code_id = $1 \
         AND action = 'enrollment.revoked'",
    )
    .bind(uuid::Uuid::parse_str(&code_id).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revoked_count.0, 1);
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/enrollments/{code_id}/revocation"),
        Some(&write),
        Some(json!({ "reason": "again" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["type"], "conflict");

    // 已消费码 → 409（直接置 consumed_at，不跑完整兑换）。
    let (_, issued2) = issue_via_ops(&state, &write, json!({ "display_name": "consumed" })).await;
    let code_id2 = issued2["enrollment_code_id"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE computer_enrollment_code SET consumed_at = now() WHERE enrollment_code_id = $1",
    )
    .bind(uuid::Uuid::parse_str(&code_id2).unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/enrollments/{code_id2}/revocation"),
        Some(&write),
        Some(json!({ "reason": "late" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

// ---------------------------------------------------------------------------
// CAS 撤 Runner（D-15 §4.3：世代回放幂等 + 同事务撤销未消费码）
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn revoke_runner_cas_mismatch_replay_and_outstanding_invalidation(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 100);
    let write = token(&keys, json!({}));

    let (computer_id, runner_id) = seed_computer_with_active_runner(&pool).await;
    // 额外签发一个未消费码——撤 Runner 必须同事务一并作废。
    let extra = format_enrollment_code_for_seed(&pool, computer_id).await;

    // CAS 不符 → 409 且零状态变化。
    let wrong = uuid::Uuid::new_v4();
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/computers/{computer_id}/runners/revocation"),
        Some(&write),
        Some(json!({ "expected_runner_id": wrong, "reason": "stolen" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let still_active: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM runner WHERE runner_id = $1 AND status = 'active'")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(still_active.0, 1);

    // 空 reason → 422。
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/computers/{computer_id}/runners/revocation"),
        Some(&write),
        Some(json!({ "expected_runner_id": runner_id, "reason": "  " })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // 正确 CAS → 200 replay=false；未消费码一并作废。
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/computers/{computer_id}/runners/revocation"),
        Some(&write),
        Some(json!({ "expected_runner_id": runner_id, "reason": "stolen" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["replay"], false);
    assert_eq!(body["invalidated_enrollment_codes"], 1);
    assert_eq!(body["runner_id"], json!(runner_id));

    // 世代回放：同 (computer, expected_runner) 再调 → 200 replay=true，
    // 同一审计回执，无新 runner.revoked 事件。
    let (status, body2, _, _) = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/computers/{computer_id}/runners/revocation"),
        Some(&write),
        Some(json!({ "expected_runner_id": runner_id, "reason": "stolen" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body2["replay"], true);
    assert_eq!(body2["revocation_event_id"], body["revocation_event_id"]);
    let receipts: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM identity_audit_event WHERE computer_id = $1 \
         AND action = 'runner.revoked'",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(receipts.0, 1);

    // 额外签发的码已被作废（revoked_at 非空）。
    let invalidated: (Option<chrono::DateTime<chrono::Utc>>,) = sqlx::query_as(
        "SELECT revoked_at FROM computer_enrollment_code WHERE enrollment_code_id = $1",
    )
    .bind(extra)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(invalidated.0.is_some());
}

async fn format_enrollment_code_for_seed(pool: &PgPool, computer_id: uuid::Uuid) -> uuid::Uuid {
    // 直接插入一条未消费码（只取 id；哈希列随意 32B——本测试不兑换它）。
    let enrollment_code_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer_enrollment_code \
         (enrollment_code_id, computer_id, random_code_hash, created_by, expires_at) \
         VALUES ($1, $2, $3, 'seed', now() + interval '10 minutes')",
    )
    .bind(enrollment_code_id)
    .bind(computer_id)
    .bind(&[9u8; 32][..])
    .execute(pool)
    .await
    .unwrap();
    enrollment_code_id
}

// ---------------------------------------------------------------------------
// 读端点（D-15 §5）
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn computers_list_and_audit_timeline_with_cursor(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 100);
    let read = token(&keys, json!({}));
    let write = token(&keys, json!({}));

    // 签发两台机器 + 撤销其一的码，制造审计序列。
    let (_, issued_a) = issue_via_ops(&state, &write, json!({ "display_name": "a" })).await;
    let (_, issued_b) = issue_via_ops(&state, &write, json!({ "display_name": "b" })).await;
    let code_a = issued_a["enrollment_code_id"].as_str().unwrap().to_owned();
    let code_a_uuid = uuid::Uuid::parse_str(&code_a).unwrap();
    let computer_a = issued_a["computer_id"].as_str().unwrap().to_owned();
    let computer_a_uuid = uuid::Uuid::parse_str(&computer_a).unwrap();
    let computer_b = issued_b["computer_id"].as_str().unwrap();
    let _ = send(
        state.router(),
        Method::POST,
        &format!("/ops/sem/v1/enrollments/{code_a}/revocation"),
        Some(&write),
        Some(json!({ "reason": "r1" })),
    )
    .await;
    let revoked_count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM identity_audit_event WHERE enrollment_code_id = $1          AND action = 'enrollment.revoked'",
    )
    .bind(code_a_uuid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revoked_count.0, 1);

    // 清单：两台机器；machine a 有一条已撤销码 → 未消费计数 0。
    let (status, body, _, _) = send(
        state.router(),
        Method::GET,
        "/ops/sem/v1/computers",
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let computers = body["computers"].as_array().unwrap();
    assert_eq!(computers.len(), 2);
    let a = computers
        .iter()
        .find(|c| c["computer_id"] == json!(computer_a_uuid))
        .unwrap();
    assert_eq!(a["unconsumed_code_count"], 0);
    assert_eq!(a["state"], "active");
    let b = computers
        .iter()
        .find(|c| c["computer_id"] == json!(uuid::Uuid::parse_str(computer_b).unwrap()))
        .unwrap();
    assert_eq!(b["unconsumed_code_count"], 1);

    // 审计时间线：limit=1 游标翻页。签发的两条审计共享同一 now（db_now 每
    // 命令取一次），同刻事件次序由 (occurred_at, event_id) 裁决（tiebreak 是
    // 随机 UUID）——因此断言"两页并集 = {computer.created, enrollment.issued}
    // 且升序"，不锁定同刻先后。
    let (status, page1, _, _) = send(
        state.router(),
        Method::GET,
        &format!("/ops/sem/v1/computers/{computer_a_uuid}/audit?limit=1"),
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events1 = page1["events"].as_array().unwrap();
    assert_eq!(events1.len(), 1);
    let cursor = page1["next_after"].as_str().unwrap().to_owned();
    let (status, page2, _, _) = send(
        state.router(),
        Method::GET,
        &format!("/ops/sem/v1/computers/{computer_a_uuid}/audit?limit=1&after={cursor}"),
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events2 = page2["events"].as_array().unwrap();
    assert_eq!(events2.len(), 1);
    let mut actions = [
        events1[0]["action"].as_str().unwrap().to_owned(),
        events2[0]["action"].as_str().unwrap().to_owned(),
    ];
    actions.sort();
    assert_eq!(
        actions,
        ["computer.created", "enrollment.issued"].map(str::to_owned)
    );
    assert!(
        events2[0]["occurred_at"].as_str().unwrap() >= events1[0]["occurred_at"].as_str().unwrap(),
        "timeline must be ascending"
    );

    // 未知游标 → 404。
    let ghost = uuid::Uuid::new_v4();
    let (status, _, _, _) = send(
        state.router(),
        Method::GET,
        &format!("/ops/sem/v1/computers/{computer_a_uuid}/audit?after={ghost}"),
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "../../migrations")]
async fn runners_six_dimensions_v1_mapping(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 10);
    let read = token(&keys, json!({}));

    // 种子：runner + 心跳（新鲜、accepting、非 draining、healthy）+ 活跃会话 + 资源报告。
    let runner_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'seed-runner')")
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version)          VALUES ($1, (SELECT computer_id FROM computer ORDER BY created_at DESC LIMIT 1), 'active', 1)",
    )
    .bind(runner_id)
    .execute(&pool)
    .await
    .unwrap();
    let session_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO runner_data_session (session_id, runner_id, computer_id, key_version,          expires_at, transport, request_id, payload_hash)          VALUES ($1, $2, (SELECT computer_id FROM runner WHERE runner_id = $2), 1,          now() + interval '1 hour', 'http-longpoll', $3, $4)",
    )
    .bind(session_id)
    .bind(runner_id)
    .bind(uuid::Uuid::new_v4())
    .bind(&[1u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_heartbeat_state (runner_id, last_beat_at, supervisor_state,          accepting_work, draining, active_execution_count, transport)          VALUES ($1, now(), 'healthy', true, false, 0, 'http-longpoll')",
    )
    .bind(runner_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_resource_report (resource_report_id, runner_id, sampled_at, payload)          VALUES ($1, $2, now(), $3::jsonb)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(runner_id)
    .bind(json!({ "cpu": { "value": { "utilization": 0.1 } } }))
    .execute(&pool)
    .await
    .unwrap();

    let (status, body, _, _) = send(
        state.router(),
        Method::GET,
        "/ops/sem/v1/runners",
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let runners = body["runners"].as_array().unwrap();
    let me = runners
        .iter()
        .find(|r| r["runner_id"] == json!(runner_id))
        .expect("seeded runner present");
    // 六维（V1 映射）：连接=活跃会话；新鲜心跳=healthy+accepting；资源新鲜但
    // 无结构化容量=unknown；有界谓词全绿=eligible。
    assert_eq!(me["transport"], "connected");
    assert_eq!(me["liveness"], "healthy");
    assert_eq!(me["admission"], "accepting");
    assert_eq!(me["capacity"], "unknown");
    assert_eq!(me["dispatch_eligibility"]["eligible"], true);
    assert_eq!(me["supervisor_state"], "healthy");
    assert_eq!(me["display_summary"], "online");
    assert_eq!(me["connection_epoch"], 1);
    assert_eq!(me["connection_id"], json!(session_id));

    // 详情：resource_snapshot fresh + process_registry_state unknown（V1 无此字段）。
    let (status, detail, _, _) = send(
        state.router(),
        Method::GET,
        &format!("/ops/sem/v1/runners/{runner_id}"),
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["resource_snapshot"]["freshness"], "fresh");
    assert_eq!(detail["process_registry_state"], "unknown");

    // 心跳置旧（超 2×窗口）→ suspect + 不合格 reason=heartbeat_stale + degraded。
    sqlx::query("UPDATE runner_heartbeat_state SET last_beat_at = now() - interval '10 minutes' WHERE runner_id = $1")
        .bind(runner_id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, me, _, _) = send(
        state.router(),
        Method::GET,
        "/ops/sem/v1/runners",
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let me = runners_len_one(&me, runner_id);
    assert_eq!(me["liveness"], "stale");
    assert_eq!(me["display_summary"], "degraded");
    assert_eq!(me["dispatch_eligibility"]["eligible"], false);
    assert_eq!(me["dispatch_eligibility"]["reason"], "heartbeat_stale");
}

fn runners_len_one(body: &serde_json::Value, runner_id: uuid::Uuid) -> serde_json::Value {
    body["runners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["runner_id"] == json!(runner_id))
        .cloned()
        .expect("runner present")
}

#[sqlx::test(migrations = "../../migrations")]
async fn runners_report_device_id_and_host_env(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state(pool.clone(), &keys, 10);
    let read = token(&keys, json!({}));

    // Runner A：心跳带 host_env（部分采集：ip + arch，其余 = 未采集）。
    let (computer_a, runner_a) = seed_computer_with_active_runner(&pool).await;
    sqlx::query(
        "INSERT INTO runner_heartbeat_state (runner_id, last_beat_at, supervisor_state, \
         accepting_work, draining, active_execution_count, transport, host_ip, arch) \
         VALUES ($1, now(), 'healthy', true, false, 0, 'http-longpoll', '10.0.0.8', 'x86_64')",
    )
    .bind(runner_a)
    .execute(&pool)
    .await
    .unwrap();

    // Runner B：旧式心跳（无 host_env 列值）→ host_env null、device_id 有值。
    let (computer_b, runner_b) = seed_computer_with_active_runner(&pool).await;
    sqlx::query(
        "INSERT INTO runner_heartbeat_state (runner_id, last_beat_at, supervisor_state, \
         accepting_work, draining, active_execution_count, transport) \
         VALUES ($1, now(), 'healthy', true, false, 0, 'http-longpoll')",
    )
    .bind(runner_b)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body, _, _) = send(
        state.router(),
        Method::GET,
        "/ops/sem/v1/runners",
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let a = runners_len_one(&body, runner_a);
    assert_eq!(a["device_id"], json!(computer_a));
    assert_eq!(
        a["host_env"],
        json!({"ip": "10.0.0.8", "os": null, "os_version": null, "arch": "x86_64"})
    );
    let b = runners_len_one(&body, runner_b);
    assert_eq!(b["device_id"], json!(computer_b));
    assert_eq!(b["host_env"], Value::Null);

    // 详情继承 summary：device_id/host_env 同形。
    let (status, detail, _, _) = send(
        state.router(),
        Method::GET,
        &format!("/ops/sem/v1/runners/{runner_a}"),
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["device_id"], json!(computer_a));
    assert_eq!(detail["host_env"], a["host_env"]);
}

#[sqlx::test(migrations = "../../migrations")]
async fn cors_exposes_retry_after_to_browser_js(pool: PgPool) {
    let keys = test_keys();
    // 带 CORS 白名单的状态：显式 origin 才有 CORS 层。
    let state = Arc::new(OpsState::new(
        pool,
        test_ports(service_key()),
        authenticator(&keys),
        120,
        10,
        vec!["http://frontend.example".to_owned()],
    ));
    let read = token(&keys, json!({}));
    let response = state
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/ops/sem/v1/computers")
                .header(header::AUTHORIZATION, format!("Bearer {read}"))
                .header(header::ORIGIN, "http://frontend.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let expose = response
        .headers()
        .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        expose.contains("retry-after"),
        "Access-Control-Expose-Headers must include retry-after, got {expose:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn role_mapping_grants_and_denies_write(pool: PgPool) {
    let keys = test_keys();
    // 显式收紧：write 仅 platform-admin；read 任意已认证。
    let state = ops_state_with_roles(pool.clone(), &keys, &["*"], &["platform-admin"]);
    let viewer = token(&keys, json!({ "roles": ["viewer"] }));
    let admin = token(&keys, json!({ "roles": ["viewer", "platform-admin"] }));

    // 读：任意已认证（*）→ 200。
    let (status, _, _, _) = send(
        state.router(),
        Method::GET,
        "/ops/sem/v1/computers",
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 写：viewer 无 platform-admin → 403。
    let (status, body, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&viewer),
        Some(json!({ "display_name": "denied" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["type"], "forbidden");

    // 写：platform-admin → 201。
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&admin),
        Some(json!({ "display_name": "allowed" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[sqlx::test(migrations = "../../migrations")]
async fn write_role_wildcard_grants_every_authenticated_principal(pool: PgPool) {
    let keys = test_keys();
    let state = ops_state_with_roles(pool.clone(), &keys, &["*"], &["*"]);
    let anybody = token(&keys, json!({ "roles": ["just-a-user"] }));
    let (status, _, _, _) = send(
        state.router(),
        Method::POST,
        "/ops/sem/v1/enrollments",
        Some(&anybody),
        Some(json!({ "display_name": "open-write" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[sqlx::test(migrations = "../../migrations")]
async fn health_reports_persistence_component(pool: PgPool) {
    let keys = test_keys();
    let app = ops_state(pool, &keys, 10).router();
    let read = token(&keys, json!({}));
    let (status, body, _, _) =
        send(app, Method::GET, "/ops/sem/v1/health", Some(&read), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "alive");
    let components = body["components"].as_array().unwrap();
    assert!(components
        .iter()
        .any(|c| c["component"] == "persistence" && c["readiness"] == "ready"));
}
