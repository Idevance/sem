//! Runner 通道 enrollment 集成测试：真 PostgreSQL + 真 HTTP 路由（tower oneshot）。
//! 覆盖任务书 12.3/12.4：正常注册、错误码全路径、幂等重放、20 并发抢码恰一成功。

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::identity::crypto::ServiceKeySignerAdapter;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_infrastructure::identity::{ChannelMode, RunnerChannelState};

fn test_ports(service_key: Arc<ServiceIdentityKey>) -> IdentityPorts {
    IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(service_key)),
    }
}

fn service_key() -> Arc<ServiceIdentityKey> {
    let dir = std::env::temp_dir().join(format!(
        "sem-identity-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key =
        ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key");
    // 测试进程退出后清理交给 OS 临时目录；不阻塞断言。
    key
}

fn runner_router(pool: PgPool, mode: ChannelMode) -> axum::Router {
    let state = RunnerChannelState {
        mode,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".into()),
        ports: Arc::new(test_ports(service_key())),
        pool,
    };
    sem_infrastructure::identity::router(Arc::new(state))
}

async fn post_json(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("host", "sem.internal:8080")
        .header("x-sem-trusted-ingress-token", "test-ingress-token-0123456789abcdef")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.expect("router responds");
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

fn redeem_body(computer_id: uuid::Uuid, code: &str, public_key: &[u8; 32]) -> Value {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    json!({
        "message_type": "runner.enrollment.redeem",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "computer_id": computer_id,
            "enrollment_code": code,
            "public_key": STANDARD.encode(public_key),
            "algorithm": "ed25519",
            "runner_metadata": { "runner_version": "0.1.0-test", "os": "linux" }
        }
    })
}

async fn issue_code(pool: &PgPool) -> (uuid::Uuid, String, uuid::Uuid) {
    let ports = Arc::new({
        let key = service_key();
        IdentityPorts {
            clock: Arc::new(SystemClock),
            ids: Arc::new(OsIdGenerator),
            random: Arc::new(OsRandomSource),
            hasher: Arc::new(Sha256CodeHasher),
            verifier: Arc::new(Ed25519RunnerKeyVerifier),
            signer: Arc::new(ServiceKeySignerAdapter::new(key)),
        }
    });
    let mut tx = PgIdentityTx::begin(pool).await.expect("tx");
    let issued = issue_enrollment(
        &mut tx,
        &ports,
        IssueEnrollmentCommand {
            display_name: "it-lab".into(),
            operator: "it-operator".into(),
            ttl_seconds: None,
        },
    )
    .await
    .expect("issue enrollment");
    tx.commit().await.expect("commit");
    (issued.computer_id, issued.code, issued.enrollment_code_id)
}

#[sqlx::test(migrations = "../../migrations")]
async fn https_mode_rejects_requests_that_bypass_trusted_ingress(pool: PgPool) {
    let state = RunnerChannelState {
        mode: ChannelMode::Https,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".into()),
        ports: Arc::new(test_ports(service_key())),
        pool,
    };
    let app = sem_infrastructure::identity::router(Arc::new(state));
    let request = Request::builder()
        .method("POST")
        .uri("/internal/runner/v1/enrollments/redeem")
        .header("content-type", "application/json")
        .header("host", "sem.internal:8080")
        .body(Body::from("{}"))
        .unwrap();
    let response = app.oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "../../migrations")]
async fn redeem_happy_path_and_replay(pool: PgPool) {
    let app = runner_router(pool.clone(), ChannelMode::Https);
    let (computer_id, code, _code_id) = issue_code(&pool).await;

    let body = redeem_body(computer_id, &code, &[0xAA; 32]);
    let (status, result) =
        post_json(&app, "/internal/runner/v1/enrollments/redeem", body.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "body: {result}");
    assert_eq!(result["computer_id"], json!(computer_id));
    assert_eq!(result["key_version"], 1);
    assert_eq!(result["replay"], false);
    let enrolled_at = result["enrolled_at"].clone();
    let runner_id = result["runner_id"].clone();

    // DB：一 runner、一 active key、码已消费。
    let (runners, keys, consumed): (i64, i64, Option<uuid::Uuid>) = sqlx::query_as(
        "SELECT \
         (SELECT count(*) FROM runner), \
         (SELECT count(*) FROM runner_public_key WHERE status='active'), \
         (SELECT consumed_by_runner_id FROM computer_enrollment_code)",
    )
    .fetch_one(&pool)
    .await
    .expect("db");
    assert_eq!(runners, 1);
    assert_eq!(keys, 1);
    assert_eq!(consumed, Some(runner_id.as_str().unwrap().parse().unwrap()));

    // 同 request_id 重放 → 200 replay（幂等回执）。
    let (status, replay) = post_json(&app, "/internal/runner/v1/enrollments/redeem", body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["replay"], true);
    assert_eq!(replay["runner_id"], runner_id);
    assert_eq!(replay["enrolled_at"], enrolled_at, "replay must preserve the original enrollment timestamp");
}

#[sqlx::test(migrations = "../../migrations")]
async fn redeem_negative_paths_are_distinct(pool: PgPool) {
    let app = runner_router(pool.clone(), ChannelMode::Https);
    let (computer_id, code, code_id) = issue_code(&pool).await;

    // computer_id 不匹配。
    let (status, err) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(uuid::Uuid::new_v4(), &code, &[1u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "CODE_MALFORMED");

    // 畸形码。
    let (status, err) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(computer_id, "not-a-code", &[1u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "CODE_MALFORMED");

    // 未知码（请求 computer_id 与码内嵌 id 一致，命中 hash 查不到）。
    let unknown_id = uuid::Uuid::new_v4();
    let unknown = format!(
        "{}.{}",
        unknown_id, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    );
    let (status, err) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(unknown_id, &unknown, &[1u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(err["error"]["code"], "CODE_UNKNOWN");

    // 无效公钥（长度错）。
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let mut body = redeem_body(computer_id, &code, &[2u8; 32]);
    body["payload"]["public_key"] = json!(STANDARD.encode([2u8; 31]));
    let (status, err) = post_json(&app, "/internal/runner/v1/enrollments/redeem", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "KEY_INVALID");

    // 不支持的算法。
    let mut body = redeem_body(computer_id, &code, &[2u8; 32]);
    body["payload"]["algorithm"] = json!("rsa");
    let (status, err) = post_json(&app, "/internal/runner/v1/enrollments/redeem", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "ALGORITHM_UNSUPPORTED");

    // 缺字段（schema_version 错）。
    let mut body = redeem_body(computer_id, &code, &[2u8; 32]);
    body["schema_version"] = json!(99);
    let (status, err) = post_json(&app, "/internal/runner/v1/enrollments/redeem", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "VERSION_UNSUPPORTED");

    // 过期码。
    sqlx::query("UPDATE computer_enrollment_code SET expires_at = now() - interval '1s' WHERE enrollment_code_id = $1")
        .bind(code_id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, err) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(computer_id, &code, &[2u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(err["error"]["code"], "CODE_EXPIRED");
}

#[sqlx::test(migrations = "../../migrations")]
async fn revoked_code_fails_and_leaves_no_rows(pool: PgPool) {
    let app = runner_router(pool.clone(), ChannelMode::Https);
    let (computer_id, code, code_id) = issue_code(&pool).await;

    // 通过 admin 路径撤销（应用层 use case）。
    let ports = Arc::new({
        let key = service_key();
        IdentityPorts {
            clock: Arc::new(SystemClock),
            ids: Arc::new(OsIdGenerator),
            random: Arc::new(OsRandomSource),
            hasher: Arc::new(Sha256CodeHasher),
            verifier: Arc::new(Ed25519RunnerKeyVerifier),
            signer: Arc::new(ServiceKeySignerAdapter::new(key)),
        }
    });
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    sem_application::identity::revoke_enrollment(
        &mut tx,
        &ports,
        sem_application::identity::RevokeEnrollmentCommand {
            enrollment_code_id: code_id,
            operator: "it-operator".into(),
            reason: Some("it".into()),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (status, err) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(computer_id, &code, &[3u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "CODE_REVOKED");

    // 失败路径零副作用：无 runner / 无 key / 码未被消费。
    let (runners, keys, consumed): (i64, i64, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM runner), \
         (SELECT count(*) FROM runner_public_key), \
         (SELECT consumed_at FROM computer_enrollment_code)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((runners, keys, consumed), (0, 0, None));
}

#[sqlx::test(migrations = "../../migrations")]
async fn consumed_code_second_submission_is_conflict(pool: PgPool) {
    let app = runner_router(pool.clone(), ChannelMode::Https);
    let (computer_id, code, _code_id) = issue_code(&pool).await;

    let (status, _) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(computer_id, &code, &[4u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 新 request_id 抢同一码（不同公钥）→ 确定性冲突。
    let (status, err) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(computer_id, &code, &[5u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "CODE_ALREADY_CONSUMED");

    // 同 request_id 不同 payload → 幂等冲突。
    let mut body = redeem_body(computer_id, &code, &[5u8; 32]);
    body["request_id"] = {
        // 取第一次成功请求的 request_id：直接查表。
        json!(sqlx::query_scalar::<_, uuid::Uuid>(
            "SELECT request_id FROM runner_enrollment_request LIMIT 1"
        )
        .fetch_one(&pool)
        .await
        .unwrap())
    };
    let (status, err) = post_json(&app, "/internal/runner/v1/enrollments/redeem", body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "PAYLOAD_CONFLICT");
}

/// 12.4：真 PostgreSQL 多连接 20 并发抢同一注册码（不同公钥）——
/// 恰一个 201，其余确定性 409；库内恰一 runner/一 active key/一次消费。
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_redeem_single_winner(pool: PgPool) {
    let app = Arc::new(runner_router(pool.clone(), ChannelMode::Https));
    let (computer_id, code, _code_id) = issue_code(&pool).await;

    let mut joinset = tokio::task::JoinSet::new();
    for i in 0u8..20 {
        let app = Arc::clone(&app);
        let body = redeem_body(computer_id, &code, &[100 + i; 32]);
        joinset.spawn(async move {
            let request = Request::builder()
                .method("POST")
                .uri("/internal/runner/v1/enrollments/redeem")
                .header("content-type", "application/json")
                .header("host", "sem.internal:8080")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = axum::Router::clone(&app)
                .oneshot(request)
                .await
                .expect("respond");
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, value, i)
        });
    }

    let mut created = 0u8;
    let mut conflicts = 0u8;
    let mut winner = None;
    while let Some(joined) =
        tokio::time::timeout(std::time::Duration::from_secs(60), joinset.join_next())
            .await
            .expect("no deadlock")
    {
        let (status, result, i) = joined.expect("task joins");
        match status {
            StatusCode::CREATED => {
                created += 1;
                winner = Some(i);
            }
            StatusCode::CONFLICT => {
                // FOR UPDATE 串行化后，输家确定性得到「已消费」。
                assert_eq!(
                    result["error"]["code"], "CODE_ALREADY_CONSUMED",
                    "competitor {i} got {result}"
                );
                conflicts += 1;
            }
            other => panic!("unexpected status {other} from competitor {i}"),
        }
    }
    assert_eq!(created, 1, "恰一个注册成功");
    assert_eq!(conflicts, 19, "其余 19 个确定性冲突");

    let (runners, active_keys, all_keys, consumed, requests): (
        i64,
        i64,
        i64,
        Option<uuid::Uuid>,
        i64,
    ) = sqlx::query_as(
        "SELECT \
             (SELECT count(*) FROM runner), \
             (SELECT count(*) FROM runner_public_key WHERE status='active'), \
             (SELECT count(*) FROM runner_public_key), \
             (SELECT consumed_by_runner_id FROM computer_enrollment_code), \
             (SELECT count(*) FROM runner_enrollment_request)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(runners, 1);
    assert_eq!(active_keys, 1);
    assert_eq!(all_keys, 1, "无部分提交：失败者不残留 key 行");
    assert_eq!(requests, 1, "只有赢家落幂等行");
    let winner_runner: uuid::Uuid = sqlx::query_scalar("SELECT runner_id FROM runner")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(consumed, Some(winner_runner));
    let _ = winner;
}

#[sqlx::test(migrations = "../../migrations")]
async fn disabled_mode_fails_closed(pool: PgPool) {
    let app = runner_router(pool.clone(), ChannelMode::Disabled);
    let (computer_id, code, _code_id) = issue_code(&pool).await;

    let (status, err) = post_json(
        &app,
        "/internal/runner/v1/enrollments/redeem",
        redeem_body(computer_id, &code, &[7u8; 32]),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err["error"]["code"], "RUNNER_CHANNEL_DISABLED");

    // 未消费、未建 runner。
    let consumed: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT consumed_at FROM computer_enrollment_code")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(consumed, None);
}

#[sqlx::test(migrations = "../../migrations")]
async fn challenge_rate_limit_and_bounded_expiry_cleanup(pool: PgPool) {
    let app = runner_router(pool.clone(), ChannelMode::Https);
    let (computer_id, code, _) = issue_code(&pool).await;
    let (redeem_status, redeem_result) =
        post_json(&app, "/internal/runner/v1/enrollments/redeem", redeem_body(computer_id, &code, &[0x37; 32])).await;
    assert_eq!(redeem_status, StatusCode::CREATED, "{redeem_result}");

    let challenge_body = || json!({
        "message_type": "runner.auth.challenge",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "computer_id": computer_id,
            "purpose": "authenticate"
        }
    });

    for attempt in 0..10 {
        let (status, result) = post_json(
            &app,
            "/internal/runner/v1/auth/challenges",
            challenge_body(),
        ).await;
        assert_eq!(status, StatusCode::OK, "attempt {attempt}: {result}");
    }

    let (status, limited) = post_json(
        &app,
        "/internal/runner/v1/auth/challenges",
        challenge_body(),
    ).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited["error"]["code"], "CHALLENGE_RATE_LIMITED");
    assert_eq!(limited["error"]["retry_after_ms"], 60_000);

    let bucket_count: i16 = sqlx::query_scalar(
        "SELECT request_count FROM runner_challenge_rate_limit WHERE computer_id = $1",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bucket_count, 11, "counter is capped to prevent overflow");

    // Concurrent callers share the same database bucket: exactly ten fit in a fresh window.
    sqlx::query(
        "UPDATE runner_challenge_rate_limit SET window_started_at = now() - INTERVAL '61 seconds', request_count = 1 WHERE computer_id = $1",
    )
    .bind(computer_id)
    .execute(&pool)
    .await
    .unwrap();
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let app = app.clone();
        let body = challenge_body();
        requests.spawn(async move {
            post_json(&app, "/internal/runner/v1/auth/challenges", body).await.0
        });
    }
    let mut concurrent_ok = 0;
    let mut concurrent_limited = 0;
    while let Some(result) = requests.join_next().await {
        match result.unwrap() {
            StatusCode::OK => concurrent_ok += 1,
            StatusCode::TOO_MANY_REQUESTS => concurrent_limited += 1,
            other => panic!("unexpected concurrent challenge status: {other}"),
        }
    }
    assert_eq!(concurrent_ok, 10);
    assert_eq!(concurrent_limited, 10);

    sqlx::query(
        "UPDATE runner_auth_challenge SET expires_at = now() - INTERVAL '2 days' WHERE computer_id = $1",
    )
    .bind(computer_id)
    .execute(&pool)
    .await
    .unwrap();
    let deleted: i32 = sqlx::query_scalar("SELECT sem_cleanup_expired_runner_challenges()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(deleted, 20);
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM runner_auth_challenge WHERE computer_id = $1",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, 0);
}

