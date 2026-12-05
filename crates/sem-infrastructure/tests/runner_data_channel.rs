//! Runner Data Channel V1 集成测试：真 PostgreSQL + 真 HTTP 路由。
//! 覆盖协议草案 §6–§8 主流程与会话失效语义；§4.1（心跳≠进程退出）由
//! 「无任何端点产生退出事实」的结构性保证 + 观测幂等测试共同锚定。

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
    Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
use sem_protocol::runner_identity::{
    AuthChallengeResult, ChallengeEnvelope, ChallengePurpose, RotationTranscriptFields,
    AUTH_AUDIENCE, AUTH_DOMAIN_PREFIX,
};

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
        "sem-data-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
}

fn runner_router(pool: PgPool, service_key: Arc<ServiceIdentityKey>) -> axum::Router {
    let state = RunnerChannelState {
        mode: ChannelMode::InternalHttp,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".into()),
        authority: Some(CanonicalAuthority::parse("sem.internal:8080").unwrap()),
        ports: Arc::new(test_ports(service_key)),
        pool,
    };
    sem_infrastructure::identity::router(Arc::new(state))
}

const AUTHORITY: &str = "sem.internal:8080";

async fn post_json(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
    post_json_with_headers(app, path, body, &[]).await
}

async fn post_json_with_headers(
    app: &axum::Router,
    path: &str,
    body: Value,
    headers: &[(&str, String)],
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("host", AUTHORITY)
        .header(
            "x-sem-trusted-ingress-token",
            "test-ingress-token-0123456789abcdef",
        );
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let request = builder.body(Body::from(body.to_string())).unwrap();
    let response = app.clone().oneshot(request).await.expect("router responds");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, value)
}

fn envelope(message_type: &str, payload: Value) -> Value {
    json!({
        "message_type": message_type,
        "schema_version": 1,
        "request_id": Uuid::new_v4(),
        "payload": payload,
    })
}

/// 管理员建码 + Runner redeem；返回 (computer_id, runner_id)。
async fn enroll(
    app: &axum::Router,
    pool: &PgPool,
    ports: &IdentityPorts,
    runner_key: &SigningKey,
) -> (Uuid, Uuid) {
    let mut tx = PgIdentityTx::begin(pool).await.unwrap();
    let issued = issue_enrollment(
        &mut tx,
        ports,
        IssueEnrollmentCommand {
            display_name: "data-it".into(),
            operator: "test".into(),
            ttl_seconds: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let public_key = STANDARD.encode(runner_key.verifying_key().to_bytes());
    let (status, body) = post_json(
        app,
        "/internal/runner/v1/enrollments/redeem",
        envelope(
            "runner.enrollment.redeem",
            json!({
                "computer_id": issued.computer_id,
                "enrollment_code": issued.code,
                "public_key": public_key,
                "algorithm": "ed25519",
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "redeem: {body}");
    let runner_id: Uuid = body["runner_id"].as_str().unwrap().parse().unwrap();
    (issued.computer_id, runner_id)
}

/// data_session PoP 全流程；返回 session_id。
async fn open_session(
    app: &axum::Router,
    sem_public: &VerifyingKey,
    runner_key: &SigningKey,
    computer_id: Uuid,
) -> String {
    let (status, challenge) = post_json(
        app,
        "/internal/runner/v1/auth/challenges",
        envelope(
            "runner.auth.challenge",
            json!({"computer_id": computer_id, "purpose": "data_session"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "challenge: {challenge}");
    let result: AuthChallengeResult = serde_json::from_value(challenge).unwrap();
    verify_challenge_signature(
        sem_public,
        &result.envelope,
        &result.canonical_transcript,
        &result.sem_service.signature,
    );
    let transcript =
        sem_protocol::runner_identity::auth_signed_bytes(&result.envelope, AUTHORITY, None)
            .unwrap();
    let signature = STANDARD.encode(runner_key.sign(&transcript).to_bytes());
    let (status, body) = post_json(
        app,
        "/internal/runner/v1/data/sessions",
        envelope(
            "runner.data.session",
            json!({
                "computer_id": computer_id,
                "challenge_id": result.envelope.challenge_id,
                "nonce": result.envelope.nonce,
                "signature": signature,
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "session: {body}");
    body["session_id"].as_str().unwrap().to_owned()
}

fn verify_challenge_signature(
    sem_public: &VerifyingKey,
    envelope: &ChallengeEnvelope,
    canonical_transcript: &str,
    signature_b64: &str,
) {
    let rebuilt = sem_protocol::canonical::canonical_json(
        &sem_protocol::runner_identity::auth_transcript(envelope, AUTHORITY, None),
    )
    .unwrap();
    assert_eq!(rebuilt, canonical_transcript.as_bytes());
    let signed =
        sem_protocol::runner_identity::challenge_envelope_signed_bytes(envelope, AUTHORITY)
            .unwrap();
    let signature = Signature::from_slice(&STANDARD.decode(signature_b64).unwrap()).unwrap();
    sem_public
        .verify(&signed, &signature)
        .expect("SEM challenge signature verifies");
}

fn session_header(session_id: &str) -> [(&'static str, String); 1] {
    [("x-sem-runner-session", session_id.to_owned())]
}

async fn heartbeat(app: &axum::Router, session_id: &str) -> StatusCode {
    let headers = session_header(session_id);
    let (status, body) = post_json_with_headers(
        app,
        "/internal/runner/v1/data/heartbeats",
        envelope(
            "runner.data.heartbeat",
            json!({
                "supervisor_state": "healthy",
                "accepting_work": true,
                "draining": false,
                "active_execution_count": 0,
            }),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "heartbeat: {body}");
    status
}

#[sqlx::test(migrations = "../../migrations")]
async fn full_delivery_lifecycle(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[11u8; 32]);
    let (computer_id, _runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &session_id).await;

    let headers = session_header(&session_id);
    let (status, report) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/resource-reports",
        envelope(
            "runner.data.resource_report",
            json!({
                "sampled_at": 1_800_000_000u64,
                "cpu": {"logical_cores": {"value": 4}, "utilization_ratio": {"unavailable": "first sample"}},
                "memory": {"total_bytes": {"value": 1}},
            }),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "resource report: {report}");

    // 空仓 poll。
    let (status, poll) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/poll",
        envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0);

    // 直接落库一个 queued 投递（平台受理在 /internal/sem/v1 通道，测试绕过签名面）。
    let execution_id = Uuid::new_v4();
    let delivery_id = Uuid::new_v4();
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type,          prompt_body, harness_profile, runner_requirements)          VALUES ($1, 'accepted', 'text/plain', 'prompt', 'codex', '{}'::jsonb)",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id,          binding_epoch, harness_profile, prompt_content_type, prompt_body, state)          VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'prompt', 'queued')",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(&pool)
    .await
    .unwrap();

    // claim：恰一次。
    let (status, poll) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/poll",
        envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let deliveries = poll["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 1, "poll: {poll}");
    let delivery = deliveries[0].clone();
    assert_eq!(delivery["delivery_id"], json!(delivery_id));
    assert_eq!(delivery["binding_epoch"], json!(1));
    assert_eq!(delivery["prompt"]["body"], json!("prompt"));
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "delivered");

    // 重复 poll 不得再拿到同一投递（C3）。
    let (_, poll2) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/poll",
        envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        &headers,
    )
    .await;
    assert_eq!(poll2["deliveries"].as_array().unwrap().len(), 0);

    // 回执：accepted → duplicate。
    let (status, receipt) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        envelope(
            "runner.data.execution_receipt",
            json!({"delivery_id": delivery_id}),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "receipt: {receipt}");
    assert_eq!(receipt["receipt"], json!("accepted"));
    let (_, receipt2) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        envelope(
            "runner.data.execution_receipt",
            json!({"delivery_id": delivery_id}),
        ),
        &headers,
    )
    .await;
    assert_eq!(receipt2["receipt"], json!("duplicate"));

    // 观测：started / 形状校验 / 幂等 / 绑定栅栏。
    let (status, obs) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        envelope(
            "runner.data.execution_observation",
            json!({
                "observation_id": Uuid::new_v4(),
                "delivery_id": delivery_id,
                "execution_id": execution_id,
                "binding_epoch": 1,
                "observation_type": "started",
                "observed_at": 1_800_000_000u64,
                "process_identity": {"pid": 42, "start_ticks": 7u64},
            }),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "started: {obs}");

    // uncertain 无 reason → 400（C4）。
    let (status, _) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        envelope(
            "runner.data.execution_observation",
            json!({
                "observation_id": Uuid::new_v4(),
                "delivery_id": delivery_id,
                "execution_id": execution_id,
                "binding_epoch": 1,
                "observation_type": "uncertain",
                "observed_at": 1_800_000_000u64,
            }),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 错误绑定 epoch → 412。
    let (status, _) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        envelope(
            "runner.data.execution_observation",
            json!({
                "observation_id": Uuid::new_v4(),
                "delivery_id": delivery_id,
                "execution_id": execution_id,
                "binding_epoch": 99,
                "observation_type": "started",
                "observed_at": 1_800_000_000u64,
                "process_identity": {"pid": 1},
            }),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);

    // release 交接：模拟平台 release 端点的两步（release_log 行 +
    // release_requested_at 打标）后 poll 恰一次取到。
    let release_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO release_log (release_id, execution_id, disposition)          VALUES ($1, $2, 'bound_release_accepted')",
    )
    .bind(release_id)
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution_delivery SET release_requested_at = now() WHERE delivery_id = $1",
    )
    .bind(delivery_id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, poll3) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/poll",
        envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        &headers,
    )
    .await;
    let releases = poll3["releases"].as_array().unwrap();
    assert_eq!(releases.len(), 1, "release handout: {poll3}");
    assert_eq!(releases[0]["execution_id"], json!(execution_id));
    assert_eq!(releases[0]["release_id"], json!(release_id));
    let (_, poll4) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/poll",
        envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        &headers,
    )
    .await;
    assert_eq!(poll4["releases"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn session_gate_and_purpose_discipline(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[12u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;

    // 无会话头 → 401 SESSION_UNKNOWN。
    let (status, body) = post_json(
        &app,
        "/internal/runner/v1/data/heartbeats",
        envelope("runner.data.heartbeat", json!({"supervisor_state": "healthy", "accepting_work": true, "active_execution_count": 0})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], json!("SESSION_UNKNOWN"));

    // purpose=authenticate 的挑战不能用于 data_session（跨 purpose 拒绝）。
    let (_, challenge) = post_json(
        &app,
        "/internal/runner/v1/auth/challenges",
        envelope(
            "runner.auth.challenge",
            json!({"computer_id": computer_id, "purpose": "authenticate"}),
        ),
    )
    .await;
    let result: AuthChallengeResult = serde_json::from_value(challenge).unwrap();
    assert_eq!(result.envelope.purpose, ChallengePurpose::Authenticate);
    let transcript =
        sem_protocol::runner_identity::auth_signed_bytes(&result.envelope, AUTHORITY, None)
            .unwrap();
    let (status, body) = post_json(
        &app,
        "/internal/runner/v1/data/sessions",
        envelope(
            "runner.data.session",
            json!({
                "computer_id": computer_id,
                "challenge_id": result.envelope.challenge_id,
                "nonce": result.envelope.nonce,
                "signature": STANDARD.encode(runner_key.sign(&transcript).to_bytes()),
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], json!("CHALLENGE_PURPOSE_MISMATCH"));

    // 正常签发后心跳可用；断言 audience 不属于 identity assertion。
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &session_id).await;
    assert_ne!(AUTH_AUDIENCE, "sem-runner-data-session-v1");
    let _ = AUTH_DOMAIN_PREFIX;
}

#[sqlx::test(migrations = "../../migrations")]
async fn rotation_invalidates_old_sessions(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[13u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let old_session = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &old_session).await;

    // 在线轮换 K1 → K2（身份通道端点）。
    let new_key = SigningKey::from_bytes(&[14u8; 32]);
    let (_, challenge) = post_json(
        &app,
        "/internal/runner/v1/auth/challenges",
        envelope(
            "runner.auth.challenge",
            json!({"computer_id": computer_id, "purpose": "key_rotation"}),
        ),
    )
    .await;
    let result: AuthChallengeResult = serde_json::from_value(challenge).unwrap();
    // 协议 §6.3：信封 request_id 必须与 transcript 的 rotation.request_id
    // 逐字相同。
    let rotation_request_id = Uuid::new_v4();
    let rotation = RotationTranscriptFields {
        request_id: rotation_request_id,
        new_public_key: STANDARD.encode(new_key.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let transcript = sem_protocol::runner_identity::auth_signed_bytes(
        &result.envelope,
        AUTHORITY,
        Some(&rotation),
    )
    .unwrap();
    let (status, body) = post_json(
        &app,
        "/internal/runner/v1/keys/rotations",
        json!({
            "message_type": "runner.key.rotation",
            "schema_version": 1,
            "request_id": rotation_request_id,
            "payload": {
                "computer_id": computer_id,
                "challenge_id": result.envelope.challenge_id,
                "nonce": result.envelope.nonce,
                "new_public_key": rotation.new_public_key,
                "new_key_version": 2,
                "signature": STANDARD.encode(runner_key.sign(&transcript).to_bytes()),
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "rotation: {body}");

    // 旧会话（旧 key_version）→ 403 SESSION_REVOKED。
    let headers = session_header(&old_session);
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/heartbeats",
        envelope("runner.data.heartbeat", json!({"supervisor_state": "healthy", "accepting_work": true, "active_execution_count": 0})),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("SESSION_REVOKED"));

    // 新钥签发新会话可用。
    let new_session = open_session(&app, &sem_public, &new_key, computer_id).await;
    heartbeat(&app, &new_session).await;
    let key_version: i64 =
        sqlx::query_scalar("SELECT current_key_version FROM runner WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(key_version, 2);
}
