//! Runner Data Channel V1 集成测试：真 PostgreSQL + 真 HTTP 路由。
//! 覆盖协议草案 §6–§8 主流程与会话失效语义；§4.1（心跳≠进程退出）由
//! 「无任何端点产生退出事实」的结构性保证 + 观测幂等测试共同锚定。
//! 另覆盖：会话过期/撤销 fail-closed、派发资格谓词（心跳新鲜 + admission）、
//! 并发 claim 恰一次、长轮询超时与唤醒、跨 Runner 隔离、观测三态追加式、
//! release 交接隔离、迁移约束直接拒绝非法行（0006 CHECK/唯一索引）。

use std::sync::Arc;
use std::time::Duration;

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
    heartbeat_with(
        app,
        session_id,
        json!({
            "supervisor_state": "healthy",
            "accepting_work": true,
            "draining": false,
            "active_execution_count": 0,
        }),
    )
    .await
}

async fn heartbeat_with(app: &axum::Router, session_id: &str, payload: Value) -> StatusCode {
    let headers = session_header(session_id);
    let (status, body) = post_json_with_headers(
        app,
        "/internal/runner/v1/data/heartbeats",
        envelope("runner.data.heartbeat", payload),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "heartbeat: {body}");
    status
}

async fn poll_once(app: &axum::Router, session_id: &str, wait_ms: u64) -> (StatusCode, Value) {
    let headers = session_header(session_id);
    post_json_with_headers(
        app,
        "/internal/runner/v1/data/executions/poll",
        envelope("runner.data.execution_poll", json!({"wait_ms": wait_ms})),
        &headers,
    )
    .await
}

/// 直接落库 execution + queued 投递（平台受理走 /internal/sem/v1 通道，
/// 测试绕过签名面；与 full_delivery_lifecycle 内联版本同构）。
async fn seed_delivery(
    pool: &PgPool,
    runner_id: Uuid,
    computer_id: Uuid,
    state: &str,
) -> (Uuid, Uuid) {
    let execution_id = Uuid::new_v4();
    let delivery_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements) \
         VALUES ($1, 'accepted', 'text/plain', 'prompt', 'codex', '{}'::jsonb)",
    )
    .bind(execution_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'prompt', $5)",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .bind(state)
    .execute(pool)
    .await
    .unwrap();
    (execution_id, delivery_id)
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

#[sqlx::test(migrations = "../../migrations")]
async fn session_expiry_revocation_and_audit(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[21u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;

    // 生命周期审计：签发即写追加式审计事件（0007 扩展 action CHECK）。
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event \
         WHERE action = 'data_session.issued' AND runner_id = $1",
    )
    .bind(runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 1, "session issuance must append an audit event");

    // 过期会话 → 410 SESSION_EXPIRED（每次使用都校验）。
    sqlx::query("UPDATE runner_data_session SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let headers = session_header(&session_id);
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/heartbeats",
        envelope(
            "runner.data.heartbeat",
            json!({"supervisor_state": "healthy", "accepting_work": true, "active_execution_count": 0}),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"]["code"], json!("SESSION_EXPIRED"));

    // 撤销会话 → 403 SESSION_REVOKED，且不可恢复（fail-closed）。
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    sqlx::query("UPDATE runner_data_session SET revoked_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    let headers = session_header(&session_id);
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/heartbeats",
        envelope(
            "runner.data.heartbeat",
            json!({"supervisor_state": "healthy", "accepting_work": true, "active_execution_count": 0}),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("SESSION_REVOKED"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn heartbeat_resource_validation_and_replace(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key_a = SigningKey::from_bytes(&[22u8; 32]);
    let runner_key_b = SigningKey::from_bytes(&[23u8; 32]);
    let (computer_a, _runner_a) = enroll(&app, &pool, &ports, &runner_key_a).await;
    let (computer_b, _runner_b) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let session_a = open_session(&app, &sem_public, &runner_key_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_key_b, computer_b).await;

    // 非法 supervisor_state → 400（DTO 严格校验）。
    let headers = session_header(&session_a);
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/heartbeats",
        envelope(
            "runner.data.heartbeat",
            json!({"supervisor_state": "bogus", "accepting_work": true, "active_execution_count": 0}),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], json!("PAYLOAD_INVALID"));

    // 重复心跳 = 可替换状态（last-write-wins 是协议 §10 明文行为）。
    heartbeat_with(
        &app,
        &session_a,
        json!({
            "supervisor_state": "healthy",
            "accepting_work": true,
            "draining": false,
            "active_execution_count": 0,
            "runner_monotonic_uptime_ms": 1000u64,
        }),
    )
    .await;
    heartbeat_with(
        &app,
        &session_a,
        json!({
            "supervisor_state": "degraded",
            "accepting_work": true,
            "draining": false,
            "active_execution_count": 2,
            "runner_monotonic_uptime_ms": 2000u64,
        }),
    )
    .await;
    let (state, count): (String, i32) =
        sqlx::query_as("SELECT supervisor_state, active_execution_count FROM runner_heartbeat_state WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)")
            .bind(computer_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "degraded");
    assert_eq!(count, 2);

    // 资源上报：非法 envelope → 400；重复上报各占一行（keep-last 读侧语义）。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/resource-reports",
        envelope(
            "runner.data.resource_report",
            json!({"cpu": {"logical_cores": {"value": 4}}}),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let report = |sampled_at: u64| {
        envelope(
            "runner.data.resource_report",
            json!({
                "sampled_at": sampled_at,
                "cpu": {"logical_cores": {"value": 4}},
                "memory": {"total_bytes": {"value": 8}},
            }),
        )
    };
    let (status, _) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/resource-reports",
        report(1_800_000_000u64),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/resource-reports",
        report(1_800_000_100u64),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let reports: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM runner_resource_report \
         WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)",
    )
    .bind(computer_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reports, 2);

    // 跨 Runner 隔离：B 的心跳落在自己的行上，不触碰 A 的行。
    heartbeat(&app, &session_b).await;
    let count_a: i32 = sqlx::query_scalar(
        "SELECT active_execution_count FROM runner_heartbeat_state \
         WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)",
    )
    .bind(computer_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        count_a, 2,
        "runner B heartbeat must not touch runner A state"
    );
    let count_b: i32 = sqlx::query_scalar(
        "SELECT active_execution_count FROM runner_heartbeat_state \
         WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)",
    )
    .bind(computer_b)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count_b, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn poll_eligibility_predicate(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[24u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let (_, _delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;

    // 无心跳 → 无 claim（liveness healthy 是派发资格，协议 §8.2/§12）。
    let (status, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0);

    // draining → 无新 claim。
    heartbeat_with(
        &app,
        &session_id,
        json!({
            "supervisor_state": "healthy",
            "accepting_work": true,
            "draining": true,
            "active_execution_count": 0,
        }),
    )
    .await;
    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0);

    // accepting_work=false → 无新 claim。
    heartbeat_with(
        &app,
        &session_id,
        json!({
            "supervisor_state": "healthy",
            "accepting_work": false,
            "draining": false,
            "active_execution_count": 0,
        }),
    )
    .await;
    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0);
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        state, "queued",
        "ineligible polls must not mutate the delivery"
    );

    // 恢复 admission（fresh heartbeat）→ claim 成功。
    heartbeat(&app, &session_id).await;
    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn poll_concurrent_claim_exactly_once(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key_a = SigningKey::from_bytes(&[25u8; 32]);
    let runner_key_b = SigningKey::from_bytes(&[26u8; 32]);
    let (computer_a, runner_a) = enroll(&app, &pool, &ports, &runner_key_a).await;
    let (computer_b, _runner_b) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let session_a = open_session(&app, &sem_public, &runner_key_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_key_b, computer_b).await;
    heartbeat(&app, &session_a).await;
    heartbeat(&app, &session_b).await;
    let (_, delivery_id) = seed_delivery(&pool, runner_a, computer_a, "queued").await;

    // Runner B 不能看到/领取 A 的任务（跨 Runner 隔离）。
    let (_, poll_b) = poll_once(&app, &session_b, 0).await;
    assert_eq!(poll_b["deliveries"].as_array().unwrap().len(), 0);

    // 两个并发 poll 争抢同一任务：FOR UPDATE SKIP LOCKED 原子 claim，
    // 恰一个拿到，另一个空手。
    let (first, second) = tokio::join!(
        poll_once(&app, &session_a, 0),
        poll_once(&app, &session_a, 0),
    );
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(second.0, StatusCode::OK);
    let won_a = first.1["deliveries"].as_array().unwrap().len();
    let won_b = second.1["deliveries"].as_array().unwrap().len();
    assert_eq!(
        (won_a + won_b),
        1,
        "exactly one concurrent poll may win the single delivery"
    );
    let (state, count): (String, i64) = sqlx::query_as(
        "SELECT state, count(*) FROM execution_delivery \
         WHERE delivery_id = $1 AND delivered_at IS NOT NULL GROUP BY state",
    )
    .bind(delivery_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, "delivered");
    assert_eq!(count, 1, "single delivered_at stamp, single claim");

    // 已领取的任务不得再次出现（C3：重复 poll 无重复投递）。
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn long_poll_timeout_and_wake_on_arrival(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[27u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &session_id).await;

    // 空仓长轮询：等待窗口耗尽后返回空 200（明确等待上限）。
    let started = std::time::Instant::now();
    let (status, poll) = poll_once(&app, &session_id, 700).await;
    let elapsed = started.elapsed();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0);
    assert!(
        elapsed >= Duration::from_millis(700),
        "long poll must hold the window before answering empty, took {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "long poll must respect the wait cap, took {elapsed:?}"
    );

    // 等待期间任务到达：重查循环在下一拍领到（连接在每拍事务间释放）。
    let poll_app = app.clone();
    let poll_task = tokio::spawn(async move {
        let started = std::time::Instant::now();
        let (status, poll) = poll_once(&poll_app, &session_id, 10_000).await;
        (status, poll, started.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (_, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;
    let (status, poll, elapsed) = poll_task.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let deliveries = poll["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 1, "wake-on-arrival: {poll}");
    assert_eq!(deliveries[0]["delivery_id"], json!(delivery_id));
    assert!(
        elapsed < Duration::from_secs(9),
        "must wake before the window elapses, took {elapsed:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn receipt_conflicts_and_ownership(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key_a = SigningKey::from_bytes(&[28u8; 32]);
    let runner_key_b = SigningKey::from_bytes(&[29u8; 32]);
    let (computer_a, runner_a) = enroll(&app, &pool, &ports, &runner_key_a).await;
    let (computer_b, _runner_b) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let session_a = open_session(&app, &sem_public, &runner_key_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_key_b, computer_b).await;
    let (_, delivery_a) = seed_delivery(&pool, runner_a, computer_a, "queued").await;
    let receipt = |delivery_id: Uuid| {
        envelope(
            "runner.data.execution_receipt",
            json!({"delivery_id": delivery_id}),
        )
    };

    // 未领取（queued）的投递不接受回执 → 409。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        receipt(delivery_a),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], json!("DELIVERY_ALREADY_TERMINAL"));

    // 他人投递 → 404 DELIVERY_UNKNOWN（跨 Runner 无存在性预言机）。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        receipt(delivery_a),
        &session_header(&session_b),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], json!("DELIVERY_UNKNOWN"));

    // 正常领取后回执 accepted；SEM 侧终结（retracted）后 → 409。
    heartbeat(&app, &session_a).await;
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1);
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        receipt(delivery_a),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["receipt"], json!("accepted"));
    sqlx::query("UPDATE execution_delivery SET state = 'retracted' WHERE delivery_id = $1")
        .bind(delivery_a)
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        receipt(delivery_a),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], json!("DELIVERY_ALREADY_TERMINAL"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn observation_exited_uncertain_append_only(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key_a = SigningKey::from_bytes(&[30u8; 32]);
    let runner_key_b = SigningKey::from_bytes(&[31u8; 32]);
    let (computer_a, runner_a) = enroll(&app, &pool, &ports, &runner_key_a).await;
    let (computer_b, _runner_b) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let session_a = open_session(&app, &sem_public, &runner_key_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_key_b, computer_b).await;
    heartbeat(&app, &session_a).await;
    let (execution_id, delivery_id) = seed_delivery(&pool, runner_a, computer_a, "queued").await;
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1);
    let observe = |observation_id: Uuid, extra: Value| {
        let mut payload = json!({
            "observation_id": observation_id,
            "delivery_id": delivery_id,
            "execution_id": execution_id,
            "binding_epoch": 1,
            "observed_at": 1_800_000_000u64,
        });
        for (key, value) in extra.as_object().unwrap() {
            payload[key.as_str()] = value.clone();
        }
        envelope("runner.data.execution_observation", payload)
    };

    // uncertain 是保留的真实不确定态：带 reason 合法入库。
    let uncertain_id = Uuid::new_v4();
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            uncertain_id,
            json!({"observation_type": "uncertain", "reason": "supervisor lost stdout pipe"}),
        ),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // 后续观测（新 observation_id）不覆盖 uncertain：追加式台账。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            Uuid::new_v4(),
            json!({"observation_type": "started", "process_identity": {"pid": 7, "start_ticks": 9u64}}),
        ),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            Uuid::new_v4(),
            json!({"observation_type": "exited", "exit": {"kind": "code", "code": 0}}),
        ),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            Uuid::new_v4(),
            json!({"observation_type": "exited", "exit": {"kind": "signal", "signal": 9}}),
        ),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            Uuid::new_v4(),
            json!({"observation_type": "exited", "exit": {"kind": "unknown"}}),
        ),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    type ObsRow = (Uuid, String, Option<String>, Option<i32>, Option<i32>);
    let rows: Vec<ObsRow> = sqlx::query_as(
        "SELECT observation_id, observation_type, exit_kind, exit_code, exit_signal \
         FROM execution_observation WHERE delivery_id = $1 ORDER BY received_at",
    )
    .bind(delivery_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 5, "append-only ledger keeps every fact");
    assert_eq!(rows[0].0, uncertain_id);
    assert_eq!(rows[0].1, "uncertain", "uncertain must survive later facts");
    assert_eq!(rows[0].2, None);
    assert_eq!(rows[2].2.as_deref(), Some("code"));
    assert_eq!(rows[2].3, Some(0));
    assert_eq!(rows[3].2.as_deref(), Some("signal"));
    assert_eq!(rows[3].4, Some(9));
    assert_eq!(rows[4].2.as_deref(), Some("unknown"));

    // 同 id 同 payload → duplicate；同 id 异 payload → 409 OBSERVATION_CONFLICT。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            uncertain_id,
            json!({"observation_type": "uncertain", "reason": "supervisor lost stdout pipe"}),
        ),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["disposition"], json!("duplicate"));
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            uncertain_id,
            json!({"observation_type": "uncertain", "reason": "a different story"}),
        ),
        &session_header(&session_a),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], json!("OBSERVATION_CONFLICT"));

    // 他人投递的观测 → 404，且不产生任何行。
    let (status, _) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/observations",
        observe(
            Uuid::new_v4(),
            json!({"observation_type": "started", "process_identity": {"pid": 1, "start_ticks": 1u64}}),
        ),
        &session_header(&session_b),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM execution_observation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(total, 5, "cross-runner observation must not append a row");
}

#[sqlx::test(migrations = "../../migrations")]
async fn release_isolation_across_runners(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key_a = SigningKey::from_bytes(&[32u8; 32]);
    let runner_key_b = SigningKey::from_bytes(&[33u8; 32]);
    let (computer_a, runner_a) = enroll(&app, &pool, &ports, &runner_key_a).await;
    let (computer_b, _runner_b) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let session_a = open_session(&app, &sem_public, &runner_key_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_key_b, computer_b).await;
    heartbeat(&app, &session_a).await;
    heartbeat(&app, &session_b).await;
    let (execution_id, delivery_a) = seed_delivery(&pool, runner_a, computer_a, "queued").await;
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1);

    // 平台 release 受理：release_log 行 + release_requested_at 打标。
    let release_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO release_log (release_id, execution_id, disposition) \
         VALUES ($1, $2, 'bound_release_accepted')",
    )
    .bind(release_id)
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution_delivery SET release_requested_at = now() WHERE delivery_id = $1",
    )
    .bind(delivery_a)
    .execute(&pool)
    .await
    .unwrap();

    // 未授权 Runner：poll 既无 delivery 也无 release。
    let (_, poll_b) = poll_once(&app, &session_b, 0).await;
    assert_eq!(poll_b["deliveries"].as_array().unwrap().len(), 0);
    assert_eq!(poll_b["releases"].as_array().unwrap().len(), 0);

    // 归属 Runner 恰一次取到；重复请求不再发放。
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    let releases = poll["releases"].as_array().unwrap();
    assert_eq!(releases.len(), 1, "release handout: {poll}");
    assert_eq!(releases[0]["release_id"], json!(release_id));
    assert_eq!(releases[0]["binding_epoch"], json!(1));
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    assert_eq!(
        poll["releases"].as_array().unwrap().len(),
        0,
        "exactly-once handout"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn migration_constraints_reject_illegal_rows(pool: PgPool) {
    let sem_key = service_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[34u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let (execution_id, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;
    let observation = |extra: serde_json::Value| {
        let mut payload = json!({
            "delivery_id": delivery_id,
            "execution_id": execution_id,
            "runner_id": runner_id,
            "binding_epoch": 1,
            "observed_at": chrono::Utc::now(),
        });
        for (key, value) in extra.as_object().unwrap() {
            payload[key.as_str()] = value.clone();
        }
        payload
    };
    #[allow(clippy::too_many_lines)]
    async fn insert_observation(
        pool: &PgPool,
        payload: serde_json::Value,
    ) -> Result<(), sqlx::Error> {
        let delivery_id: Uuid = payload["delivery_id"].as_str().unwrap().parse().unwrap();
        let execution_id: Uuid = payload["execution_id"].as_str().unwrap().parse().unwrap();
        let runner_id: Uuid = payload["runner_id"].as_str().unwrap().parse().unwrap();
        let binding_epoch: i64 = payload["binding_epoch"].as_i64().unwrap();
        let observed_at: chrono::DateTime<chrono::Utc> =
            serde_json::from_value(payload["observed_at"].clone()).unwrap();
        let observation_id = Uuid::new_v4();
        let observation_type = payload["observation_type"].as_str().unwrap().to_owned();
        let exit_kind: Option<String> = payload
            .get("exit_kind")
            .and_then(|v| v.as_str().map(str::to_owned));
        let exit_code: Option<i32> = payload
            .get("exit_code")
            .and_then(|v| v.as_i64().map(|v| v as i32));
        let exit_signal: Option<i32> = payload
            .get("exit_signal")
            .and_then(|v| v.as_i64().map(|v| v as i32));
        let process_identity: Option<serde_json::Value> = payload.get("process_identity").cloned();
        let reason: Option<String> = payload
            .get("reason")
            .and_then(|v| v.as_str().map(str::to_owned));
        let payload_hash = [7u8; 32];
        sqlx::query(
            "INSERT INTO execution_observation (observation_id, delivery_id, execution_id, \
             runner_id, binding_epoch, observation_type, observed_at, exit_kind, exit_code, \
             exit_signal, process_identity, reason, payload_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(observation_id)
        .bind(delivery_id)
        .bind(execution_id)
        .bind(runner_id)
        .bind(binding_epoch)
        .bind(observation_type)
        .bind(observed_at)
        .bind(exit_kind)
        .bind(exit_code)
        .bind(exit_signal)
        .bind(process_identity)
        .bind(reason)
        .bind(&payload_hash[..])
        .execute(pool)
        .await
        .map(|_| ())
    }

    // uncertain 带 exit 字段 → 拒绝（C4/§8.4，DB 兜底）。
    let result = insert_observation(
        &pool,
        observation(json!({
            "observation_type": "uncertain",
            "reason": "lost",
            "exit_kind": "code",
            "exit_code": 1,
        })),
    )
    .await;
    assert!(result.is_err(), "uncertain must not carry exit fields");
    // started 无进程身份 → 拒绝。
    let result =
        insert_observation(&pool, observation(json!({"observation_type": "started"}))).await;
    assert!(result.is_err(), "started requires process_identity");
    // exited code 无 code 值 → 拒绝。
    let result = insert_observation(
        &pool,
        observation(json!({
            "observation_type": "exited",
            "exit_kind": "code",
        })),
    )
    .await;
    assert!(result.is_err(), "exited code requires exit_code");
    // exited 无 exit_kind → 拒绝。
    let result =
        insert_observation(&pool, observation(json!({"observation_type": "exited"}))).await;
    assert!(result.is_err(), "exited requires exit_kind");
    // exited signal 带 code → 拒绝（信号绝不折算为退出码）。
    let result = insert_observation(
        &pool,
        observation(json!({
            "observation_type": "exited",
            "exit_kind": "signal",
            "exit_signal": 15,
            "exit_code": 0,
        })),
    )
    .await;
    assert!(result.is_err(), "signal must not carry a code");

    // 单机单槽：同一 Computer 第二个活跃投递 → 唯一索引拒绝。
    // 先终结首个投递腾出槽位，再放一个活跃投递作为占位基准。
    sqlx::query("UPDATE execution_delivery SET state = 'retracted' WHERE delivery_id = $1")
        .bind(delivery_id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, slot_delivery) = seed_delivery(&pool, runner_id, computer_id, "queued").await;
    let result = sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'prompt', 'queued')",
    )
    .bind(Uuid::new_v4())
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(&pool)
    .await;
    assert!(
        result.is_err(),
        "single-computer slot must refuse a second active delivery"
    );
    // 槽位释放（终结态）后允许新投递——部分唯一索引语义。
    sqlx::query("UPDATE execution_delivery SET state = 'retracted' WHERE delivery_id = $1")
        .bind(slot_delivery)
        .execute(&pool)
        .await
        .unwrap();
    let result = sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 2, 'codex', 'text/plain', 'prompt', 'queued')",
    )
    .bind(Uuid::new_v4())
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(&pool)
    .await;
    assert!(
        result.is_ok(),
        "terminal delivery frees the slot: {result:?}"
    );

    // 心跳状态 CHECK。
    let result = sqlx::query(
        "INSERT INTO runner_heartbeat_state (runner_id, last_beat_at, supervisor_state, \
         accepting_work, draining, active_execution_count, transport) \
         VALUES ($1, now(), 'bogus', true, false, 0, 'test')",
    )
    .bind(runner_id)
    .execute(&pool)
    .await;
    assert!(
        result.is_err(),
        "supervisor_state CHECK must reject unknown values"
    );
}
