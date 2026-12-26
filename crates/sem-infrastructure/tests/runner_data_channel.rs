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
        dispatch: Default::default(),
        install: Default::default(),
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

/// 资源上报（§12 派发资格要求新鲜资源报告；freshness 以 SEM received_at 裁决）。
async fn report_resources(app: &axum::Router, session_id: &str) -> StatusCode {
    report_resources_with(
        app,
        session_id,
        json!({
            "sampled_at": 1_800_000_000u64,
            "cpu": {"logical_cores": {"value": 4}},
            "memory": {"total_bytes": {"value": 34359738368i64}},
        }),
    )
    .await
}

async fn report_resources_with(app: &axum::Router, session_id: &str, payload: Value) -> StatusCode {
    let headers = session_header(session_id);
    let (status, body) = post_json_with_headers(
        app,
        "/internal/runner/v1/data/resource-reports",
        envelope("runner.data.resource_report", payload),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "resource report: {body}");
    status
}

fn envelope_with(request_id: Uuid, message_type: &str, payload: Value) -> Value {
    json!({
        "message_type": message_type,
        "schema_version": 1,
        "request_id": request_id,
        "payload": payload,
    })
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
    // 生命周期投影（DEV-TASK-162）：claim 绑定同事务推进 accepted → bound。
    let lifecycle_state: String =
        sqlx::query_scalar("SELECT infrastructure_state FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(lifecycle_state, "bound");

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
    // 生命周期投影（DEV-TASK-162）：回执受理同事务推进 bound → starting。
    let lifecycle_state: String =
        sqlx::query_scalar("SELECT infrastructure_state FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(lifecycle_state, "starting");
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
    // 生命周期投影（DEV-TASK-162）：observation started 同事务推进
    // starting → running。
    let lifecycle_state: String =
        sqlx::query_scalar("SELECT infrastructure_state FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(lifecycle_state, "running");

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
    // 生命周期投影（DEV-TASK-162）：release 的 execution 终态写在平台
    // release 受理（request_release）；本测试的 release_log/release_
    // requested_at 是 SQL 直接落账（绕过受理端点），交接动作本身不改
    // execution 状态——仍停留在 started 推进的 running。
    let lifecycle_state: String =
        sqlx::query_scalar("SELECT infrastructure_state FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(lifecycle_state, "running");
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

    // challenge 的 Computer A 与请求声明的 Computer B 不一致时，必须在消费 challenge 前拒绝。
    let runner_key_b = SigningKey::from_bytes(&[112u8; 32]);
    let (computer_b, _) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let (_, challenge) = post_json(
        &app,
        "/internal/runner/v1/auth/challenges",
        envelope(
            "runner.auth.challenge",
            json!({"computer_id": computer_id, "purpose": "data_session"}),
        ),
    )
    .await;
    let data_challenge: AuthChallengeResult = serde_json::from_value(challenge).unwrap();
    let data_transcript =
        sem_protocol::runner_identity::auth_signed_bytes(&data_challenge.envelope, AUTHORITY, None)
            .unwrap();
    let signature = STANDARD.encode(runner_key.sign(&data_transcript).to_bytes());

    let (status, body) = post_json(
        &app,
        "/internal/runner/v1/data/sessions",
        envelope(
            "runner.data.session",
            json!({
                "computer_id": computer_b,
                "challenge_id": data_challenge.envelope.challenge_id,
                "nonce": data_challenge.envelope.nonce,
                "signature": signature,
            }),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "mismatched computer: {body}"
    );
    assert_eq!(body["error"]["code"], json!("CHALLENGE_COMPUTER_MISMATCH"));

    // 同一个 challenge 仍可由其真实所属 Computer A 完成签发，证明拒绝发生在消费之前。
    let (status, body) = post_json(
        &app,
        "/internal/runner/v1/data/sessions",
        envelope(
            "runner.data.session",
            json!({
                "computer_id": computer_id,
                "challenge_id": data_challenge.envelope.challenge_id,
                "nonce": data_challenge.envelope.nonce,
                "signature": signature,
            }),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "valid retry after mismatch: {body}"
    );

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

    // 资源上报：非法 envelope → 400；重复上报按 §9 keep-last-N（V1 默认
    // N=1）有界保留——最新一份在库，更早历史被裁剪。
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
    let (reports, kept_sampled): (i64, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "SELECT count(*), max(sampled_at) FROM runner_resource_report \
         WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)",
    )
    .bind(computer_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reports, 1, "keep-last-1 retention prunes older history");
    let kept_sampled = kept_sampled.timestamp();
    assert_eq!(kept_sampled, 1_800_000_100, "the newest sample survives");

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

/// 读取心跳行中的 host_env 四列（按 computer_id 定位 Runner）。
async fn heartbeat_host_row(
    pool: &PgPool,
    computer_id: Uuid,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    sqlx::query_as::<
        _,
        (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT host_ip, os_name, os_version, arch FROM runner_heartbeat_state \
         WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)",
    )
    .bind(computer_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn heartbeat_host_env_is_persisted_and_replaced(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[24u8; 32]);
    let (computer_id, _runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;

    // 带 host_env 的心跳：原样入库（SEM 不做语义校验）。
    heartbeat_with(
        &app,
        &session_id,
        json!({
            "supervisor_state": "healthy",
            "accepting_work": true,
            "draining": false,
            "active_execution_count": 0,
            "host_env": {
                "ip": "192.168.1.10",
                "os": "Ubuntu 22.04",
                "os_version": "5.15.0-91-generic",
                "arch": "x86_64",
            },
        }),
    )
    .await;
    assert_eq!(
        heartbeat_host_row(&pool, computer_id).await,
        (
            Some("192.168.1.10".into()),
            Some("Ubuntu 22.04".into()),
            Some("5.15.0-91-generic".into()),
            Some("x86_64".into()),
        )
    );

    // 心跳覆盖语义（§10 last-write-wins）：无 host_env 的后续心跳把四列
    // 回置 NULL——absent = 未采集，不保留旧值。
    heartbeat(&app, &session_id).await;
    assert_eq!(
        heartbeat_host_row(&pool, computer_id).await,
        (None, None, None, None)
    );

    // 部分采集合法：仅 arch 上报，其余列 NULL（未采集 ≠ 空字符串）。
    heartbeat_with(
        &app,
        &session_id,
        json!({
            "supervisor_state": "healthy",
            "accepting_work": true,
            "draining": false,
            "active_execution_count": 0,
            "host_env": {"arch": "aarch64"},
        }),
    )
    .await;
    assert_eq!(
        heartbeat_host_row(&pool, computer_id).await,
        (None, None, None, Some("aarch64".into()))
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn heartbeat_host_env_oversized_field_is_422(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[25u8; 32]);
    let (computer_id, _runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;

    // 任一字段 trim 后 >128 字符 → 422 PAYLOAD_INVALID，整拍不入库。
    let headers = session_header(&session_id);
    let oversized = "x".repeat(129);
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/heartbeats",
        envelope(
            "runner.data.heartbeat",
            json!({
                "supervisor_state": "healthy",
                "accepting_work": true,
                "draining": false,
                "active_execution_count": 0,
                "host_env": {"os": oversized},
            }),
        ),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], json!("PAYLOAD_INVALID"));
    let rows: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM runner_heartbeat_state \
         WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rows.0, 0, "rejected heartbeat must not be persisted");

    // 恰好 128 字符 → 放行。
    let boundary = "y".repeat(128);
    heartbeat_with(
        &app,
        &session_id,
        json!({
            "supervisor_state": "healthy",
            "accepting_work": true,
            "draining": false,
            "active_execution_count": 0,
            "host_env": {"os": boundary},
        }),
    )
    .await;
    let (os_name,): (Option<String>,) = sqlx::query_as(
        "SELECT os_name FROM runner_heartbeat_state \
         WHERE runner_id = (SELECT runner_id FROM runner WHERE computer_id = $1)",
    )
    .bind(computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(os_name.as_deref(), Some(boundary.as_str()));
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

    // 心跳新鲜但无资源报告 → 无 claim（§12 资源新鲜度，fail-closed）。
    heartbeat(&app, &session_id).await;
    let (_, poll) = poll_once(&app, &session_id, 0).await;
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
    report_resources(&app, &session_id).await;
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

    // supervisor failed：即使 admission/心跳/资源全部新鲜 → 无新 claim
    //（R2-02 fail-closed 门禁：failed/unknown 的 supervisor 自报与
    // accepting_work=true 并存时不派发）。
    heartbeat_with(
        &app,
        &session_id,
        json!({
            "supervisor_state": "failed",
            "accepting_work": true,
            "draining": false,
            "active_execution_count": 0,
        }),
    )
    .await;
    report_resources(&app, &session_id).await;
    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0);

    // 恢复 admission（healthy + fresh heartbeat + fresh resources）→ claim 成功。
    heartbeat(&app, &session_id).await;
    report_resources(&app, &session_id).await;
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
    report_resources(&app, &session_a).await;
    report_resources(&app, &session_b).await;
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
    report_resources(&app, &session_id).await;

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
    report_resources(&app, &session_a).await;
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
    report_resources(&app, &session_a).await;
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
    report_resources(&app, &session_a).await;
    report_resources(&app, &session_b).await;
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
    // started 带 exit 数值列 → 拒绝（R2-06/0008：exit_kind 之外还须拒绝
    // exit_code/exit_signal，DB CHECK 独立守住不变量）。
    let result = insert_observation(
        &pool,
        observation(json!({
            "observation_type": "started",
            "process_identity": {"pid": 3, "start_ticks": 5u64},
            "exit_code": 5,
        })),
    )
    .await;
    assert!(result.is_err(), "started must not carry exit_code");
    let result = insert_observation(
        &pool,
        observation(json!({
            "observation_type": "started",
            "process_identity": {"pid": 3, "start_ticks": 5u64},
            "exit_signal": 9,
        })),
    )
    .await;
    assert!(result.is_err(), "started must not carry exit_signal");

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

#[sqlx::test(migrations = "../../migrations")]
async fn claim_populates_execution_binding(pool: PgPool) {
    // R2-01（草案 §8.1）：claim 与 execution 绑定填充必须同事务——平台快照
    // 与 fencing（dispatch-wins/bound release）依赖 execution 行的绑定。
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[40u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &session_id).await;
    report_resources(&app, &session_id).await;
    let (execution_id, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;

    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1, "{poll}");

    let (bound_runner, bound_epoch, infra_state): (Option<Uuid>, Option<i64>, String) =
        sqlx::query_as(
            "SELECT runner_id, binding_epoch, infrastructure_state \
             FROM execution WHERE execution_id = $1",
        )
        .bind(execution_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(bound_runner, Some(runner_id), "claim must bind runner_id");
    assert_eq!(bound_epoch, Some(1), "claim must bind binding_epoch");
    // DEV-TASK-162：claim 绑定同事务推进生命周期 accepted → bound。
    assert_eq!(infra_state, "bound");
    let delivered: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(delivered, "delivered");
}

#[sqlx::test(migrations = "../../migrations")]
async fn uncertain_resolution_and_retraction_dispatch_semantics(pool: PgPool) {
    // §12 uncertain 子句的 V1 语义如实记录（R2-02 实现 + 审查裁定）：
    //
    // 1. 谓词按草案字面实现：非终结（active）绑定上存在未解决 uncertain
    //    → 冻结新派发。但在 V1 的 C3 单机单槽约束下（uq_runner_active_per_
    //    computer × uq_delivery_active_per_computer），「存在 queued 投递」
    //    与「存在活跃绑定」互斥——该冻结窗口在 V1 不可达，多槽/多 runner
    //    未来才生效（已记录于 docs/reviews/SEM_SECURITY_REVIEW.md R2-02）。
    // 2. 平台 retraction 是显式放弃：即便 uncertain 未解决，终结后新投递
    //    可派发——否则 runner 将进入无恢复路径的永久冻结（观测在终结投递
    //    上被拒收，无法追加解决事实）。uncertain 的最终裁决归 §14.4 的
    //    reconciliation 契约（owner 未决项，V1 非目标）。
    // 3. uncertain 被后续 started/exited 解决 → 派发资格不受影响。
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key_a = SigningKey::from_bytes(&[41u8; 32]);
    let runner_key_b = SigningKey::from_bytes(&[42u8; 32]);
    let (computer_a, runner_a) = enroll(&app, &pool, &ports, &runner_key_a).await;
    let (computer_b, runner_b) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let session_a = open_session(&app, &sem_public, &runner_key_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_key_b, computer_b).await;
    heartbeat(&app, &session_a).await;
    heartbeat(&app, &session_b).await;
    report_resources(&app, &session_a).await;
    report_resources(&app, &session_b).await;

    async fn observe(
        app: &axum::Router,
        session: &str,
        execution_id: Uuid,
        delivery_id: Uuid,
        extra: Value,
    ) -> (StatusCode, Value) {
        let mut payload = json!({
            "observation_id": Uuid::new_v4(),
            "delivery_id": delivery_id,
            "execution_id": execution_id,
            "binding_epoch": 1,
            "observed_at": 1_800_000_000u64,
        });
        for (key, value) in extra.as_object().unwrap() {
            payload[key.as_str()] = value.clone();
        }
        let headers = session_header(session);
        post_json_with_headers(
            app,
            "/internal/runner/v1/data/executions/observations",
            envelope("runner.data.execution_observation", payload),
            &headers,
        )
        .await
    }

    // Runner A：uncertain 被 exited 解决 → 终结 A1 后新投递照常派发。
    let (execution_a, delivery_a1) = seed_delivery(&pool, runner_a, computer_a, "queued").await;
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1);
    let (status, body) = observe(
        &app,
        &session_a,
        execution_a,
        delivery_a1,
        json!({"observation_type": "uncertain", "reason": "brief loss"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = observe(
        &app,
        &session_a,
        execution_a,
        delivery_a1,
        json!({"observation_type": "exited", "exit": {"kind": "code", "code": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    sqlx::query("UPDATE execution_delivery SET state = 'retracted' WHERE delivery_id = $1")
        .bind(delivery_a1)
        .execute(&pool)
        .await
        .unwrap();
    let (_, _) = seed_delivery(&pool, runner_a, computer_a, "queued").await;
    let (_, poll) = poll_once(&app, &session_a, 0).await;
    assert_eq!(
        poll["deliveries"].as_array().unwrap().len(),
        1,
        "resolved uncertain leaves dispatch unaffected: {poll}"
    );

    // Runner B：uncertain 未解决 + 平台 retraction（显式放弃）→ 新投递
    // 可派发（语义 2；若被冻结则 runner 永无恢复路径）。
    let (execution_b, delivery_b1) = seed_delivery(&pool, runner_b, computer_b, "queued").await;
    let (_, poll) = poll_once(&app, &session_b, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1);
    let (status, body) = observe(
        &app,
        &session_b,
        execution_b,
        delivery_b1,
        json!({"observation_type": "uncertain", "reason": "supervisor lost stdout pipe"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    sqlx::query("UPDATE execution_delivery SET state = 'retracted' WHERE delivery_id = $1")
        .bind(delivery_b1)
        .execute(&pool)
        .await
        .unwrap();
    let (_, _) = seed_delivery(&pool, runner_b, computer_b, "queued").await;
    let (_, poll) = poll_once(&app, &session_b, 0).await;
    assert_eq!(
        poll["deliveries"].as_array().unwrap().len(),
        1,
        "platform retraction is an explicit abandonment; dispatch resumes: {poll}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn prompt_over_limit_is_not_claimable(pool: PgPool) {
    // R2-02（§12）：claim 时 prompt 尺寸复核（与平台入口 4 MiB 一致）。
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[43u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &session_id).await;
    report_resources(&app, &session_id).await;

    let execution_id = Uuid::new_v4();
    let delivery_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements) \
         VALUES ($1, 'accepted', 'text/plain', $2, 'codex', '{}'::jsonb)",
    )
    .bind(execution_id)
    .bind("x".repeat(4 * 1024 * 1024 + 1))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', $5, 'queued')",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .bind("x".repeat(4 * 1024 * 1024 + 1))
    .execute(&pool)
    .await
    .unwrap();

    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(
        poll["deliveries"].as_array().unwrap().len(),
        0,
        "over-limit prompt must not be claimable"
    );
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "queued");

    // 同一投递尺寸合规后即可领取（谓词只挡尺寸，不改数据）。
    sqlx::query("UPDATE execution_delivery SET prompt_body = 'ok' WHERE delivery_id = $1")
        .bind(delivery_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE execution SET prompt_body = 'ok' WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn long_poll_rejects_invalidated_session_midwait(pool: PgPool) {
    // R2-02：长轮询期间会话失效（过期/撤销/runner 撤销/轮换）必须立即
    // 终止并返回与入口同码的错误，绝不在失效后继续 claim。
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[44u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &session_id).await;
    report_resources(&app, &session_id).await;
    let session_uuid = Uuid::parse_str(&session_id).unwrap();

    // 场景设计：poll 先启动且仓中无投递（否则第一拍即 claim，没有 mid-wait
    // 窗口）；会话变异发生在等待循环内；投递在 poll 终止后落库，断言其
    // 保持 queued（失效路径绝无 claim）。
    async fn poll_and_invalidate(
        app: &axum::Router,
        session_id: &str,
        pool: &PgPool,
        runner_id: Uuid,
        computer_id: Uuid,
        mutate: impl std::future::Future<Output = ()>,
    ) -> (StatusCode, Value) {
        let poll_app = app.clone();
        let poll_session = session_id.to_owned();
        let task = tokio::spawn(async move { poll_once(&poll_app, &poll_session, 10_000).await });
        tokio::time::sleep(Duration::from_millis(400)).await;
        mutate.await;
        let result = task.await.unwrap();
        let (_, delivery_id) = seed_delivery(pool, runner_id, computer_id, "queued").await;
        let state: String =
            sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
                .bind(delivery_id)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(state, "queued", "invalidated long poll must never claim");
        // 终结占位投递，释放 C3 单机槽位给下一个失效场景。
        sqlx::query("UPDATE execution_delivery SET state = 'retracted' WHERE delivery_id = $1")
            .bind(delivery_id)
            .execute(pool)
            .await
            .unwrap();
        result
    }

    // 等待期间过期 → 410。
    let expire = async {
        sqlx::query(
            "UPDATE runner_data_session SET expires_at = now() - interval '1 second' \
             WHERE session_id = $1",
        )
        .bind(session_uuid)
        .execute(&pool)
        .await
        .unwrap();
    };
    let (status, body) =
        poll_and_invalidate(&app, &session_id, &pool, runner_id, computer_id, expire).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"]["code"], json!("SESSION_EXPIRED"));

    // 恢复后等待期间管理撤销 → 403。
    sqlx::query(
        "UPDATE runner_data_session SET expires_at = now() + interval '10 minutes' \
         WHERE session_id = $1",
    )
    .bind(session_uuid)
    .execute(&pool)
    .await
    .unwrap();
    let revoke_session = async {
        sqlx::query("UPDATE runner_data_session SET revoked_at = now() WHERE session_id = $1")
            .bind(session_uuid)
            .execute(&pool)
            .await
            .unwrap();
    };
    let (status, body) = poll_and_invalidate(
        &app,
        &session_id,
        &pool,
        runner_id,
        computer_id,
        revoke_session,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("SESSION_REVOKED"));
    sqlx::query("UPDATE runner_data_session SET revoked_at = NULL WHERE session_id = $1")
        .bind(session_uuid)
        .execute(&pool)
        .await
        .unwrap();

    // 恢复后等待期间 runner 注册撤销 → 403。
    let revoke_runner = async {
        sqlx::query("UPDATE runner SET status = 'revoked' WHERE runner_id = $1")
            .bind(runner_id)
            .execute(&pool)
            .await
            .unwrap();
    };
    let (status, body) = poll_and_invalidate(
        &app,
        &session_id,
        &pool,
        runner_id,
        computer_id,
        revoke_runner,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("SESSION_REVOKED"));
    sqlx::query("UPDATE runner SET status = 'active' WHERE runner_id = $1")
        .bind(runner_id)
        .execute(&pool)
        .await
        .unwrap();

    // 等待期间 key 轮换 → 403（superseded key version）。轮换不可逆，放最后。
    let poll_app = app.clone();
    let poll_session = session_id.clone();
    let task = tokio::spawn(async move { poll_once(&poll_app, &poll_session, 10_000).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let new_key = SigningKey::from_bytes(&[45u8; 32]);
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
    let (status, body) = task.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], json!("SESSION_REVOKED"));
    let (_, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "queued", "invalidated long polls must never claim");
}

#[sqlx::test(migrations = "../../migrations")]
async fn session_issuance_idempotency_matrix(pool: PgPool) {
    // R2-04（任务书 SEM-DATA-01）：签发单事务 + 幂等矩阵——
    // 同 request_id + 同 payload → 200 原会话；同 request_id + 异 payload
    // → 409 PAYLOAD_CONFLICT；session 行与审计行原子一致。
    let sem_key = service_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[46u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;

    let post_session = |computer_id: Uuid, request_id: Uuid| {
        let app = app.clone();
        let runner_key = runner_key.clone();
        async move {
            let (_, challenge) = post_json(
                &app,
                "/internal/runner/v1/auth/challenges",
                envelope(
                    "runner.auth.challenge",
                    json!({"computer_id": computer_id, "purpose": "data_session"}),
                ),
            )
            .await;
            let result: AuthChallengeResult = serde_json::from_value(challenge).unwrap();
            let transcript =
                sem_protocol::runner_identity::auth_signed_bytes(&result.envelope, AUTHORITY, None)
                    .unwrap();
            let payload = json!({
                "computer_id": computer_id,
                "challenge_id": result.envelope.challenge_id,
                "nonce": result.envelope.nonce,
                "signature": STANDARD.encode(runner_key.sign(&transcript).to_bytes()),
            });
            post_json(
                &app,
                "/internal/runner/v1/data/sessions",
                envelope_with(request_id, "runner.data.session", payload),
            )
            .await
        }
    };

    let request_id = Uuid::new_v4();
    let (status, body) = post_session(computer_id, request_id).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let session_a = body["session_id"].as_str().unwrap().to_owned();

    // 同 request_id + 同 payload 形态的重放（新挑战、新签名，同锚点）不允许：
    // payload_hash 含 challenge_id，异挑战即异 payload → 409 明确拒绝。
    let (status, body) = post_session(computer_id, request_id).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], json!("PAYLOAD_CONFLICT"));

    // 恰一条 session、恰一条签发审计（事务原子性）。
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runner_data_session WHERE request_id = $1")
            .bind(request_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(sessions, 1);
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event \
         WHERE action = 'data_session.issued' AND runner_id = $1",
    )
    .bind(runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 1);

    // 同 request_id 的已提交会话重放同一 body → 200 幂等回执（构造字节级
    // 相同 payload：重放第一次请求的完整信封需要原挑战已消费，这里直接
    // 复用已提交行的幂等预检查询语义——同 request_id + 同 payload_hash）。
    let (payload_hash,): (Vec<u8>,) =
        sqlx::query_as("SELECT payload_hash FROM runner_data_session WHERE request_id = $1")
            .bind(request_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let replayed: Option<(Uuid,)> = sqlx::query_as(
        "SELECT session_id FROM runner_data_session \
         WHERE request_id = $1 AND payload_hash = $2",
    )
    .bind(request_id)
    .bind(&payload_hash[..])
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(replayed.map(|(sid,)| sid.to_string()), Some(session_a));
}

#[sqlx::test(migrations = "../../migrations")]
async fn resource_report_field_validation_and_retention(pool: PgPool) {
    // R2-05（§9）：Field 语义校验（{"value": number} | {"unavailable": 非空}
    // 恰一键）+ keep-last-N 保留（V1 默认 N=1）。
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[47u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let report = |payload: Value| {
        let app = app.clone();
        let session_id = session_id.clone();
        async move {
            let headers = session_header(&session_id);
            post_json_with_headers(
                &app,
                "/internal/runner/v1/data/resource-reports",
                envelope("runner.data.resource_report", payload),
                &headers,
            )
            .await
        }
    };

    for (label, payload) in [
        ("cpu scalar", json!({"sampled_at": 1u64, "cpu": 4})),
        (
            "value not number",
            json!({"sampled_at": 1u64, "cpu": {"logical_cores": {"value": "eight"}}}),
        ),
        (
            "field extra key",
            json!({"sampled_at": 1u64, "cpu": {"x": {"value": 1, "unavailable": "r"}}}),
        ),
        (
            "field unknown key",
            json!({"sampled_at": 1u64, "cpu": {"x": {"why": 1}}}),
        ),
        (
            "empty unavailable",
            json!({"sampled_at": 1u64, "cpu": {"x": {"unavailable": "   "}}}),
        ),
        (
            "memory not object",
            json!({"sampled_at": 1u64, "memory": [1]}),
        ),
        (
            "disks not array",
            json!({"sampled_at": 1u64, "disks": {"path": "/"}}),
        ),
        (
            "disk missing path",
            json!({"sampled_at": 1u64, "disks": [{"total_bytes": {"value": 1}}]}),
        ),
        (
            "disk metric not field",
            json!({"sampled_at": 1u64, "disks": [{"path": "/", "total_bytes": 4}]}),
        ),
        (
            "runner_load not object",
            json!({"sampled_at": 1u64, "runner_load": "idle"}),
        ),
    ] {
        let (status, body) = report(payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert_eq!(body["error"]["code"], json!("PAYLOAD_INVALID"), "{label}");
    }
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runner_resource_report WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(total, 0, "rejected reports must not persist");

    // 正向：完整 Field 形态（含 unavailable 与 disks）。
    let (status, body) = report(json!({
        "sampled_at": 1_800_000_000u64,
        "cpu": {"logical_cores": {"value": 8}, "utilization_ratio": {"unavailable": "warming up"}},
        "memory": {"total_bytes": {"value": 34359738368i64}},
        "disks": [{"path": "/", "total_bytes": {"value": 1}, "available_bytes": {"unavailable": "perm"}}],
        "runner_load": {"executions_active": {"value": 0}, "executions_uncertain": {"value": 0}},
    }))
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let first_id = body["resource_report_id"].as_str().unwrap().to_owned();

    // 第二份入库后 keep-last=1：只剩最新一份。
    let (status, body) = report(json!({
        "sampled_at": 1_800_000_100u64,
        "cpu": {"logical_cores": {"value": 8}},
    }))
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let second_id = body["resource_report_id"].as_str().unwrap().to_owned();
    let remaining: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT resource_report_id FROM runner_resource_report WHERE runner_id = $1",
    )
    .bind(runner_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(remaining.len(), 1, "keep-last-1 retention");
    assert_eq!(remaining[0].0.to_string(), second_id);
    assert_ne!(first_id, second_id);
}

// ---------------------------------------------------------------------------
// R3-01/R3-02 并发正确性：确定性锁序 / 串行化验证（真 PostgreSQL）
// ---------------------------------------------------------------------------

/// 确定性锁屏障：等待某个后端事务被 `blocker_pid` 阻塞（以
/// pg_stat_activity/pg_blocking_pids 的真实数据库状态为同步点，
/// 不靠 sleep 猜测时序），返回被阻塞的 pid。
async fn wait_for_blocked_by(pool: &PgPool, blocker_pid: i32, timeout: Duration) -> i32 {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let blocked: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity \
             WHERE pid <> pg_backend_pid() AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1",
        )
        .bind(blocker_pid)
        .fetch_optional(pool)
        .await
        .expect("pg_stat_activity query");
        if let Some(pid) = blocked {
            return pid;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no backend became blocked by pid {blocker_pid} within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// R3-01：Claim/Release 行锁全局序（execution → execution_delivery）。
/// 确定性构造原死锁窗口：屏障事务 T1 先持有 execution 行锁
/// （request_release 事务的第一把锁），再放 claim 进入。断言：
/// 1. claim 事务停在 execution 行锁上（pg_blocking_pids 同步到 DB 状态）；
/// 2. 停泊点 claim 不持有 delivery 行锁——NOWAIT 探针立即成功（修复前的
///    delivery→execution 顺序中，delivery 行此刻已被 claim 持有，探针必报
///    55P03；本探针即运行时锁序判据）；
/// 3. T1 随后执行与 request_release 完全相同的语句序列并提交，双方均不
///    死锁（修复前的顺序里，该提交与停在 execution 行锁上的 claim 构成环，
///    一方必收 40P01 deadlock_detected）；
/// 4. 最终状态是「release 先赢、claim 被栅栏」的合法串行化结果。
#[sqlx::test(migrations = "../../migrations")]
async fn claim_parks_on_execution_lock_without_holding_delivery_lock(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[61u8; 32]);
    let (computer_id, runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    heartbeat(&app, &session_id).await;
    report_resources(&app, &session_id).await;
    let (execution_id, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;

    // T1：持有 execution 行锁（release 事务的首锁），停在交付写之前。
    let mut t1 = pool.begin().await.unwrap();
    let barrier_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *t1)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM execution WHERE execution_id = $1 FOR UPDATE")
        .bind(execution_id)
        .execute(&mut *t1)
        .await
        .unwrap();

    // 并发 claim：应停泊在 execution 行锁上。
    let claim_task = tokio::spawn({
        let app = app.clone();
        let session_id = session_id.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(30), poll_once(&app, &session_id, 0)).await
        }
    });

    // 确定性屏障：claim 已被 T1 阻塞（即停泊于 execution 行锁）。
    wait_for_blocked_by(&pool, barrier_pid, Duration::from_secs(10)).await;

    // 锁序探针：delivery 行 NOWAIT 必须立即可锁 ⇒ claim 在等 execution 行锁
    // 时不持有任何 delivery 行锁（55P03 即旧 delivery→execution 顺序）。
    let probe =
        sqlx::query("SELECT 1 FROM execution_delivery WHERE delivery_id = $1 FOR UPDATE NOWAIT")
            .bind(delivery_id)
            .fetch_optional(&pool)
            .await;
    assert!(
        probe.is_ok(),
        "claim parked on the execution lock must not hold the delivery row lock (55P03 = old inverted order)"
    );

    // T1 执行与 request_release 相同的语句序列（unbound release 路径）并提交。
    let release_row_id = Uuid::new_v4();
    sqlx::query(
        "UPDATE execution_delivery SET state = 'retracted' \
         WHERE execution_id = $1 AND release_requested_at IS NULL AND state = 'queued'",
    )
    .bind(execution_id)
    .execute(&mut *t1)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution_delivery SET state = 'retracted', release_requested_at = now() \
         WHERE execution_id = $1 AND release_requested_at IS NULL \
         AND state IN ('delivered', 'receipt_accepted')",
    )
    .bind(execution_id)
    .execute(&mut *t1)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO release_log (release_id, execution_id, disposition) \
         VALUES ($1, $2, 'unbound_release_fenced')",
    )
    .bind(release_row_id)
    .bind(execution_id)
    .execute(&mut *t1)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE execution SET release_id = $1, infrastructure_state = 'released_unbound', \
         observed_at = now(), version = version + 1 WHERE execution_id = $2",
    )
    .bind(release_row_id)
    .bind(execution_id)
    .execute(&mut *t1)
    .await
    .unwrap();
    t1.commit()
        .await
        .expect("release-side barrier commit must not deadlock");

    // claim 正常完成（无 40P01/500）：release 先赢，claim 被栅栏，空结果。
    let (status, poll) = claim_task
        .await
        .unwrap()
        .expect("claim completes within timeout");
    assert_eq!(status, StatusCode::OK, "{poll}");
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 0, "{poll}");
    assert_eq!(poll["releases"].as_array().unwrap().len(), 0, "{poll}");

    // 最终状态 = 合法串行化结果：投递终结为 retracted，execution 释放且未绑定。
    let delivery_state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(delivery_state, "retracted");
    let (infra_state, binding_epoch): (String, Option<i64>) = sqlx::query_as(
        "SELECT infrastructure_state, binding_epoch FROM execution WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    // DEV-TASK-162：unbound fenced release 终态词为 released_unbound。
    assert_eq!(infra_state, "released_unbound");
    assert_eq!(binding_epoch, None, "lost claim must not leave a binding");
    let release_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM release_log WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(release_rows, 1);
}

/// R3-02 测试 A：同一 Runner 并发上报（keep-last-1，V1 默认 retention）。
/// 每个上报事务在 INSERT 之前取 Runner 行锁并持有到 prune + COMMIT：并发
/// 事务在锁上串行化，任一事务 prune 时都能看到此前全部已提交历史。最终
/// 保留行数确定为 1，且无孤儿或部分提交。（修复前的顺序下，并发事务可能
/// 互相看不到对方的 INSERT，合计保留 > N 行——本测试即该竞态的回归护栏。）
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_resource_reports_keep_last_n(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key = SigningKey::from_bytes(&[62u8; 32]);
    let (computer_id, _runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;

    // 8 个并发上报，payload 以 logical_cores 取值区分（0..8）。
    let mut handles = Vec::new();
    for i in 0..8u32 {
        handles.push(tokio::spawn({
            let app = app.clone();
            let session_id = session_id.clone();
            async move {
                let headers = session_header(&session_id);
                let payload = json!({
                    "sampled_at": 1_800_000_000u64 + i as u64,
                    "cpu": {"logical_cores": {"value": i}},
                });
                tokio::time::timeout(
                    Duration::from_secs(30),
                    post_json_with_headers(
                        &app,
                        "/internal/runner/v1/data/resource-reports",
                        envelope("runner.data.resource_report", payload),
                        &headers,
                    ),
                )
                .await
                .expect("report completes within timeout")
            }
        }));
    }
    for handle in handles {
        let (status, body) = handle.await.expect("join");
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    // 全部事务提交后：恰好保留 1 行（串行化下的最后一个 prune 收敛到 N）。
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM runner_resource_report")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "keep-last-1 under concurrent same-runner reports");
    // 无孤儿/部分提交：唯一保留行的 payload 必属已提交集合。
    let (payload,): (Value,) = sqlx::query_as("SELECT payload FROM runner_resource_report")
        .fetch_one(&pool)
        .await
        .unwrap();
    let cores = payload["cpu"]["logical_cores"]["value"]
        .as_i64()
        .expect("payload shape");
    assert!(
        (0..8).contains(&cores),
        "survivor must be one of the submitted reports, got {payload}"
    );
}

/// R3-02 测试 B：不同 Runner 相互隔离、不被全局锁串行化。屏障事务 T_A
/// 持有 Runner A 的行锁（其上报停泊在该行锁上），此时 Runner B 的上报
/// 独立完成——若存在全局串行化锁，B 必然被 A 的未决事务阻塞，本断言即
/// 无全局串行化的运行时证明；屏障提交后 A 的上报完成，两侧各自按
/// keep-last-1 保留自己的最新报告（状态互不影响）。
#[sqlx::test(migrations = "../../migrations")]
async fn resource_reports_are_isolated_across_runners(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let runner_key_a = SigningKey::from_bytes(&[71u8; 32]);
    let runner_key_b = SigningKey::from_bytes(&[72u8; 32]);
    let (computer_a, runner_a) = enroll(&app, &pool, &ports, &runner_key_a).await;
    let (computer_b, runner_b) = enroll(&app, &pool, &ports, &runner_key_b).await;
    let session_a = open_session(&app, &sem_public, &runner_key_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_key_b, computer_b).await;

    // 双方各有一份基线报告。
    let (status, body) = report_resources_payload(&app, &session_a, 1, 1_800_000_000).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = report_resources_payload(&app, &session_b, 2, 1_800_000_000).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // T_A：持有 Runner A 的行锁，使 A 的下一份上报停泊其上。
    let mut t_a = pool.begin().await.unwrap();
    let barrier_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *t_a)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM runner WHERE runner_id = $1 FOR UPDATE")
        .bind(runner_a)
        .execute(&mut *t_a)
        .await
        .unwrap();

    let task_a = tokio::spawn({
        let app = app.clone();
        let session_a = session_a.clone();
        async move {
            tokio::time::timeout(
                Duration::from_secs(30),
                report_resources_payload(&app, &session_a, 11, 1_800_000_200),
            )
            .await
            .expect("report A completes within timeout")
        }
    });
    // 确定性屏障：A 的上报事务已停在 Runner A 行锁上。
    wait_for_blocked_by(&pool, barrier_pid, Duration::from_secs(10)).await;

    // B 的上报在 A 停泊期间独立完成：无全局串行化锁。
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(10),
        report_resources_payload(&app, &session_b, 22, 1_800_000_300),
    )
    .await
    .expect("report B must not be serialized behind A's parked transaction");
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // 屏障放行，A 的上报完成。
    t_a.commit().await.unwrap();
    let (status, body) = task_a.await.expect("join");
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // 各自保留自己的最新一份，互不影响。
    let a_sampled: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT sampled_at FROM runner_resource_report WHERE runner_id = $1")
            .bind(runner_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    let b_sampled: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT sampled_at FROM runner_resource_report WHERE runner_id = $1")
            .bind(runner_b)
            .fetch_one(&pool)
            .await
            .unwrap();
    let epoch = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    assert_eq!(a_sampled, epoch + chrono::Duration::seconds(200));
    assert_eq!(b_sampled, epoch + chrono::Duration::seconds(300));
}

/// 带 marker 的资源上报（sampled_at 作为可读标记；cpu.logical_cores 区分 Runner）。
async fn report_resources_payload(
    app: &axum::Router,
    session_id: &str,
    cores: i64,
    sampled_at: u64,
) -> (StatusCode, Value) {
    let headers = session_header(session_id);
    post_json_with_headers(
        app,
        "/internal/runner/v1/data/resource-reports",
        envelope(
            "runner.data.resource_report",
            json!({
                "sampled_at": sampled_at,
                "cpu": {"logical_cores": {"value": cores}},
            }),
        ),
        &headers,
    )
    .await
}

// ---------------------------------------------------------------------------
// DEV-TASK-154 WP-B — 执行路径 setup_ticket（D27-10：claim 绑定即签发，
// 绑定维度 (runner, execution)；兑换复用既有 setup-tickets/redeem）
// ---------------------------------------------------------------------------

use sem_infrastructure::identity::credential_vault::CredentialVault;

fn vault() -> Arc<CredentialVault> {
    let mut key = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut key);
    Arc::new(CredentialVault::from_key_bytes(&key).expect("vault key"))
}

/// 带 vault 的路由装配（凭据面启用：claim 票签发 + redeem 可用）。
fn runner_router_with_vault(
    pool: PgPool,
    service_key: Arc<ServiceIdentityKey>,
    vault: Arc<CredentialVault>,
) -> axum::Router {
    let state = RunnerChannelState {
        mode: ChannelMode::InternalHttp,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".into()),
        authority: Some(CanonicalAuthority::parse("sem.internal:8080").unwrap()),
        ports: Arc::new(test_ports(service_key)),
        pool,
        dispatch: Default::default(),
        install: sem_infrastructure::identity::InstallChannelConfig {
            vault: Some(vault),
            stale_timeout_seconds: 3600,
        },
    };
    sem_infrastructure::identity::router(Arc::new(state))
}

/// 落库带 bootstrap + vault 加密凭据的 execution + queued 投递。
/// 返回 (execution_id, delivery_id)。
async fn seed_bootstrap_delivery(
    pool: &PgPool,
    vault: &CredentialVault,
    runner_id: Uuid,
    computer_id: Uuid,
    harness_profile: &str,
) -> (Uuid, Uuid) {
    let execution_id = Uuid::new_v4();
    let delivery_id = Uuid::new_v4();
    let credential_value = format!("cpk-device-lease-{execution_id}");
    let blob = vault.encrypt(&credential_value).expect("encrypt");
    let fingerprint =
        sem_infrastructure::identity::credential_vault::credential_fingerprint(&credential_value);
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements, \
         bootstrap_instruction_profile, bootstrap_launch_metadata, bootstrap_mcp_registration, \
         credential_blob, credential_key_id, credential_fingerprint) \
         VALUES ($1, 'accepted', 'text/plain', 'prompt', $2, '{}'::jsonb, \
         'opencode-cli-bootstrap-v1', '{}'::jsonb, $3::jsonb, $4, 'platform-key-1', $5)",
    )
    .bind(execution_id)
    .bind(harness_profile)
    .bind(
        json!({
            "server_name": "idevance",
            "url": "http://10.1.1.20:18090/mcp",
            "header_name": "Authorization",
            "transport": "http",
        })
        .to_string(),
    )
    .bind(blob)
    .bind(&fingerprint)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 1, $5, 'text/plain', 'prompt', 'queued')",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .bind(harness_profile)
    .execute(pool)
    .await
    .unwrap();
    (execution_id, delivery_id)
}

async fn redeem_ticket(app: &axum::Router, ticket: &str) -> (StatusCode, Value) {
    post_json(
        app,
        "/internal/harness/v1/setup-tickets/redeem",
        envelope("runner.harness.setup_redeem", json!({ "ticket": ticket })),
    )
    .await
}

/// 完整就绪 runner：注册 + 会话 + 心跳 + 资源报告。
/// 返回 (computer_id, runner_id, session_id)。
async fn ready_runner(
    app: &axum::Router,
    pool: &PgPool,
    ports: &IdentityPorts,
    sem_public: &VerifyingKey,
    key_byte: u8,
) -> (Uuid, Uuid, String) {
    let runner_key = SigningKey::from_bytes(&[key_byte; 32]);
    let (computer_id, runner_id) = enroll(app, pool, ports, &runner_key).await;
    let session_id = open_session(app, sem_public, &runner_key, computer_id).await;
    heartbeat(app, &session_id).await;
    report_resources(app, &session_id).await;
    (computer_id, runner_id, session_id)
}

#[sqlx::test(migrations = "../../migrations")]
async fn claim_of_bootstrap_execution_issues_one_time_ticket(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = vault();
    let app = runner_router_with_vault(pool.clone(), sem_key.clone(), vault.clone());
    let ports = test_ports(sem_key);
    let (computer_id, runner_id, session_id) =
        ready_runner(&app, &pool, &ports, &sem_public, 21).await;

    let (execution_id, _delivery_id) =
        seed_bootstrap_delivery(&pool, &vault, runner_id, computer_id, "opencode").await;

    // claim：派发载荷附带一次性票 + 模板选择器。
    let (status, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK, "poll: {poll}");
    let delivery = &poll["deliveries"][0];
    assert_eq!(delivery["execution_id"], json!(execution_id.to_string()));
    assert_eq!(
        delivery["instruction_profile"],
        json!("opencode-cli-bootstrap-v1")
    );
    let ticket = delivery["setup_ticket"]["ticket"]
        .as_str()
        .expect("setup_ticket.ticket present")
        .to_owned();
    let ticket_id = delivery["setup_ticket"]["ticket_id"]
        .as_str()
        .expect("ticket_id")
        .to_owned();
    assert!(!ticket.is_empty() && ticket.len() <= 512);
    assert!(delivery["setup_ticket"]["ticket_id"].is_string());
    assert!(delivery["setup_ticket"]["expires_at"].is_string());

    // 落库绑定维度核对：(runner, execution) + execution 的 profile；
    // command_id 为 NULL（执行路径票）。
    let row = sqlx::query_as::<_, (Uuid, Uuid, String, Option<Uuid>)>(
        "SELECT runner_id, execution_id, harness_profile, command_id \
         FROM runner_setup_ticket WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.0, runner_id);
    assert_eq!(row.1, execution_id);
    assert_eq!(row.2, "opencode");
    assert_eq!(row.3, None);

    // redeem 200：凭据值回带（明文仅存在于响应体）+ MCP 注册 echo。
    let (status, body) = redeem_ticket(&app, &ticket).await;
    assert_eq!(status, StatusCode::OK, "first redeem: {body}");
    assert_eq!(body["server_name"], "idevance");
    assert_eq!(body["url"], "http://10.1.1.20:18090/mcp");
    assert_eq!(body["header_name"], "Authorization");
    assert_eq!(body["credential"]["kind"], "cpk_api_key");
    assert_eq!(
        body["credential"]["value"],
        json!(format!("cpk-device-lease-{execution_id}"))
    );
    assert_eq!(body["credential"]["key_id"], "platform-key-1");

    // 第二次兑换 → 404（兑换即吊销，一次性）。
    let (status, body) = redeem_ticket(&app, &ticket).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "second redeem: {body}");
    assert_eq!(body["error"]["code"], "TICKET_UNKNOWN");

    // TB-013：审计只记指纹，票值/凭据值零明文（mint + redeem 两条审计）。
    let audits: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, detail::text FROM runner_install_audit \
         WHERE action IN ('ticket.minted', 'ticket.redeemed') \
         AND detail->>'ticket_id' = $1 ORDER BY action",
    )
    .bind(&ticket_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(audits.len(), 2, "mint + redeemed audited: {audits:?}");
    for (action, detail) in &audits {
        assert!(detail.contains("ticket_fingerprint"), "{action}: {detail}");
        assert!(
            !detail.contains(&ticket),
            "{action}: ticket value must never be audited"
        );
        assert!(
            !detail.contains(&format!("cpk-device-lease-{execution_id}")),
            "{action}: credential plaintext must never be audited"
        );
    }
    // 库内凭据列确为密文（无明文）。
    let stored_blob: Vec<u8> = sqlx::query_scalar(
        "SELECT t.credential_blob FROM runner_setup_ticket t \
         WHERE t.execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&stored_blob)
        .find(&format!("cpk-device-lease-{execution_id}"))
        .is_none());
}

#[sqlx::test(migrations = "../../migrations")]
async fn wrong_runner_cannot_claim_or_receive_bootstrap_ticket(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = vault();
    let app = runner_router_with_vault(pool.clone(), sem_key.clone(), vault.clone());
    let ports = test_ports(sem_key);
    let (computer_a, runner_a, session_a) =
        ready_runner(&app, &pool, &ports, &sem_public, 31).await;
    let (_computer_b, _runner_b, session_b) =
        ready_runner(&app, &pool, &ports, &sem_public, 32).await;

    // 投递定向绑定 runner A。
    let (execution_id, _) =
        seed_bootstrap_delivery(&pool, &vault, runner_a, computer_a, "opencode").await;

    // runner B poll → 无投递（绑定隔离）。
    let (status, poll_b) = poll_once(&app, &session_b, 0).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(poll_b["deliveries"].as_array().unwrap().len(), 0);

    // runner A poll → 恰一次投递 + 票；票行绑定 runner A。
    let (status, poll_a) = poll_once(&app, &session_a, 0).await;
    assert_eq!(status, StatusCode::OK, "poll A: {poll_a}");
    assert!(poll_a["deliveries"][0]["setup_ticket"]["ticket"].is_string());
    let bound_runner: Uuid =
        sqlx::query_scalar("SELECT runner_id FROM runner_setup_ticket WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bound_runner, runner_a);
}

#[sqlx::test(migrations = "../../migrations")]
async fn duplicate_claim_does_not_reissue_ticket(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = vault();
    let app = runner_router_with_vault(pool.clone(), sem_key.clone(), vault.clone());
    let ports = test_ports(sem_key);
    let (computer_id, runner_id, session_id) =
        ready_runner(&app, &pool, &ports, &sem_public, 41).await;

    seed_bootstrap_delivery(&pool, &vault, runner_id, computer_id, "opencode").await;

    let (status, first) = poll_once(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    let ticket_first = first["deliveries"][0]["setup_ticket"]["ticket"]
        .as_str()
        .expect("ticket on first claim")
        .to_owned();

    // 重复 claim：投递已 delivered → 无第二次派发、无第二张票。
    let (status, second) = poll_once(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["deliveries"].as_array().unwrap().len(), 0);
    let ticket_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM runner_setup_ticket WHERE execution_id = \
         (SELECT execution_id FROM execution_delivery WHERE delivery_id = \
          (SELECT delivery_id FROM execution_delivery WHERE runner_id = $1 LIMIT 1))",
    )
    .bind(runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ticket_count, 1);
    let _ = ticket_first;
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_claim_without_vault_fail_closed_503_and_delivery_stays_queued(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = vault();
    // 无 vault 路由（install: Default）。
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let (computer_id, runner_id, session_id) =
        ready_runner(&app, &pool, &ports, &sem_public, 51).await;

    let (_execution_id, delivery_id) =
        seed_bootstrap_delivery(&pool, &vault, runner_id, computer_id, "opencode").await;

    // poll → 503 fail-closed（绝不发无票 bootstrap 派发）。
    let (status, body) = poll_once(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "poll: {body}");
    assert_eq!(body["error"]["code"], "EXECUTION_TICKET_MINT_FAILED");

    // 投递保持 queued（不迁移状态；vault 配置后可恢复派发）。
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(state, "queued");
    // 无票签发。
    let tickets: i64 = sqlx::query_scalar("SELECT count(*) FROM runner_setup_ticket")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tickets, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn legacy_delivery_claims_without_ticket_surface(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = vault();
    let app = runner_router_with_vault(pool.clone(), sem_key.clone(), vault.clone());
    let ports = test_ports(sem_key);
    let (computer_id, runner_id, session_id) =
        ready_runner(&app, &pool, &ports, &sem_public, 61).await;

    // legacy 投递（无 bootstrap 列）。
    let (execution_id, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;

    let (status, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK, "poll: {poll}");
    let delivery = &poll["deliveries"][0];
    assert_eq!(delivery["execution_id"], json!(execution_id.to_string()));
    // additive 不变量：legacy 派发载荷零新增字段（wire 形状与改前逐字节同）。
    assert!(delivery.get("setup_ticket").is_none());
    assert!(delivery.get("instruction_profile").is_none());
    // 无票行（legacy 执行不签发）。
    let tickets: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runner_setup_ticket WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tickets, 0);
    let _ = delivery_id;
}

// ---------------------------------------------------------------------------
// 生命周期状态映射（DEV-TASK-162）：execution.infrastructure_state 随交付/
// 执行生命周期推进；release 受理端到端；单调守卫（迟到事件不回退）。
// ---------------------------------------------------------------------------

/// D-04 vectors 的 deterministic 测试 seed（与 tests/execution_api.rs 同源
/// 常量；仅测试）。
const PLATFORM_TEST_SEED_B64: &str = "n4Ni-Hh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSk";
const PLATFORM_TEST_SEED_PUB_B64: &str = "bQnCOHoAPXfpR3g8OAtJH5pz8rDnwtsiYb9xfd8DZK0=";

/// 平台面签名客户端（与 tests/execution_api.rs 的 spawn_server/client 同构）。
async fn platform_release_client(pool: PgPool) -> idevance_sem_sdk::SemClient {
    use idevance_sem_sdk::{
        Ed25519RequestSigner, Ed25519ResponseVerifier, SemClient, SemClientConfig, StaticPeerKeys,
        TransportSecurity,
    };
    let state = sem_infrastructure::state::SemState::with_keys(
        pool,
        PLATFORM_TEST_SEED_PUB_B64,
        PLATFORM_TEST_SEED_B64,
        "sem-key-v1",
    )
    .expect("server signature material");
    let app = axum::Router::new().merge(sem_infrastructure::execution_api::router(Arc::new(state)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    let mut peer_keys = StaticPeerKeys::new();
    peer_keys
        .insert_base64("sem-key-v1", PLATFORM_TEST_SEED_PUB_B64)
        .expect("peer key");
    let config = SemClientConfig {
        base_url: url::Url::parse(&format!("http://{addr}")).expect("base url"),
        transport_security: TransportSecurity::InternalHttpAllowed,
        request_signer: Arc::new(
            Ed25519RequestSigner::new(PLATFORM_TEST_SEED_B64, "ai-pm-key-v1").expect("signer"),
        ),
        response_verifier: Arc::new(Ed25519ResponseVerifier::new(Arc::new(peer_keys))),
        request_timeout: Duration::from_secs(30),
        max_response_bytes: 2 * 1024 * 1024,
    };
    SemClient::new(config).expect("client")
}

async fn execution_state(pool: &PgPool, execution_id: Uuid) -> String {
    sqlx::query_scalar("SELECT infrastructure_state FROM execution WHERE execution_id = $1")
        .bind(execution_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn observe(
    app: &axum::Router,
    session_id: &str,
    delivery_id: Uuid,
    execution_id: Uuid,
    extra: Value,
) -> (StatusCode, Value) {
    let mut payload = json!({
        "observation_id": Uuid::new_v4(),
        "delivery_id": delivery_id,
        "execution_id": execution_id,
        "binding_epoch": 1,
        "observed_at": 1_800_000_000u64,
    });
    for (key, value) in extra.as_object().unwrap() {
        payload[key.as_str()] = value.clone();
    }
    post_json_with_headers(
        app,
        "/internal/runner/v1/data/executions/observations",
        envelope("runner.data.execution_observation", payload),
        &session_header(session_id),
    )
    .await
}

/// 全链 + 平台 release 受理：claim → bound、receipt → starting、started →
/// running、exited → exited、bound release（真签名端点）→ released，且
/// released 与 delivery 终态化（retracted + release_requested_at）同事务；
/// release 后迟到 observation 被终态投递门禁拒绝，快照全词表可读。
#[sqlx::test(migrations = "../../migrations")]
async fn lifecycle_state_advances_through_platform_release(pool: PgPool) {
    use idevance_sem_protocol::{
        Acceptance, BoundReleaseRequest, ExecutionReleaseRequest, ExpectedBindingBound,
        InfrastructureState, ReleaseDisposition, StopPolicy, StopPolicyMode,
    };
    use idevance_sem_sdk::{ExecutionRead, GetExecutionRequest, ReleaseExecutionRequest};

    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let platform = platform_release_client(pool.clone()).await;
    let (computer_id, runner_id, session_id) =
        ready_runner(&app, &pool, &ports, &sem_public, 71).await;

    let (execution_id, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;

    // claim：accepted → bound。
    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1, "{poll}");
    assert_eq!(execution_state(&pool, execution_id).await, "bound");

    // receipt：bound → starting。
    let (status, receipt) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        envelope(
            "runner.data.execution_receipt",
            json!({"delivery_id": delivery_id}),
        ),
        &session_header(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "receipt: {receipt}");
    assert_eq!(receipt["receipt"], json!("accepted"));
    assert_eq!(execution_state(&pool, execution_id).await, "starting");

    // started：starting → running；快照词表全链可读（wire 契约）。
    let (status, body) = observe(
        &app,
        &session_id,
        delivery_id,
        execution_id,
        json!({"observation_type": "started", "process_identity": {"pid": 9, "start_ticks": 3u64}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(execution_state(&pool, execution_id).await, "running");
    let read = platform
        .get_execution(GetExecutionRequest {
            execution_id,
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            condition: None,
        })
        .await
        .expect("snapshot while running");
    let infrastructure_state = match read {
        ExecutionRead::Modified { snapshot, .. } => snapshot.infrastructure_state,
        ExecutionRead::NotModified { .. } => panic!("condition-less read must be Modified"),
    };
    assert_eq!(infrastructure_state, InfrastructureState::Running);

    // exited：running → exited（终态）。
    let (status, body) = observe(
        &app,
        &session_id,
        delivery_id,
        execution_id,
        json!({"observation_type": "exited", "exit": {"kind": "code", "code": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(execution_state(&pool, execution_id).await, "exited");

    // 平台 bound release（对齐 epoch 1）：released 与 delivery 终态化同事务。
    let release = platform
        .request_release(ReleaseExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Bound(BoundReleaseRequest {
                execution_id,
                release_id: Uuid::new_v4(),
                expected_binding: ExpectedBindingBound::Bound { binding_epoch: 1 },
                stop_policy: StopPolicy {
                    mode: StopPolicyMode::GracefulThenForce,
                    grace_period_seconds: 5,
                },
            }),
        })
        .await
        .expect("bound release accepted");
    assert_eq!(release.acceptance, Acceptance::Accepted);
    assert_eq!(
        release.release_disposition,
        ReleaseDisposition::BoundReleaseAccepted
    );
    assert_eq!(execution_state(&pool, execution_id).await, "released");
    let (delivery_state, release_requested_at): (String, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT state, release_requested_at FROM execution_delivery WHERE delivery_id = $1",
        )
        .bind(delivery_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(delivery_state, "retracted");
    assert!(
        release_requested_at.is_some(),
        "released must land in the same transaction as delivery terminalization"
    );

    // 快照：released（ai-pm classify → MarkFailed(sem_released_externally)）。
    let read = platform
        .get_execution(GetExecutionRequest {
            execution_id,
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            condition: None,
        })
        .await
        .expect("snapshot after release");
    let infrastructure_state = match read {
        ExecutionRead::Modified { snapshot, .. } => snapshot.infrastructure_state,
        ExecutionRead::NotModified { .. } => panic!("condition-less read must be Modified"),
    };
    assert_eq!(infrastructure_state, InfrastructureState::Released);

    // release 后迟到 observation：终态投递门禁拒绝，状态不回退。
    let (status, body) = observe(
        &app,
        &session_id,
        delivery_id,
        execution_id,
        json!({"observation_type": "exited", "exit": {"kind": "code", "code": 1}}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "DELIVERY_ALREADY_TERMINAL");
    assert_eq!(execution_state(&pool, execution_id).await, "released");

    // 重复 release → duplicate echo；状态幂等不动。
    let retry = platform
        .request_release(ReleaseExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Bound(BoundReleaseRequest {
                execution_id,
                release_id: Uuid::new_v4(),
                expected_binding: ExpectedBindingBound::Bound { binding_epoch: 1 },
                stop_policy: StopPolicy {
                    mode: StopPolicyMode::GracefulThenForce,
                    grace_period_seconds: 5,
                },
            }),
        })
        .await
        .expect("duplicate release echo");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);
    assert_eq!(retry.release_id, release.release_id);
    assert_eq!(execution_state(&pool, execution_id).await, "released");
}

/// 单调守卫：started 先于 receipt 到达（running）时，迟到回执不回退；
/// exited 之后迟到 started / uncertain 不回退；uncertain 从不推进状态。
#[sqlx::test(migrations = "../../migrations")]
async fn lifecycle_state_is_monotonic_on_late_events(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router(pool.clone(), sem_key.clone());
    let ports = test_ports(sem_key);
    let (computer_id, runner_id, session_id) =
        ready_runner(&app, &pool, &ports, &sem_public, 72).await;

    let (execution_id, delivery_id) = seed_delivery(&pool, runner_id, computer_id, "queued").await;

    // claim → bound。
    let (_, poll) = poll_once(&app, &session_id, 0).await;
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1, "{poll}");
    assert_eq!(execution_state(&pool, execution_id).await, "bound");

    // started 先到（跳过 receipt）：bound → running。
    let (status, body) = observe(
        &app,
        &session_id,
        delivery_id,
        execution_id,
        json!({"observation_type": "started", "process_identity": {"pid": 4, "start_ticks": 1u64}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(execution_state(&pool, execution_id).await, "running");

    // 迟到 receipt：delivery 账面正常推进（delivered → receipt_accepted），
    // execution 投影被秩守卫拒绝回退（starting < running）。
    let (status, receipt) = post_json_with_headers(
        &app,
        "/internal/runner/v1/data/executions/receipts",
        envelope(
            "runner.data.execution_receipt",
            json!({"delivery_id": delivery_id}),
        ),
        &session_header(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "receipt: {receipt}");
    assert_eq!(receipt["receipt"], json!("accepted"));
    let delivery_state: String =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(delivery_state, "receipt_accepted");
    assert_eq!(execution_state(&pool, execution_id).await, "running");

    // exited → exited（终态）。
    let (status, body) = observe(
        &app,
        &session_id,
        delivery_id,
        execution_id,
        json!({"observation_type": "exited", "exit": {"kind": "code", "code": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(execution_state(&pool, execution_id).await, "exited");

    // 迟到 started（新 observation_id，追加式台账照常收账）：状态不回退。
    let (status, body) = observe(
        &app,
        &session_id,
        delivery_id,
        execution_id,
        json!({"observation_type": "started", "process_identity": {"pid": 4, "start_ticks": 1u64}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(execution_state(&pool, execution_id).await, "exited");

    // uncertain：非退出事实，从不推进状态。
    let (status, body) = observe(
        &app,
        &session_id,
        delivery_id,
        execution_id,
        json!({"observation_type": "uncertain", "reason": "supervisor lost stdout pipe"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(execution_state(&pool, execution_id).await, "exited");
}

/// 0018 词表与秩契约：CHECK 封闭词表；秩函数全序；守卫拒绝回退。
#[sqlx::test(migrations = "../../migrations")]
async fn lifecycle_vocabulary_and_rank_contract(pool: PgPool) {
    // 词表封闭：未知状态违反 0018 CHECK。
    let err = sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements) \
         VALUES ($1, 'definitely_not_a_state', 'text/plain', 'p', 'codex', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await;
    assert!(err.is_err(), "unknown lifecycle state must violate CHECK");

    // 秩全序（守卫排序唯一权威；release 终态三态同秩）。
    let ranks: Vec<(String, i32)> = sqlx::query_as(
        "SELECT s::text, sem_execution_state_rank(s) FROM (VALUES \
         ('accepted'::text),('bound'),('starting'),('running'),('exited'),\
         ('release_requested'),('released'),('released_unbound')) AS v(s)",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let rank_of = |name: &str| {
        ranks
            .iter()
            .find(|(s, _)| s == name)
            .map(|(_, r)| *r)
            .unwrap_or_else(|| panic!("rank missing for {name}"))
    };
    assert_eq!(rank_of("accepted"), 0);
    assert!(rank_of("accepted") < rank_of("bound"));
    assert!(rank_of("bound") < rank_of("starting"));
    assert!(rank_of("starting") < rank_of("running"));
    assert!(rank_of("running") < rank_of("exited"));
    assert!(rank_of("exited") < rank_of("released"));
    assert_eq!(rank_of("released"), rank_of("released_unbound"));
    assert_eq!(rank_of("released"), rank_of("release_requested"));

    // 秩守卫：exited 行不被低秩状态回退（SQL 级守卫语义锚定）。
    let execution_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements) \
         VALUES ($1, 'exited', 'text/plain', 'p', 'codex', '{}'::jsonb)",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    let regressed = sqlx::query(
        "UPDATE execution SET infrastructure_state = 'running' \
         WHERE execution_id = $1 \
           AND sem_execution_state_rank(infrastructure_state) \
             < sem_execution_state_rank('running')",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        regressed.rows_affected(),
        0,
        "guard must refuse exited → running regression"
    );
}
