//! Phase-E 真实 socket 数据通道证据（Phase 2 门禁收口）。
//!
//! runner 通道与 platform 通道各自监听 **真实 TCP 回环 socket**
//! （`axum::serve`），由独立 HTTP 客户端驱动六端点全流程；与
//! `runner_data_channel.rs` 的 tower oneshot（进程内调用）相区别。
//! 签名面、门禁、事务与现有集成测试一致。
//!
//! 与 live 的分界如实声明：这是**单主机**双 socket 证据；跨设备
//! （Linux 真机 / Windows 真机）联调另行记录于验收报告。

use std::sync::Arc;

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use idevance_sem_protocol::ExecutionReleaseRequest;
use idevance_sem_sdk::ReleaseExecutionRequest;
use idevance_sem_sdk::{
    Ed25519RequestSigner, Ed25519ResponseVerifier, SemClient, SemClientConfig, StaticPeerKeys,
    SubmitExecutionRequest, TransportSecurity,
};
use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::execution_api;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
    Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
use sem_infrastructure::state::SemState;
use sem_protocol::runner_identity::AuthChallengeResult;

/// D-04 vectors 的 deterministic 测试 seed（仅测试）。
const TEST_SEED_B64: &str = "n4Ni-Hh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSk";
const TEST_SEED_PUB_B64: &str = "bQnCOHoAPXfpR3g8OAtJH5pz8rDnwtsiYb9xfd8DZK0=";
const AUTHORITY: &str = "127.0.0.1";

async fn spawn_servers(pool: PgPool, service_key: Arc<ServiceIdentityKey>) -> (String, String) {
    // Platform 通道：真实 TCP。
    let state = SemState::with_keys(pool.clone(), TEST_SEED_PUB_B64, TEST_SEED_B64, "sem-key-v1")
        .expect("server signature material");
    let platform_app = axum::Router::new().merge(execution_api::router(Arc::new(state)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, platform_app).await });

    // Runner 通道：同一 gate/门禁形态，**独立**真实 TCP 监听。
    let runner_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let runner_addr = runner_listener.local_addr().expect("addr");
    let authority = format!("{AUTHORITY}:{}", runner_addr.port());
    let ports = IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(service_key)),
    };
    let runner_state = RunnerChannelState {
        mode: ChannelMode::InternalHttp,
        trusted_ingress_token: None,
        authority: Some(CanonicalAuthority::parse(&authority).expect("canonical")),
        ports: Arc::new(ports),
        pool,
        dispatch: Default::default(),
        install: Default::default(),
    };
    let runner_router = sem_infrastructure::identity::router(Arc::new(runner_state));
    tokio::spawn(async move { axum::serve(runner_listener, runner_router).await });
    (format!("http://{addr}"), authority)
}

fn platform_client(base_url: &str) -> SemClient {
    let mut peer_keys = StaticPeerKeys::new();
    peer_keys
        .insert_base64("sem-key-v1", TEST_SEED_PUB_B64)
        .expect("peer key");
    let config = SemClientConfig {
        base_url: url::Url::parse(base_url).expect("base url"),
        transport_security: TransportSecurity::InternalHttpAllowed,
        request_signer: Arc::new(
            Ed25519RequestSigner::new(TEST_SEED_B64, "ai-pm-key-v1").expect("request signer"),
        ),
        response_verifier: Arc::new(Ed25519ResponseVerifier::new(Arc::new(peer_keys))),
        request_timeout: std::time::Duration::from_secs(10),
        max_response_bytes: 2 * 1024 * 1024,
    };
    SemClient::new(config).expect("client")
}

fn runner_envelope(message_type: &str, payload: Value) -> Value {
    json!({
        "message_type": message_type,
        "schema_version": 1,
        "request_id": Uuid::new_v4(),
        "payload": payload,
    })
}

async fn runner_post(
    authority: &str,
    path: &str,
    body: Value,
    session: Option<&str>,
) -> (StatusCode, Value) {
    // 真实 HTTP over 回环 socket（独立进程级 HTTP 栈）。
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
        .post(format!("http://{authority}{path}"))
        .header("content-type", "application/json")
        .header("host", authority.to_owned())
        .body(body.to_string());
    if let Some(session) = session {
        builder = builder.header("x-sem-runner-session", session);
    }
    let response = builder.send().await.expect("response");
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    let bytes = response.bytes().await.expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, value)
}

#[sqlx::test(migrations = "../../migrations")]
async fn live_socket_data_channel_end_to_end(pool: PgPool) {
    let service_key = {
        let dir = std::env::temp_dir().join(format!(
            "sem-live-socket-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
    };
    let sem_public: VerifyingKey = service_key.signing().verifying_key();
    let (platform_base, authority) = spawn_servers(pool.clone(), service_key.clone()).await;
    let platform = platform_client(&platform_base);
    let ports = {
        let ports = IdentityPorts {
            clock: Arc::new(SystemClock),
            ids: Arc::new(OsIdGenerator),
            random: Arc::new(OsRandomSource),
            hasher: Arc::new(Sha256CodeHasher),
            verifier: Arc::new(Ed25519RunnerKeyVerifier),
            signer: Arc::new(ServiceKeySignerAdapter::new(service_key.clone())),
        };
        Arc::new(ports)
    };

    // ---- 真实注册（应用层 + 真实 socket redeem）----
    let runner_key = SigningKey::from_bytes(&[60u8; 32]);
    let issued = {
        let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
        let issued = issue_enrollment(
            &mut tx,
            &ports,
            IssueEnrollmentCommand {
                display_name: "live-socket".into(),
                operator: "phase-e".into(),
                ttl_seconds: None,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        issued
    };
    let public_key = STANDARD.encode(runner_key.verifying_key().to_bytes());
    let (status, body) = runner_post(
        &authority,
        "/internal/runner/v1/enrollments/redeem",
        runner_envelope(
            "runner.enrollment.redeem",
            json!({
                "computer_id": issued.computer_id,
                "enrollment_code": issued.code,
                "public_key": public_key,
                "algorithm": "ed25519",
            }),
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "redeem: {body}");
    let computer_id: Uuid = body["computer_id"].as_str().unwrap().parse().unwrap();

    // ---- PoP 挑战（真 socket）+ 验签 + data_session 签发 ----
    let (status, challenge) = runner_post(
        &authority,
        "/internal/runner/v1/auth/challenges",
        runner_envelope(
            "runner.auth.challenge",
            json!({"computer_id": computer_id, "purpose": "data_session"}),
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "challenge: {challenge}");
    let result: AuthChallengeResult = serde_json::from_value(challenge).unwrap();
    let signed = sem_protocol::runner_identity::challenge_envelope_signed_bytes(
        &result.envelope,
        &authority,
    )
    .unwrap();
    let signature =
        Signature::from_slice(&STANDARD.decode(&result.sem_service.signature).unwrap()).unwrap();
    sem_public
        .verify(&signed, &signature)
        .expect("SEM challenge signature verifies against the pinned key");
    let transcript =
        sem_protocol::runner_identity::auth_signed_bytes(&result.envelope, &authority, None)
            .unwrap();
    let (status, body) = runner_post(
        &authority,
        "/internal/runner/v1/data/sessions",
        runner_envelope(
            "runner.data.session",
            json!({
                "computer_id": computer_id,
                "challenge_id": result.envelope.challenge_id,
                "nonce": result.envelope.nonce,
                "signature": STANDARD.encode(runner_key.sign(&transcript).to_bytes()),
            }),
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "session: {body}");
    let session_id = body["session_id"].as_str().unwrap().to_owned();
    let session_expires = body["expires_at"].as_u64().unwrap();
    assert!(session_expires > body["issued_at"].as_u64().unwrap());

    // ---- 心跳 + 资源（真 socket）----
    let (status, body) = runner_post(
        &authority,
        "/internal/runner/v1/data/heartbeats",
        runner_envelope(
            "runner.data.heartbeat",
            json!({
                "supervisor_state": "healthy",
                "accepting_work": true,
                "draining": false,
                "active_execution_count": 0,
            }),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "heartbeat: {body}");
    assert!(body["session_expires_at"].as_u64().unwrap() > 0);
    let (status, body) = runner_post(
        &authority,
        "/internal/runner/v1/data/resource-reports",
        runner_envelope(
            "runner.data.resource_report",
            json!({
                "sampled_at": 1_800_000_000u64,
                "cpu": {"logical_cores": {"value": 8}},
                "memory": {"total_bytes": {"value": 34359738368i64}},
            }),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "resource: {body}");

    // ---- 平台真实签名提交 → 投递 → claim → 回执 → 观测 → release 交接 ----
    let execution_id = Uuid::new_v4();
    let accepted = platform
        .submit_execution(SubmitExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: idevance_sem_protocol::ExecutionRequest {
                execution_id,
                prompt: idevance_sem_protocol::Prompt {
                    content_type: "text/plain; charset=utf-8".to_string(),
                    body: "live socket prompt".to_string(),
                },
                harness_profile: "codex".to_string(),
                runner_requirements: idevance_sem_protocol::RunnerRequirements {
                    capabilities: vec!["linux".to_string()],
                    supervision_mode: idevance_sem_protocol::SupervisionMode::Unattended,
                },
                bootstrap: None,
                credential: None,
            },
        })
        .await
        .expect("platform submit over real socket");
    assert_eq!(
        accepted.acceptance,
        idevance_sem_protocol::Acceptance::Accepted
    );

    // 平台通道不直接创建投递（selection policy 为后续工作）；数据通道侧
    // 台账行由运维路径落库（与真实部署一致：dispatch 决策在 SEM 侧）。
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let delivery_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, \
         binding_epoch, harness_profile, prompt_content_type, prompt_body, state) \
         VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'live socket prompt', 'queued')",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, poll) = runner_post(
        &authority,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "poll: {poll}");
    let deliveries = poll["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 1, "claim over real socket: {poll}");
    assert_eq!(deliveries[0]["delivery_id"], json!(delivery_id));
    // §8.1：claim 同事务填充平台视图绑定（真 socket 路径复核 R2-01）。
    let bound: Option<i64> =
        sqlx::query_scalar("SELECT binding_epoch FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bound, Some(1));

    let (status, receipt) = runner_post(
        &authority,
        "/internal/runner/v1/data/executions/receipts",
        runner_envelope(
            "runner.data.execution_receipt",
            json!({"delivery_id": delivery_id}),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "receipt: {receipt}");
    assert_eq!(receipt["receipt"], json!("accepted"));

    let (status, observation) = runner_post(
        &authority,
        "/internal/runner/v1/data/executions/observations",
        runner_envelope(
            "runner.data.execution_observation",
            json!({
                "observation_id": Uuid::new_v4(),
                "delivery_id": delivery_id,
                "execution_id": execution_id,
                "binding_epoch": 1,
                "observation_type": "started",
                "observed_at": 1_800_000_000u64,
                "process_identity": {"pid": 4242, "start_ticks": 7u64},
            }),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "observation: {observation}");

    // ---- release 受理（真实 RFC 9421 签名面）→ poll 恰一次交接 ----
    let release = platform
        .request_release(ReleaseExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Bound(idevance_sem_protocol::BoundReleaseRequest {
                execution_id,
                release_id: Uuid::new_v4(),
                expected_binding: idevance_sem_protocol::ExpectedBindingBound::Bound {
                    binding_epoch: 1,
                },
                stop_policy: idevance_sem_protocol::StopPolicy {
                    mode: idevance_sem_protocol::StopPolicyMode::GracefulThenForce,
                    grace_period_seconds: 5,
                },
            }),
        })
        .await
        .expect("bound release over real socket");
    assert_eq!(
        release.release_disposition,
        idevance_sem_protocol::ReleaseDisposition::BoundReleaseAccepted
    );

    let (status, poll) = runner_post(
        &authority,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "handout poll: {poll}");
    let releases = poll["releases"].as_array().unwrap();
    assert_eq!(
        releases.len(),
        1,
        "release handout over real socket: {poll}"
    );
    assert_eq!(releases[0]["execution_id"], json!(execution_id));

    // ---- 会话过期语义（真 socket）：TTL 内撤销即拒 ----
    sqlx::query("UPDATE runner_data_session SET revoked_at = now() WHERE session_id = $1")
        .bind(Uuid::parse_str(&session_id).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = runner_post(
        &authority,
        "/internal/runner/v1/data/heartbeats",
        runner_envelope(
            "runner.data.heartbeat",
            json!({
                "supervisor_state": "healthy",
                "accepting_work": true,
                "draining": false,
                "active_execution_count": 0,
            }),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "revoked session: {body}");
    assert_eq!(body["error"]["code"], json!("SESSION_REVOKED"));
}
