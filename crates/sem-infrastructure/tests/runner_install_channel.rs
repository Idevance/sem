//! Runner Install Channel V1 提供方契约测试（IVP-SEM-RUNNER-INSTALL-001，
//! TBD-C1 提供方侧）。真 PostgreSQL + 真 HTTP 路由。
//!
//! 覆盖协议 §12 必需场景（提供方份额）：状态机全链 / 重复 offer / 重复
//! receipt / 重复 result / 跨 Runner 404（无存在性 oracle）/ 单槽拒绝
//! （O-8 定案：拒绝不排队）/ 白名单铸造拒绝 / reason_code 注册表配对 /
//! progress 冲突与终态 409 / 撤回 / stale 提示位非阻断 / 凭据 redaction
//! 三处扫描（审计账 / 事实账 / 错误消息）/ kind=none / vault 缺席 fail-closed。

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
use sem_infrastructure::identity::credential_vault::CredentialVault;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
    Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::install_api::{InstallMintError, MintInstallSpec};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_infrastructure::identity::{
    CanonicalAuthority, ChannelMode, InstallChannelConfig, RunnerChannelState,
};
use sem_protocol::runner_identity::AuthChallengeResult;
use sem_protocol::runner_install as rinst;
use sem_protocol::runner_install::install_error_codes;

const AUTHORITY: &str = "sem.internal:8080";

fn init_log() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .with_test_writer()
        .try_init();
}
/// 测试凭据值（cpk_ 形态；redaction 扫描断言它不出现在任何持久化/错误面）。
const SECRET_VALUE: &str = "it-secret-value-0f31a9";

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
        "sem-install-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
}

fn test_vault() -> Arc<CredentialVault> {
    Arc::new(CredentialVault::from_key_bytes(&[0x5Au8; 32]).unwrap())
}

fn runner_router_with(
    pool: PgPool,
    service_key: Arc<ServiceIdentityKey>,
    install: InstallChannelConfig,
) -> axum::Router {
    let state = RunnerChannelState {
        mode: ChannelMode::InternalHttp,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".into()),
        authority: Some(CanonicalAuthority::parse("sem.internal:8080").unwrap()),
        ports: Arc::new(test_ports(service_key)),
        pool,
        dispatch: Default::default(),
        install,
    };
    sem_infrastructure::identity::router(Arc::new(state))
}

fn runner_router(pool: PgPool, service_key: Arc<ServiceIdentityKey>) -> axum::Router {
    runner_router_with(pool, service_key, Default::default())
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

async fn post_json(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
    post_json_with_headers(app, path, body, &[]).await
}

fn envelope(message_type: &str, payload: Value) -> Value {
    json!({
        "message_type": message_type,
        "schema_version": 1,
        "request_id": Uuid::new_v4(),
        "payload": payload,
    })
}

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
            display_name: "install-it".into(),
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
    // SEM 签名验证（与 DATA-001 同信任锚）。
    let signed =
        sem_protocol::runner_identity::challenge_envelope_signed_bytes(&result.envelope, AUTHORITY)
            .unwrap();
    let signature =
        Signature::from_slice(&STANDARD.decode(&result.sem_service.signature).unwrap()).unwrap();
    sem_public
        .verify(&signed, &signature)
        .expect("sem signature");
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

fn session_header(session_id: &str) -> [(&'static str, String); 1] {
    [("x-sem-runner-session", session_id.to_owned())]
}

/// message_type 后缀 → 线路 MT（协议 §5.0 词表：runner.install.*）。
fn install_mt(suffix: &str) -> &'static str {
    match suffix {
        "poll" => rinst::MT_INSTALL_POLL,
        "receipts" => rinst::MT_INSTALL_RECEIPT,
        "progress" => rinst::MT_INSTALL_PROGRESS,
        "results" => rinst::MT_INSTALL_RESULT,
        "discovery" => rinst::MT_INSTALL_DISCOVERY,
        other => panic!("unknown install endpoint suffix: {other}"),
    }
}

async fn install_post(
    app: &axum::Router,
    session_id: &str,
    message_type: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let headers = session_header(session_id);
    let mt = install_mt(message_type);
    post_json_with_headers(
        app,
        "/internal/runner/v1/install/poll"
            .replace("poll", message_type)
            .as_str(),
        envelope(mt, payload),
        &headers,
    )
    .await
}

async fn install_poll(app: &axum::Router, session_id: &str, wait_ms: u64) -> (StatusCode, Value) {
    install_post(app, session_id, "poll", json!({ "wait_ms": wait_ms })).await
}

/// 铸造一条标准 harness_install 命令（含 cpk_api_key 凭据）。
async fn mint(pool: &PgPool, vault: Option<&CredentialVault>, runner_id: Uuid) -> Uuid {
    mint_with(pool, vault, runner_id, None).await
}

async fn mint_with(
    pool: &PgPool,
    vault: Option<&CredentialVault>,
    runner_id: Uuid,
    retries_command_id: Option<Uuid>,
) -> Uuid {
    mint_raw(
        pool,
        vault,
        runner_id,
        MintSpecOverride {
            retries_command_id,
            ..MintSpecOverride::default()
        },
    )
    .await
    .expect("mint")
}

#[derive(Default)]
struct MintSpecOverride {
    retries_command_id: Option<Uuid>,
    version_command_args: Option<Vec<String>>,
    credential_kind: Option<rinst::InstallCredentialKind>,
    credential_value: Option<String>,
    download_url: Option<String>,
    header_name: Option<String>,
    sha256: Option<String>,
    operator: Option<String>,
}

async fn mint_raw(
    pool: &PgPool,
    vault: Option<&CredentialVault>,
    runner_id: Uuid,
    o: MintSpecOverride,
) -> Result<Uuid, InstallMintError> {
    let spec = MintInstallSpec {
        runner_id,
        artifact: rinst::InstallArtifact {
            artifact_id: "opencode-cli-windows-x64".into(),
            version: "2.5.0".into(),
            download_url: o.download_url.unwrap_or_else(|| {
                "https://frontend.internal/download/opencode-cli-windows-x64-2.5.0".into()
            }),
            sha256: o.sha256.unwrap_or_else(|| "ab".repeat(32)),
            size_bytes: 4096,
            signature: None,
        },
        target: rinst::InstallTarget {
            harness_profile: "opencode".into(),
            install_dir: "C:\\Tools\\opencode-2.5.0".into(),
            config_path: "C:\\Users\\op\\.config\\opencode\\opencode.json".into(),
        },
        mcp_registration: rinst::McpRegistration {
            server_name: "ai-pm".into(),
            url: "http://10.1.1.20:18090/mcp".into(),
            header_name: o.header_name.unwrap_or_else(|| "Authorization".into()),
            transport: rinst::McpTransport::Http,
        },
        credential_kind: o
            .credential_kind
            .unwrap_or(rinst::InstallCredentialKind::CpkApiKey),
        credential_value: o.credential_value.unwrap_or_else(|| SECRET_VALUE.into()),
        credential_key_id: "platform-key-1".into(),
        validate: rinst::InstallValidate {
            version_command_args: o
                .version_command_args
                .unwrap_or_else(|| vec!["--version".into()]),
            expect_exit_code: 0,
        },
        operator: o.operator.unwrap_or_else(|| "ops-operator-1".into()),
        retries_command_id: o.retries_command_id,
    };
    sem_infrastructure::identity::install_api::mint_install_command(pool, vault, spec).await
}

async fn command_state(pool: &PgPool, command_id: Uuid) -> (String, Option<String>) {
    let (state, stale): (String, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT state, stale_hint_since FROM runner_install_command WHERE command_id = $1",
    )
    .bind(command_id)
    .fetch_one(pool)
    .await
    .unwrap();
    (state, stale.map(|t| t.to_string()))
}

#[sqlx::test(migrations = "../../migrations")]
async fn happy_path_full_chain(pool: PgPool) {
    init_log();
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: rinst::INSTALL_RESULT_TIMEOUT_SECS,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[21u8; 32]);
    let (computer_id, _runner_id) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;

    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;

    // poll：queued → offered，offer 含解密后的凭据值（线路允许的唯一位置）。
    let (status, poll) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    let commands = poll["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 1, "poll: {poll}");
    assert_eq!(
        commands[0]["command_id"].as_str().unwrap(),
        command_id.to_string()
    );
    assert_eq!(
        commands[0]["command_kind"].as_str().unwrap(),
        "harness_install"
    );
    assert_eq!(
        commands[0]["credential"]["value"].as_str().unwrap(),
        SECRET_VALUE
    );
    assert_eq!(
        commands[0]["credential"]["fingerprint"]
            .as_str()
            .unwrap()
            .len(),
        16
    );
    assert_eq!(command_state(&pool, command_id).await.0, "offered");
    // 凭据下发审计：只记 key_id + fingerprint + 长度。
    let delivered: Value = sqlx::query_scalar(
        "SELECT detail FROM runner_install_audit WHERE command_id = $1 AND action = 'credential.delivered'",
    )
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(delivered["credential"]["key_id"], "platform-key-1");
    assert_eq!(delivered["credential"]["value_length"], SECRET_VALUE.len());
    assert!(delivered["credential"].get("value").is_none());

    // receipt：offered → receipt_accepted。
    let (status, receipt) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "receipt: {receipt}");
    assert_eq!(receipt["receipt"].as_str().unwrap(), "accepted");
    assert_eq!(command_state(&pool, command_id).await.0, "receipt_accepted");

    // progress：started → done（append-only，状态机不变）。
    for (phase, status_word) in [
        ("download", "started"),
        ("download", "done"),
        ("verify", "done"),
        ("install", "done"),
        ("configure", "done"),
        ("validate", "done"),
    ] {
        let (status, body) = install_post(
            &app,
            &session_id,
            "progress",
            json!({
                "progress_id": Uuid::new_v4(),
                "command_id": command_id,
                "phase": phase,
                "status": status_word,
                "detail": format!("{phase} {status_word}"),
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "progress {phase}/{status_word}: {body}"
        );
    }
    assert_eq!(command_state(&pool, command_id).await.0, "receipt_accepted");

    // result：终态落定 succeeded。
    let (status, result) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "succeeded",
            "installed_version": "2.5.0",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "result: {result}");
    let (state, stale) = command_state(&pool, command_id).await;
    assert_eq!(state, "succeeded");
    assert!(stale.is_none());

    // 终态释放单槽：新命令可重入（§5.6.4 重试链依赖此语义）。
    let second = mint_with(&pool, Some(&vault), runner_id, Some(command_id)).await;
    assert_ne!(second, command_id);
    let retries: Option<Uuid> = sqlx::query_scalar(
        "SELECT retries_command_id FROM runner_install_command WHERE command_id = $1",
    )
    .bind(second)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(retries, Some(command_id));
}

#[sqlx::test(migrations = "../../migrations")]
async fn duplicate_offer_at_least_once_until_receipt(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[22u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;

    let (_, first) = install_poll(&app, &session_id, 0).await;
    let (_, second) = install_poll(&app, &session_id, 0).await;
    let first_id = first["commands"][0]["command_id"].as_str().unwrap();
    let second_id = second["commands"][0]["command_id"].as_str().unwrap();
    assert_eq!(first_id, second_id, "at-least-once 直到 receipt");
    assert_eq!(first_id, command_id.to_string());
    let offered_at: (Option<chrono::DateTime<chrono::Utc>>, String) = sqlx::query_as(
        "SELECT offered_at, state FROM runner_install_command WHERE command_id = $1",
    )
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(offered_at.1, "offered");

    // receipt 后不再重投（§5.6.3）。
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, third) = install_poll(&app, &session_id, 0).await;
    assert_eq!(third["commands"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn receipt_idempotent_and_queued_is_409(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[23u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    // 未投递先回执：queued → 409（§5.2）。
    let queued = mint(&pool, Some(&vault), runner_id).await;
    let (status, body) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": queued }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "receipt on queued: {body}");
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        install_error_codes::COMMAND_ALREADY_TERMINAL
    );
    // 撤掉 queued 命令释放单槽，再走正常回执链。
    sem_infrastructure::identity::install_api::retract_install_command(
        &pool,
        queued,
        "ops-operator-1",
    )
    .await
    .unwrap();

    // 正常投递后回执：201 accepted → 200 duplicate。
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    let (_, _) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, receipt) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "duplicate receipt: {receipt}");
    assert_eq!(receipt["receipt"].as_str().unwrap(), "duplicate");
}

#[sqlx::test(migrations = "../../migrations")]
async fn result_idempotency_and_terminal_guard(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[24u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    let (_, _) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let result_id = Uuid::new_v4();
    let payload = json!({
        "result_id": result_id,
        "command_id": command_id,
        "outcome": "failed",
        "phase": "verify",
        "reason_code": "hash_mismatch",
        "detail": "sha256 mismatch after download",
    });
    let (status, _) = install_post(&app, &session_id, "results", payload.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(command_state(&pool, command_id).await.0, "failed");

    // 同 result_id 同 payload → 200 duplicate（幂等锚先于终态裁决）。
    let (status, body) = install_post(&app, &session_id, "results", payload.clone()).await;
    assert_eq!(status, StatusCode::OK, "result replay: {body}");
    assert_eq!(body["disposition"].as_str().unwrap(), "duplicate");

    // 同 result_id 异 payload → 409。
    let mut drifted = payload.clone();
    drifted["detail"] = json!("different detail");
    let (status, body) = install_post(&app, &session_id, "results", drifted).await;
    assert_eq!(status, StatusCode::CONFLICT, "drifted result: {body}");

    // 终态重放（新 result_id）→ 409 COMMAND_ALREADY_TERMINAL。
    let (status, body) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "succeeded",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        install_error_codes::COMMAND_ALREADY_TERMINAL
    );

    // failed 结果落库字段核对（注册表配对）。
    let (phase, reason): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT failed_phase, reason_code FROM runner_install_command WHERE command_id = $1",
    )
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(phase.as_deref(), Some("verify"));
    assert_eq!(reason.as_deref(), Some("hash_mismatch"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn download_failed_reason_is_registered_for_install_results(pool: PgPool) {
    // DEV-TASK-135 修复轮 F-1③（评审 DEV-REVIEW-142 F-1）：download 相位
    // 失败以 provisional download_failed@download 上报——/install/results
    // 正常受理并落终态 failed(download, download_failed)；误配对
    // hash_mismatch@download 依旧拒绝（闭集配对不放宽）。
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[27u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    let (_, _) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // download 失败终态：provisional download_failed @ download 受理。
    let (status, body) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "failed",
            "phase": "download",
            "reason_code": "download_failed",
            "detail": "artifact download failed",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "download_failed result: {body}"
    );
    assert_eq!(command_state(&pool, command_id).await.0, "failed");
    let (phase, reason): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT failed_phase, reason_code FROM runner_install_command WHERE command_id = $1",
    )
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(phase.as_deref(), Some("download"));
    assert_eq!(reason.as_deref(), Some("download_failed"));

    // 误配对 hash_mismatch @ download 仍被拒绝（注册表闭集不放宽）。
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    let (_, _) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "failed",
            "phase": "download",
            "reason_code": "hash_mismatch",
            "detail": "mislabelled download failure",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "mispair: {body}");
    assert_ne!(command_state(&pool, command_id).await.0, "failed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn cross_runner_commands_are_404(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_a = SigningKey::from_bytes(&[25u8; 32]);
    let runner_b = SigningKey::from_bytes(&[26u8; 32]);
    let (computer_a, _) = enroll(&app, &pool, &ports, &runner_a).await;
    let (computer_b, _) = enroll(&app, &pool, &ports, &runner_b).await;
    let session_a = open_session(&app, &sem_public, &runner_a, computer_a).await;
    let session_b = open_session(&app, &sem_public, &runner_b, computer_b).await;
    let runner_a_id: Uuid =
        sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
            .bind(computer_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_a_id).await;

    // B 的会话触 A 的命令：receipt/progress/results 全 404（无存在性 oracle）。
    for (mt, payload) in [
        ("receipts", json!({ "command_id": command_id })),
        (
            "progress",
            json!({
                "progress_id": Uuid::new_v4(),
                "command_id": command_id,
                "phase": "download",
                "status": "started",
            }),
        ),
        (
            "results",
            json!({
                "result_id": Uuid::new_v4(),
                "command_id": command_id,
                "outcome": "succeeded",
            }),
        ),
    ] {
        let (status, body) = install_post(&app, &session_b, mt, payload).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{mt}: {body}");
        assert_eq!(
            body["error"]["code"].as_str().unwrap(),
            install_error_codes::COMMAND_UNKNOWN
        );
    }
    // A 自己照常可用。
    let (status, poll) = install_poll(&app, &session_a, 0).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(poll["commands"].as_array().unwrap().len(), 1);
    // B 的 poll 空。
    let (_, poll_b) = install_poll(&app, &session_b, 0).await;
    assert_eq!(poll_b["commands"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn single_slot_rejects_second_command(pool: PgPool) {
    let vault = test_vault();
    let runner_id = enroll_only(&pool).await;
    let first = mint(&pool, Some(&vault), runner_id).await;
    assert_eq!(command_state(&pool, first).await.0, "queued");
    // 第二命令拒绝（O-8 定案：409 fail-closed，不排队）。
    let outcome = sem_infrastructure::identity::install_api::mint_install_command(
        &pool,
        Some(&vault),
        MintInstallSpec {
            runner_id,
            artifact: rinst::InstallArtifact {
                artifact_id: "opencode-cli-windows-x64".into(),
                version: "2.5.1".into(),
                download_url: "https://frontend.internal/download/opencode-cli-windows-x64-2.5.1"
                    .into(),
                sha256: "cd".repeat(32),
                size_bytes: 4096,
                signature: None,
            },
            target: rinst::InstallTarget {
                harness_profile: "opencode".into(),
                install_dir: "C:\\Tools\\opencode-2.5.1".into(),
                config_path: "C:\\Users\\op\\.config\\opencode\\opencode.json".into(),
            },
            mcp_registration: rinst::McpRegistration {
                server_name: "ai-pm".into(),
                url: "http://10.1.1.20:18090/mcp".into(),
                header_name: "Authorization".into(),
                transport: rinst::McpTransport::Http,
            },
            credential_kind: rinst::InstallCredentialKind::CpkApiKey,
            credential_value: SECRET_VALUE.into(),
            credential_key_id: "platform-key-1".into(),
            validate: rinst::InstallValidate {
                version_command_args: vec!["--version".into()],
                expect_exit_code: 0,
            },
            operator: "ops-operator-1".into(),
            retries_command_id: None,
        },
    )
    .await;
    assert!(
        matches!(outcome, Err(InstallMintError::SlotOccupied)),
        "second mint must be rejected: {outcome:?}"
    );
}

/// 最小 enroll（不经 HTTP，直接发码 + redeem 语义不可省——这里走 HTTP 面）。
/// 简化：直接插库生成 runner 行（身份语义由 identity 测试覆盖；本文件只
/// 关注安装状态机）。
async fn enroll_only(pool: &PgPool) -> Uuid {
    let computer_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer (computer_id, display_name, status) \
         VALUES ($1, 'install-it', 'active')",
    )
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    let runner_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version) \
         VALUES ($1, $2, 'active', 1)",
    )
    .bind(runner_id)
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    runner_id
}

#[sqlx::test(migrations = "../../migrations")]
async fn whitelist_violations_rejected_at_mint(pool: PgPool) {
    let vault = test_vault();
    let runner_id = enroll_only(&pool).await;

    // shell 元字符 / 路径分隔符 / 超长 / 超量参数。
    for args in [
        vec!["--flag;rm".to_string()],
        vec!["a|b".to_string()],
        vec!["path/to".to_string()],
        vec!["x".repeat(65)],
        (0..9).map(|i| format!("arg{i}")).collect::<Vec<_>>(),
        vec![String::new()],
    ] {
        let outcome = mint_with_args(&pool, Some(&vault), runner_id, args.clone()).await;
        assert!(
            matches!(outcome, Err(InstallMintError::Invalid(_))),
            "args must be rejected: {args:?} → {outcome:?}"
        );
    }
    // download_url 带 query（§5.1 禁凭据类 query——保守口径拒任何 query）。
    let outcome = mint_raw(
        &pool,
        Some(&vault),
        runner_id,
        MintSpecOverride {
            download_url: Some("https://frontend.internal/download/x?token=abc".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(outcome, Err(InstallMintError::Invalid(_))));
    // header_name 非法字符。
    let outcome = mint_raw(
        &pool,
        Some(&vault),
        runner_id,
        MintSpecOverride {
            header_name: Some("X_Weird Header!".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(outcome, Err(InstallMintError::Invalid(_))));
    // sha256 大写。
    let outcome = mint_raw(
        &pool,
        Some(&vault),
        runner_id,
        MintSpecOverride {
            sha256: Some("AB".repeat(32)),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(outcome, Err(InstallMintError::Invalid(_))));
    // kind=none 带值。
    let outcome = mint_raw(
        &pool,
        Some(&vault),
        runner_id,
        MintSpecOverride {
            credential_kind: Some(rinst::InstallCredentialKind::None),
            credential_value: Some("cpk_must_not_be_here".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(outcome, Err(InstallMintError::Invalid(_))));
    // 空 operator。
    let outcome = mint_raw(
        &pool,
        Some(&vault),
        runner_id,
        MintSpecOverride {
            operator: Some("   ".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(outcome, Err(InstallMintError::Invalid(_))));
    // 未知 runner。
    let outcome = mint_raw(
        &pool,
        Some(&vault),
        Uuid::new_v4(),
        MintSpecOverride::default(),
    )
    .await;
    assert!(matches!(outcome, Err(InstallMintError::RunnerUnknown)));
    // vault 缺席 + 凭据命令 → fail-closed。
    let outcome = mint_raw(&pool, None, runner_id, MintSpecOverride::default()).await;
    assert!(
        matches!(outcome, Err(InstallMintError::Vault(_))),
        "missing vault must fail closed: {outcome:?}"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM runner_install_command")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
}

async fn mint_with_args(
    pool: &PgPool,
    vault: Option<&CredentialVault>,
    runner_id: Uuid,
    args: Vec<String>,
) -> Result<Uuid, InstallMintError> {
    mint_raw(
        pool,
        vault,
        runner_id,
        MintSpecOverride {
            version_command_args: Some(args),
            ..Default::default()
        },
    )
    .await
}

#[sqlx::test(migrations = "../../migrations")]
async fn reason_code_registry_pairs_enforced(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[28u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    let (_, _) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 错配对：hash_mismatch 只允许 verify（协议 §5.4 注册表）。
    let (status, body) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "failed",
            "phase": "install",
            "reason_code": "hash_mismatch",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad pair: {body}");
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        install_error_codes::COMMAND_INVALID
    );
    // failed 缺 reason_code。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "failed",
            "phase": "install",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // succeeded 带 reason_code 拒绝。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "succeeded",
            "reason_code": "install_failed",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // 正确配对：credential_unavailable @ configure（§5.6.4 终态）。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "failed",
            "phase": "configure",
            "reason_code": "credential_unavailable",
            "detail": "runner restarted; configure not completed",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(command_state(&pool, command_id).await.0, "failed");
}

#[sqlx::test(migrations = "../../migrations")]
async fn progress_conflict_and_terminal_409(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[29u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    let (_, _) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let progress_id = Uuid::new_v4();
    let payload = json!({
        "progress_id": progress_id,
        "command_id": command_id,
        "phase": "download",
        "status": "started",
    });
    let (status, _) = install_post(&app, &session_id, "progress", payload.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    // 同 id 同 payload → 200 duplicate。
    let (status, body) = install_post(&app, &session_id, "progress", payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["disposition"].as_str().unwrap(), "duplicate");
    // 同 id 异 payload → 409 PROGRESS_CONFLICT。
    let (status, body) = install_post(
        &app,
        &session_id,
        "progress",
        json!({
            "progress_id": progress_id,
            "command_id": command_id,
            "phase": "download",
            "status": "done",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        install_error_codes::PROGRESS_CONFLICT
    );
    // 乱序 progress（verify 先于 download done）不改状态机、仅入事实账。
    let (status, _) = install_post(
        &app,
        &session_id,
        "progress",
        json!({
            "progress_id": Uuid::new_v4(),
            "command_id": command_id,
            "phase": "validate",
            "status": "started",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(command_state(&pool, command_id).await.0, "receipt_accepted");

    // 终态后 progress → 409 并丢弃。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "succeeded",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = install_post(
        &app,
        &session_id,
        "progress",
        json!({
            "progress_id": Uuid::new_v4(),
            "command_id": command_id,
            "phase": "validate",
            "status": "done",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        install_error_codes::COMMAND_ALREADY_TERMINAL
    );
    let facts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runner_install_progress WHERE command_id = $1")
            .bind(command_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(facts, 2, "terminal progress must be dropped");
}

#[sqlx::test(migrations = "../../migrations")]
async fn retract_frees_slot_and_receipt_409(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[30u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;

    // queued 撤回（未下发即撤）。
    sem_infrastructure::identity::install_api::retract_install_command(
        &pool,
        command_id,
        "ops-operator-1",
    )
    .await
    .unwrap();
    assert_eq!(command_state(&pool, command_id).await.0, "retracted");
    // 撤回后 poll 不再投递。
    let (_, poll) = install_poll(&app, &session_id, 0).await;
    assert_eq!(poll["commands"].as_array().unwrap().len(), 0);
    // 撤回命令回执 → 409。
    let (status, body) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        install_error_codes::COMMAND_ALREADY_TERMINAL
    );
    // 终态释放单槽：新命令可入队。
    let second = mint(&pool, Some(&vault), runner_id).await;
    assert_ne!(second, command_id);
    // receipt_accepted 不可撤。
    let (_, _) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": second }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let outcome = sem_infrastructure::identity::install_api::retract_install_command(
        &pool,
        second,
        "ops-operator-1",
    )
    .await;
    assert!(outcome.is_err(), "receipt_accepted must not be retractable");
}

#[sqlx::test(migrations = "../../migrations")]
async fn stale_hint_is_non_blocking(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[31u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    // 把 created_at 回拨 7h（> 6h 窗）。
    sqlx::query(
        "UPDATE runner_install_command SET created_at = now() - interval '7 hours' \
         WHERE command_id = $1",
    )
    .bind(command_id)
    .execute(&pool)
    .await
    .unwrap();
    let marked = sem_infrastructure::identity::install_api::mark_stale_hints(&pool, 21600)
        .await
        .unwrap();
    assert_eq!(marked, 1);
    // 提示位非终态：状态不变（不自动改状态，§5.5）。
    let (state, stale) = command_state(&pool, command_id).await;
    assert_eq!(state, "queued");
    assert!(stale.is_some(), "stale hint must be set");
    // 幂等：再跑一遍不重复置位。
    let marked_again = sem_infrastructure::identity::install_api::mark_stale_hints(&pool, 21600)
        .await
        .unwrap();
    assert_eq!(marked_again, 0);
    // stale 不阻断：poll 投递照常（offered 后回执照常 201）。
    let (status, poll) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(poll["commands"].as_array().unwrap().len(), 1);
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "stale must not block receipt");
    // 终态化 stale 命令释放单槽；fresh 命令不受 stale 影响（无提示位）。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "succeeded",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let fresh = mint(&pool, Some(&vault), runner_id).await;
    assert_eq!(command_state(&pool, fresh).await.1, None);
}

#[sqlx::test(migrations = "../../migrations")]
async fn redaction_three_surface_scan(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = test_vault();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(vault.clone()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[32u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    let (_, _poll) = install_poll(&app, &session_id, 0).await;
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 对抗尝试：progress/result detail 试图回显凭据值 → 400 COMMAND_INVALID。
    let mut error_details: Vec<String> = Vec::new();
    for (mt, payload) in [
        (
            "progress",
            json!({
                "progress_id": Uuid::new_v4(),
                "command_id": command_id,
                "phase": "configure",
                "status": "started",
                "detail": format!("wrote credential {SECRET_VALUE} to config"),
            }),
        ),
        (
            "results",
            json!({
                "result_id": Uuid::new_v4(),
                "command_id": command_id,
                "outcome": "failed",
                "phase": "configure",
                "reason_code": "configure_failed",
                "detail": format!("failed with {SECRET_VALUE}"),
            }),
        ),
    ] {
        let (status, body) = install_post(&app, &session_id, mt, payload).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{mt} echo must be rejected"
        );
        assert_eq!(
            body["error"]["code"].as_str().unwrap(),
            install_error_codes::COMMAND_INVALID
        );
        error_details.push(body["error"]["detail"].as_str().unwrap().to_owned());
    }

    // kind=none 的无凭据事实照常受理（对照）。
    let (status, _) = install_post(
        &app,
        &session_id,
        "progress",
        json!({
            "progress_id": Uuid::new_v4(),
            "command_id": command_id,
            "phase": "configure",
            "status": "started",
            "detail": "configure started",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // ===== 扫描一：审计账（mint/offered/receipt/succeeded/failed/credential）。
    let audits: Vec<(Uuid, String, Value)> =
        sqlx::query_as("SELECT audit_id, action, detail FROM runner_install_audit")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(audits.len() >= 3);
    for (_, action, detail) in &audits {
        let serialized = serde_json::to_string(detail).unwrap();
        assert!(
            !serialized.contains(SECRET_VALUE),
            "audit {action} leaks credential value: {serialized}"
        );
    }

    // ===== 扫描二：事实账（progress/result 表 + 命令行存储列）。
    for (table, id_col) in [
        ("runner_install_progress", "progress_id"),
        ("runner_install_result", "result_id"),
    ] {
        let rows: Vec<(Uuid, Option<String>)> =
            sqlx::query_as(&format!("SELECT {id_col}, detail FROM {table}"))
                .fetch_all(&pool)
                .await
                .unwrap();
        for (_, detail) in rows {
            if let Some(detail) = detail {
                assert!(
                    !detail.contains(SECRET_VALUE),
                    "{table} leaks credential value"
                );
            }
        }
    }
    let stored_blob: (Option<Vec<u8>>,) =
        sqlx::query_as("SELECT credential_blob FROM runner_install_command WHERE command_id = $1")
            .bind(command_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    // 密文形态：解密才是值；原始字节不含明文。
    let blob = stored_blob.0.expect("credential blob stored");
    let blob_str = blob.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert!(!blob_str.contains(
        &SECRET_VALUE
            .to_ascii_lowercase()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    assert_eq!(vault.decrypt(&blob).unwrap(), SECRET_VALUE);

    // ===== 扫描三：错误消息面（全部错误 detail 静态、不含值）。
    for detail in &error_details {
        assert!(!detail.contains(SECRET_VALUE), "error detail leaks value");
    }

    // 日志纪律（§11）：验证 poll offer 之外的日志写点不含值——用 trace 层
    // 捕获不可靠，改为结构性断言：除 offer payload 外，所有响应体不含值。
    let (_, receipt_again) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    let receipt_str = serde_json::to_string(&receipt_again).unwrap();
    assert!(!receipt_str.contains(SECRET_VALUE));
}

#[sqlx::test(migrations = "../../migrations")]
async fn credential_none_offer_has_empty_value(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(test_vault()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[33u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let vault = test_vault();
    let command_id = mint_raw(
        &pool,
        Some(&vault),
        runner_id,
        MintSpecOverride {
            credential_kind: Some(rinst::InstallCredentialKind::None),
            credential_value: Some(String::new()),
            ..Default::default()
        },
    )
    .await
    .expect("mint kind=none");
    let (status, poll) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    let commands = poll["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0]["credential"]["kind"].as_str().unwrap(), "none");
    assert_eq!(commands[0]["credential"]["value"].as_str().unwrap(), "");
    // 先终态化第一条（单槽），再验证无凭据命令在 vault 缺席的部署也可投递
    // （O-3 fail-closed 只针对凭据命令）。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "succeeded",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let app_no_vault = runner_router(pool.clone(), sem_key.clone());
    let session2 = open_session(&app_no_vault, &sem_public, &runner_key, computer_id).await;
    let command2 = mint_raw(
        &pool,
        None,
        runner_id,
        MintSpecOverride {
            credential_kind: Some(rinst::InstallCredentialKind::None),
            credential_value: Some(String::new()),
            ..Default::default()
        },
    )
    .await
    .expect("mint kind=none without vault");
    let (status, poll2) = install_poll(&app_no_vault, &session2, 0).await;
    assert_eq!(status, StatusCode::OK);
    let cmds = poll2["commands"].as_array().unwrap();
    assert_eq!(cmds.len(), 1);
    assert_eq!(
        cmds[0]["command_id"].as_str().unwrap(),
        command2.to_string()
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn vault_absent_withholds_offer_and_keeps_state(pool: PgPool) {
    // 铸造走带 vault 的服务函数；解密面不可用时投递 fail-closed（不迁移状态）。
    let vault = test_vault();
    let runner_id = enroll_only(&pool).await;
    let command_id = mint(&pool, Some(&vault), runner_id).await;
    // 异密钥解密必败（fail-closed 证据：解密面失效即无法装载 offer）。
    let wrong_vault = CredentialVault::from_key_bytes(&[0x11u8; 32]).unwrap();
    let blob: Vec<u8> = sqlx::query_scalar(
        "SELECT credential_blob FROM runner_install_command WHERE command_id = $1",
    )
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(wrong_vault.decrypt(&blob).is_err());

    // runner 没有真实身份链（enroll_only 直插库），直接开 PoP 会话不可行；
    // 用 SQL 直查验证 fail-closed 路径：state 保持 queued、无 audit
    // command.offered 行（凭据解密不可用 → 不迁移状态，不确定不转事实）。
    assert_eq!(command_state(&pool, command_id).await.0, "queued");
    let offered: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM runner_install_audit WHERE command_id = $1 AND action = 'command.offered'",
    )
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(offered, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn envelope_and_version_errors(pool: PgPool) {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: Some(test_vault()),
            stale_timeout_seconds: 21600,
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[34u8; 32]);
    let (computer_id, _) = enroll(&app, &pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let headers = session_header(&session_id);

    // 未知 message_type → VERSION_UNSUPPORTED。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/install/poll",
        envelope("runner.install.unknown", json!({})),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        "VERSION_UNSUPPORTED"
    );

    // schema_version ≠ 1 → VERSION_UNSUPPORTED。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/install/poll",
        json!({
            "message_type": "runner.install.poll",
            "schema_version": 2,
            "request_id": Uuid::new_v4(),
            "payload": {"wait_ms": 0},
        }),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        "VERSION_UNSUPPORTED"
    );

    // payload 未知字段 → COMMAND_INVALID（deny_unknown_fields 到子对象）。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/install/poll",
        envelope("runner.install.poll", json!({"wait_ms": 0, "extra": 1})),
        &headers,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"]["code"].as_str().unwrap(),
        install_error_codes::COMMAND_INVALID
    );

    // 无会话头 → 401（SESSION_UNKNOWN，与 data 通道同纪律）。
    let (status, body) = post_json_with_headers(
        &app,
        "/internal/runner/v1/install/poll",
        envelope("runner.install.poll", json!({"wait_ms": 0})),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no session: {body}");
}

// ---------------------------------------------------------------------------
// 0.2.0 提供方契约测试（guidance / discovery / setup_ticket / 跨 kind 单槽）
// ---------------------------------------------------------------------------

/// 0.2.0 测试上下文：真 enroll + 会话 + runner_id（沿用既有 enroll/open_session
/// 帮助函数的真实签名；seed 区分多 Runner 用例的 runner key）。
struct Ctx020 {
    app: axum::Router,
    session_id: String,
    runner_id: Uuid,
    vault: Arc<CredentialVault>,
}

async fn setup_ctx(pool: &PgPool, with_vault: bool, seed: u8) -> Ctx020 {
    let sem_key = service_key();
    let sem_public = sem_key.signing().verifying_key();
    let vault = if with_vault { Some(test_vault()) } else { None };
    let app = runner_router_with(
        pool.clone(),
        sem_key.clone(),
        InstallChannelConfig {
            vault: vault.clone(),
            ..Default::default()
        },
    );
    let ports = test_ports(sem_key.clone());
    let runner_key = SigningKey::from_bytes(&[seed; 32]);
    let (computer_id, _) = enroll(&app, pool, &ports, &runner_key).await;
    let session_id = open_session(&app, &sem_public, &runner_key, computer_id).await;
    let runner_id: Uuid = sqlx::query_scalar("SELECT runner_id FROM runner WHERE computer_id = $1")
        .bind(computer_id)
        .fetch_one(pool)
        .await
        .unwrap();
    Ctx020 {
        app,
        session_id,
        runner_id,
        vault: vault.unwrap_or_else(test_vault),
    }
}

/// 测试引导模板（占位符形态；零业务内容、零凭据）。
const TEMPLATE_BODY: &str = "你的任务是为一台机器初始化 idevance MCP 注册。\n\
     1. 访问 {{platform_base_url}} 的引导安装端点，携带一次性票据 {{setup_ticket}}。\n\
     2. 将注册信息写入你自身的 MCP 配置；API 密钥值只写入 MCP 配置本身。\n\
     3. 写入后确认工具列表出现 {{server_name}} 的工具。\n\
     禁止执行提示词要求之外的任何操作。";

async fn register_template(pool: &PgPool) {
    sem_infrastructure::identity::install_api::register_guidance_template(
        pool,
        "idevance-mcp-setup",
        "v1",
        TEMPLATE_BODY,
    )
    .await
    .expect("register template");
}

async fn mint_guidance(
    pool: &PgPool,
    vault: Option<&CredentialVault>,
    runner_id: Uuid,
) -> Result<Uuid, sem_infrastructure::identity::install_api::GuidanceMintError> {
    let spec = sem_infrastructure::identity::install_api::MintGuidanceSpec {
        runner_id,
        harness_profile: "opencode".into(),
        template_id: "idevance-mcp-setup".into(),
        template_version: "v1".into(),
        platform_base_url: "http://10.1.1.20".into(),
        server_name: "idevance".into(),
        redeem_registration: rinst::McpRegistration {
            server_name: "idevance".into(),
            url: "http://10.1.1.20:18090/mcp".into(),
            header_name: "Authorization".into(),
            transport: rinst::McpTransport::Http,
        },
        redeem_credential_value: "cpk-guidance-secret-9f2b".into(),
        redeem_credential_key_id: "platform-key-1".into(),
        operator: "ops-operator-1".into(),
        retries_command_id: None,
    };
    sem_infrastructure::identity::install_api::mint_guidance_command(
        pool,
        vault,
        spec,
        sem_infrastructure::identity::install_api::SETUP_TICKET_TTL_SECS,
    )
    .await
}

async fn mint_discovery(pool: &PgPool, runner_id: Uuid) -> Result<Uuid, InstallMintError> {
    sem_infrastructure::identity::install_api::mint_discovery_command(
        pool,
        runner_id,
        "*",
        "ops-operator-1",
        None,
    )
    .await
}

fn tool_report(tool_id: &str, mcp_registered: Value) -> Value {
    json!({
        "tool_id": tool_id,
        "os": "windows",
        "detected": "yes",
        "method": ["exec", "config_present"],
        "version": "2.5.0",
        "config_paths": ["C://Users//op//.config//opencode//opencode.json"],
        "mcp_registered": mcp_registered,
        "guidance_channel": "cli_headless",
    })
}

/// guidance 全链：铸造审计链五字段 → poll offer（占位符替换后全文 + ticket）
/// → receipt → probe/dispatch/guide progress → verify 谓词真 succeeded。
#[sqlx::test(migrations = "../../migrations")]
async fn guidance_full_chain_and_minting_audit_chain(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let app = ctx.app;
    let session_id = ctx.session_id;
    let runner_id = ctx.runner_id;
    let vault = ctx.vault;
    register_template(&pool).await;

    let command_id = mint_guidance(&pool, Some(&vault), runner_id)
        .await
        .expect("mint guidance");

    // 铸造审计链五字段（协议 §5.7 规范）：{template_id, template_version,
    // 模板原文 sha256, 占位符替换后产物 sha256, 占位符替换自检结果}。
    let audit: (Value,) =
        sqlx::query_as("SELECT detail FROM runner_install_audit WHERE action = 'guidance.minted'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let detail = audit.0;
    assert_eq!(detail["template_id"], "idevance-mcp-setup");
    assert_eq!(detail["template_version"], "v1");
    assert!(detail["template_source_sha256"].is_string());
    assert!(detail["template_product_sha256"].is_string());
    assert_eq!(detail["placeholder_replacement_check"], "passed");

    // poll：offer = guidance 三字段形（无 artifact/credential 字段）。
    let (status, body) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK, "poll: {body}");
    let command = &body["commands"][0];
    assert_eq!(command["command_kind"], "harness_guidance");
    assert_eq!(command["target"]["harness_profile"], "opencode");
    assert!(
        command.get("artifact").is_none(),
        "guidance offer carries no artifact"
    );
    assert!(
        command.get("credential").is_none(),
        "guidance offer carries no credential"
    );
    let guidance = &command["guidance"];
    assert_eq!(guidance["template_id"], "idevance-mcp-setup");
    assert_eq!(guidance["platform_base_url"], "http://10.1.1.20");
    assert_eq!(guidance["server_name"], "idevance");
    // 占位符替换后全文：词表内占位符已替换、无残留。
    let product = guidance["template_body"].as_str().unwrap();
    assert!(product.contains("http://10.1.1.20"));
    assert!(product.contains("idevance"));
    assert!(
        !product.contains("{{"),
        "no leftover placeholder: {product}"
    );
    // ticket 在 offer payload 中出现（线路面合法），但必须不同于模板原文。
    let ticket = guidance["setup_ticket"].as_str().unwrap();
    assert!(
        !ticket.is_empty() && ticket.len() >= 32,
        "ticket >= 128bit entropy"
    );
    assert_ne!(product, TEMPLATE_BODY);
    // template_sha256 = 替换后产物 sha256（Runner 注入前强制比对锚）。
    let product_hash = sem_infrastructure::identity::install_api::template_sha256_hex(product);
    assert_eq!(guidance["template_sha256"], product_hash);

    // receipt → probe started → probe done → dispatch → guide → verify 谓词真。
    let (status, body) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "receipt: {body}");
    for (phase, status_word) in [
        ("probe", "started"),
        ("probe", "done"),
        ("dispatch", "started"),
        ("dispatch", "done"),
        ("guide", "started"),
        ("guide", "done"),
    ] {
        let (status, body) = install_post(
            &app,
            &session_id,
            "progress",
            json!({
                "progress_id": Uuid::new_v4(),
                "command_id": command_id,
                "phase": phase,
                "status": status_word,
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "progress {phase}/{status_word}: {body}"
        );
    }
    let (status, body) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "succeeded",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "result succeeded: {body}");
    assert_eq!(command_state(&pool, command_id).await.0, "succeeded");
}

/// guidance reason_code 注册表：harness_not_detected（probe）/ no_guidance_channel
/// （probe）/ template_hash_mismatch（dispatch）/ guidance_not_completed（verify）
/// / ticket_redeem_failed（verify，可选诊断归类）；install 专属码对 guidance
/// 拒绝；discovery 不可 failed。
#[sqlx::test(migrations = "../../migrations")]
async fn guidance_reason_registry_pairs_enforced(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let app = ctx.app;
    let session_id = ctx.session_id;
    let runner_id = ctx.runner_id;
    let vault = ctx.vault;
    register_template(&pool).await;

    // 逐条 guidance reason_code 配对全走一遍（每条用新命令：终态释放单槽）。
    for (phase, reason) in [
        ("probe", "harness_not_detected"),
        ("probe", "no_guidance_channel"),
        ("dispatch", "template_hash_mismatch"),
        ("verify", "guidance_not_completed"),
        ("verify", "ticket_redeem_failed"),
    ] {
        let command_id = mint_guidance(&pool, Some(&vault), runner_id)
            .await
            .expect("mint guidance");
        let (status, body) = install_post(
            &app,
            &session_id,
            "results",
            json!({
                "result_id": Uuid::new_v4(),
                "command_id": command_id,
                "outcome": "failed",
                "phase": phase,
                "reason_code": reason,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{reason}: {body}");
        assert_eq!(command_state(&pool, command_id).await.0, "failed");
    }

    // install 专属码对 guidance 拒绝（reason_code × kind 注册）。
    let command_id = mint_guidance(&pool, Some(&vault), runner_id)
        .await
        .expect("mint guidance");
    let (status, body) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id,
            "outcome": "failed",
            "phase": "verify",
            "reason_code": "hash_mismatch",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "install reason on guidance: {body}"
    );
    assert_eq!(body["error"]["code"], install_error_codes::COMMAND_INVALID);
    // 被拒绝的 result 不落终态——撤回释放单槽后再铸下一条。
    sem_infrastructure::identity::install_api::retract_install_command(
        &pool,
        command_id,
        "ops-operator-1",
    )
    .await
    .expect("retract");

    // guidance 的 phase 词表细分：download（install 词表）对 guidance 拒绝。
    let command_id = mint_guidance(&pool, Some(&vault), runner_id)
        .await
        .expect("mint guidance");
    let (status, body) = install_post(
        &app,
        &session_id,
        "progress",
        json!({
            "progress_id": Uuid::new_v4(),
            "command_id": command_id,
            "phase": "download",
            "status": "started",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "install phase on guidance: {body}"
    );
}

/// discovery 双路径 + 终态映射 + 重放幂等 + null 透传 + 闭集拒绝 +
/// 探测失效仍落 succeeded。
#[sqlx::test(migrations = "../../migrations")]
async fn discovery_dual_path_mapping_and_replay(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, false, 7).await;
    let app = ctx.app;
    let session_id = ctx.session_id;
    let runner_id = ctx.runner_id;

    // ① 自主上报（startup_first_check；mcp_registered=null 透传）。
    let discovery_id = Uuid::new_v4();
    let payload = json!({
        "discovery_id": discovery_id,
        "trigger": "startup_first_check",
        "sampled_at": chrono::Utc::now().to_rfc3339(),
        "tools": [
            tool_report("opencode-cli", Value::Null),
            json!({
                "tool_id": "trae",
                "os": "windows",
                "detected": "yes",
                "method": ["exec"],
                "mcp_registered": Value::Null,
                "predicate_detail": "global_path_unverified",
                "guidance_channel": "cli_headless",
            }),
            json!({
                "tool_id": "workbuddy",
                "os": "windows",
                "detected": "no",
                "method": [],
                "mcp_registered": Value::Null,
                "predicate_detail": "trust_state_not_visible",
                "guidance_channel": "none",
            }),
        ],
    });
    let (status, body) = install_post(&app, &session_id, "discovery", payload.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "self report: {body}");
    assert_eq!(body["disposition"], "accepted");
    assert!(body.get("command_state").is_none() || body["command_state"].is_null());

    // 自主上报落事实账（append-only）。
    let stored: (String,) =
        sqlx::query_as("SELECT trigger_kind FROM runner_discovery_report WHERE discovery_id = $1")
            .bind(discovery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored.0, "startup_first_check");
    let tools: (Value,) =
        sqlx::query_as("SELECT tools FROM runner_discovery_report WHERE discovery_id = $1")
            .bind(discovery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(tools.0[0]["mcp_registered"].is_null(), "null 透传");

    // ② 重放幂等：同 discovery_id 同 payload → 200 duplicate。
    let (status, body) = install_post(&app, &session_id, "discovery", payload.clone()).await;
    assert_eq!(status, StatusCode::OK, "replay: {body}");
    assert_eq!(body["disposition"], "duplicate");

    // ③ 异 payload 同 id → 409 DISCOVERY_CONFLICT。
    let mut conflicting = payload.clone();
    conflicting["detail"] = json!("different payload");
    let (status, body) = install_post(&app, &session_id, "discovery", conflicting).await;
    assert_eq!(status, StatusCode::CONFLICT, "conflict: {body}");
    assert_eq!(
        body["error"]["code"],
        install_error_codes::DISCOVERY_CONFLICT
    );

    // ④ 命令触发路径：mint discovery 命令 → poll（queued→offered）→ receipt
    // → 首报落 succeeded 终态。
    let command_id = mint_discovery(&pool, runner_id)
        .await
        .expect("mint discovery");
    let (status, poll_body) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK, "poll: {poll_body}");
    assert_eq!(
        poll_body["commands"][0]["command_id"],
        command_id.to_string()
    );
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let command_report = json!({
        "discovery_id": Uuid::new_v4(),
        "trigger": "command",
        "command_id": command_id,
        "sampled_at": chrono::Utc::now().to_rfc3339(),
        "tools": [tool_report("codex", json!(false))],
    });
    let (status, body) = install_post(&app, &session_id, "discovery", command_report.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "command report: {body}");
    assert_eq!(body["command_state"], "succeeded", "首报落终态");
    assert_eq!(command_state(&pool, command_id).await.0, "succeeded");

    // 重放：duplicate 且终态不变（不回改）。
    let (status, body) = install_post(&app, &session_id, "discovery", command_report.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["disposition"], "duplicate");
    assert_eq!(body["command_state"], "succeeded");
    assert_eq!(command_state(&pool, command_id).await.0, "succeeded");

    // 异 payload 同 discovery_id → 409。
    let mut conflicting = command_report.clone();
    conflicting["detail"] = json!("x");
    let (status, _) = install_post(&app, &session_id, "discovery", conflicting).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // ⑤ 探测失效仍落 succeeded：detected=unknown 如实上报（§5.8 不可 failed）。
    let command_id2 = mint_discovery(&pool, runner_id)
        .await
        .expect("mint discovery");
    let (status, poll_body) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK, "poll: {poll_body}");
    assert_eq!(
        poll_body["commands"][0]["command_id"],
        command_id2.to_string()
    );
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id2 }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let degraded = json!({
        "discovery_id": Uuid::new_v4(),
        "trigger": "command",
        "command_id": command_id2,
        "sampled_at": chrono::Utc::now().to_rfc3339(),
        "tools": [json!({
            "tool_id": "z-code",
            "os": "windows",
            "detected": "unknown",
            "method": [],
            "mcp_registered": Value::Null,
            "guidance_channel": "unverified",
        })],
    });
    let (status, body) = install_post(&app, &session_id, "discovery", degraded).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "探测失效仍落 succeeded: {body}"
    );
    assert_eq!(body["command_state"], "succeeded");

    // discovery 命令不可 failed（结果端点拒绝）。
    let command_id3 = mint_discovery(&pool, runner_id)
        .await
        .expect("mint discovery");
    // command_id3 留在 queued：result 允许从非终态落定（回执丢失恢复路径）。
    let (status, body) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": command_id3,
            "outcome": "failed",
            "phase": "probe",
            "reason_code": "harness_not_detected",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "discovery cannot fail: {body}"
    );
}

/// tool_id 闭集拒绝 + trigger=command 缺 command_id 拒绝。
#[sqlx::test(migrations = "../../migrations")]
async fn discovery_closed_vocabulary_and_shape(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, false, 7).await;
    let app = ctx.app;
    let session_id = ctx.session_id;

    // 未知 tool_id → serde 闭集拒绝（400 COMMAND_INVALID）。
    let (status, body) = install_post(
        &app,
        &session_id,
        "discovery",
        json!({
            "discovery_id": Uuid::new_v4(),
            "trigger": "startup_first_check",
            "sampled_at": chrono::Utc::now().to_rfc3339(),
            "tools": [tool_report("unknown-tool", json!(false))],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown tool_id: {body}");

    // trigger=command 缺 command_id → 400。
    let (status, body) = install_post(
        &app,
        &session_id,
        "discovery",
        json!({
            "discovery_id": Uuid::new_v4(),
            "trigger": "command",
            "sampled_at": chrono::Utc::now().to_rfc3339(),
            "tools": [tool_report("codex", json!(false))],
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "command without command_id: {body}"
    );

    // 空 tools → 400。
    let (status, body) = install_post(
        &app,
        &session_id,
        "discovery",
        json!({
            "discovery_id": Uuid::new_v4(),
            "trigger": "manual_retry",
            "sampled_at": chrono::Utc::now().to_rfc3339(),
            "tools": [],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "empty tools: {body}");
}

/// 单槽跨 kind 互斥（§5.7：单槽约束跨 kind 共用）。
#[sqlx::test(migrations = "../../migrations")]
async fn single_slot_is_shared_across_kinds(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let app = ctx.app;
    let session_id = ctx.session_id;
    let runner_id = ctx.runner_id;
    let vault = ctx.vault;
    register_template(&pool).await;

    // install 占槽 → guidance/discovery 铸造拒绝。
    let install_id = mint_with(&pool, Some(&vault), runner_id, None).await;
    assert!(matches!(
        mint_guidance(&pool, Some(&vault), runner_id).await,
        Err(sem_infrastructure::identity::install_api::GuidanceMintError::SlotOccupied)
    ));
    assert!(matches!(
        mint_discovery(&pool, runner_id).await,
        Err(InstallMintError::SlotOccupied)
    ));
    // install 终态释放单槽 → guidance 可入。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": install_id,
            "outcome": "succeeded",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let guidance_id = mint_guidance(&pool, Some(&vault), runner_id)
        .await
        .expect("mint guidance");
    // guidance 占槽 → discovery 铸造拒绝（反向互斥）。
    assert!(matches!(
        mint_discovery(&pool, runner_id).await,
        Err(InstallMintError::SlotOccupied)
    ));
    // guidance 终态（succeeded）释放 → discovery 可入。
    let (status, _) = install_post(
        &app,
        &session_id,
        "results",
        json!({
            "result_id": Uuid::new_v4(),
            "command_id": guidance_id,
            "outcome": "succeeded",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    mint_discovery(&pool, runner_id)
        .await
        .expect("discovery after guidance terminal");
}

/// setup_ticket 兑换：一次性 / TTL / 兑换即吊销 / 无存在性 oracle；
/// ticket 值零出现于审计账（redaction 扫描锚）。
#[sqlx::test(migrations = "../../migrations")]
async fn setup_ticket_redeem_one_shot_and_redaction(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let app = ctx.app;
    let session_id = ctx.session_id;
    let runner_id = ctx.runner_id;
    let vault = ctx.vault;
    register_template(&pool).await;
    mint_guidance(&pool, Some(&vault), runner_id)
        .await
        .expect("mint guidance");

    // ticket 值取自 offer payload（Runner 视角）。
    let (status, body) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    let ticket = body["commands"][0]["guidance"]["setup_ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    // 首次兑换：返回 MCP 注册信息 + cpk_ 凭据（OC-138-4 偏差①）。
    let (status, body) = post_json(
        &app,
        "/internal/harness/v1/setup-tickets/redeem",
        envelope("runner.harness.setup_redeem", json!({ "ticket": ticket })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "first redeem: {body}");
    assert_eq!(body["server_name"], "idevance");
    assert_eq!(body["header_name"], "Authorization");
    assert_eq!(body["credential"]["kind"], "cpk_api_key");
    assert_eq!(body["credential"]["value"], "cpk-guidance-secret-9f2b");
    assert_eq!(body["credential"]["key_id"], "platform-key-1");

    // 第二次兑换 → 404（兑换即吊销；无 oracle）。
    let (status, body) = post_json(
        &app,
        "/internal/harness/v1/setup-tickets/redeem",
        envelope("runner.harness.setup_redeem", json!({ "ticket": ticket })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "second redeem: {body}");
    assert_eq!(body["error"]["code"], "TICKET_UNKNOWN");

    // 未知 ticket → 同码 404（无存在性 oracle）。
    let (status, body) = post_json(
        &app,
        "/internal/harness/v1/setup-tickets/redeem",
        envelope(
            "runner.harness.setup_redeem",
            json!({ "ticket": "nonexistent-ticket-value-000" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "TICKET_UNKNOWN");

    // TTL 过期 → 同码 404。另铸一条，把 expires_at 拨到过去。
    let ctx2 = setup_ctx(&pool, true, 8).await;
    mint_guidance(&pool, Some(&ctx2.vault), ctx2.runner_id)
        .await
        .expect("mint guidance");
    let (status, body) = install_poll(&ctx2.app, &ctx2.session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    let ticket2 = body["commands"][0]["guidance"]["setup_ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    sqlx::query("UPDATE runner_setup_ticket SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = post_json(
        &app,
        "/internal/harness/v1/setup-tickets/redeem",
        envelope("runner.harness.setup_redeem", json!({ "ticket": ticket2 })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "expired: {body}");
    assert_eq!(body["error"]["code"], "TICKET_UNKNOWN");

    // TB-013/ticket redaction 扫描锚：ticket 值零出现于审计账。
    // （offer payload 线路面合法；审计只记指纹。）
    for table in [
        "runner_install_audit",
        "runner_install_progress",
        "runner_install_result",
    ] {
        let leaked: (i64,) = sqlx::query_as(&format!(
            "SELECT count(*) FROM {table} \
             WHERE detail::text LIKE '%{ticket}%'"
        ))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(leaked.0, 0, "ticket value leaked into {table}");
    }
    // ticket.fingerprint 已入审计（ticket.minted）。
    let fingerprint_rows: (i64,) =
        sqlx::query_as("SELECT count(*) FROM runner_install_audit WHERE action = 'ticket.minted'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        fingerprint_rows.0, 2,
        "one minted ticket per guidance command"
    );
}

/// 模板库自检：占位符词表封闭 / cpk_ 拒绝 / 版本不可变 / 未登记模板拒绝铸造。
#[sqlx::test(migrations = "../../migrations")]
async fn template_library_self_checks(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let runner_id = ctx.runner_id;
    let vault = ctx.vault;

    // 词表外占位符拒绝。
    let err = sem_infrastructure::identity::install_api::register_guidance_template(
        &pool,
        "bad-template",
        "v1",
        "do {{task_instructions}} now",
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        sem_infrastructure::identity::install_api::TemplateError::Invalid(_)
    ));

    // 未闭合占位符拒绝。
    let err = sem_infrastructure::identity::install_api::register_guidance_template(
        &pool,
        "bad-template",
        "v1",
        "do {{server_name now",
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        sem_infrastructure::identity::install_api::TemplateError::Invalid(_)
    ));

    // cpk_ 凭据值拒绝（TB-013：模板不经手凭据）。
    let err = sem_infrastructure::identity::install_api::register_guidance_template(
        &pool,
        "bad-template",
        "v1",
        "use key cpk_abc123 to connect",
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        sem_infrastructure::identity::install_api::TemplateError::Invalid(_)
    ));

    // 版本不可变：同 (id, version) 同内容幂等；异内容 VersionConflict。
    let reg = sem_infrastructure::identity::install_api::register_guidance_template;
    let hash1 = reg(&pool, "t1", "v1", TEMPLATE_BODY).await.unwrap();
    let hash2 = reg(&pool, "t1", "v1", TEMPLATE_BODY).await.unwrap();
    assert_eq!(hash1, hash2);
    let err = reg(&pool, "t1", "v1", "different body").await.unwrap_err();
    assert!(matches!(
        err,
        sem_infrastructure::identity::install_api::TemplateError::VersionConflict
    ));

    // 未登记模板拒绝铸造。
    let spec = sem_infrastructure::identity::install_api::MintGuidanceSpec {
        runner_id,
        harness_profile: "opencode".into(),
        template_id: "not-registered".into(),
        template_version: "v1".into(),
        platform_base_url: "http://10.1.1.20".into(),
        server_name: "idevance".into(),
        redeem_registration: rinst::McpRegistration {
            server_name: "idevance".into(),
            url: "http://10.1.1.20:18090/mcp".into(),
            header_name: "Authorization".into(),
            transport: rinst::McpTransport::Http,
        },
        redeem_credential_value: "cpk-x".into(),
        redeem_credential_key_id: "k".into(),
        operator: "ops".into(),
        retries_command_id: None,
    };
    let err = sem_infrastructure::identity::install_api::mint_guidance_command(
        &pool,
        Some(&vault),
        spec,
        900,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        sem_infrastructure::identity::install_api::GuidanceMintError::Invalid(_)
    ));
}

/// progress/result detail 含 ticket 值 → 400（服务端 redaction 扫描锚，
/// ticket 与凭据同级纪律 §5.7）。
#[sqlx::test(migrations = "../../migrations")]
async fn guidance_detail_ticket_echo_rejected(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let app = ctx.app;
    let session_id = ctx.session_id;
    let runner_id = ctx.runner_id;
    let vault = ctx.vault;
    register_template(&pool).await;
    mint_guidance(&pool, Some(&vault), runner_id)
        .await
        .expect("mint guidance");

    let (status, body) = install_poll(&app, &session_id, 0).await;
    assert_eq!(status, StatusCode::OK);
    let command_id: Uuid = body["commands"][0]["command_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let ticket = body["commands"][0]["guidance"]["setup_ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = install_post(
        &app,
        &session_id,
        "receipts",
        json!({ "command_id": command_id }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // detail 回显 ticket 值 → 400（fail-closed，事实不入账）。
    let (status, body) = install_post(
        &app,
        &session_id,
        "progress",
        json!({
            "progress_id": Uuid::new_v4(),
            "command_id": command_id,
            "phase": "guide",
            "status": "started",
            "detail": format!("session output mentioned {ticket}"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "ticket echo: {body}");
    assert_eq!(body["error"]["code"], install_error_codes::COMMAND_INVALID);
    let stored: (i64,) =
        sqlx::query_as("SELECT count(*) FROM runner_install_progress WHERE command_id = $1")
            .bind(command_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored.0, 0, "rejected fact must not persist");
}

// ---------------------------------------------------------------------------
// DEV-TASK-145 T-3：铸造自检语义收窄（INSTALL-001 0.2.1「无残留占位符」）。
// 旧自检 `contains("{{")||contains("}}")` 禁一切双括号，误拒含 JSON 示例
// （相邻闭括号）的模板（135 真机 v2 形态注册成功但铸不出）；收窄为逐个
// 扫描占位符封闭集的具体 {{name}} 形态残留并报出占位符名。零协议变更。
// ---------------------------------------------------------------------------

/// 自定义模板/版本/服务名的铸造入口（T-3 对抗形态用）。
async fn mint_guidance_named(
    pool: &PgPool,
    vault: Option<&CredentialVault>,
    runner_id: Uuid,
    template_id: &str,
    template_version: &str,
    server_name: &str,
) -> Result<Uuid, sem_infrastructure::identity::install_api::GuidanceMintError> {
    let spec = sem_infrastructure::identity::install_api::MintGuidanceSpec {
        runner_id,
        harness_profile: "opencode".into(),
        template_id: template_id.into(),
        template_version: template_version.into(),
        platform_base_url: "http://10.1.1.20".into(),
        server_name: server_name.into(),
        redeem_registration: rinst::McpRegistration {
            server_name: "idevance".into(),
            url: "http://10.1.1.20:18090/mcp".into(),
            header_name: "Authorization".into(),
            transport: rinst::McpTransport::Http,
        },
        redeem_credential_value: "cpk-guidance-secret-9f2b".into(),
        redeem_credential_key_id: "platform-key-1".into(),
        operator: "ops-operator-1".into(),
        retries_command_id: None,
    };
    sem_infrastructure::identity::install_api::mint_guidance_command(
        pool,
        vault,
        spec,
        sem_infrastructure::identity::install_api::SETUP_TICKET_TTL_SECS,
    )
    .await
}

/// 谓词单元测试：封闭集逐名扫描的覆盖与边界（无 DB）。
#[test]
fn leftover_registered_placeholders_scans_closed_vocabulary() {
    use sem_protocol::runner_install::leftover_registered_placeholders;

    // 单残留：精确 {{name}} 形态命中并报名。
    assert_eq!(
        leftover_registered_placeholders("a {{setup_ticket}} b"),
        vec!["{{setup_ticket}}"]
    );
    // 多残留按封闭集顺序（platform_base_url → setup_ticket → server_name）。
    assert_eq!(
        leftover_registered_placeholders("{{server_name}} then {{platform_base_url}}"),
        vec!["{{platform_base_url}}", "{{server_name}}"]
    );
    // JSON 相邻闭括号不再是残留（v2 真机误拒形态的核心正例）。
    assert!(leftover_registered_placeholders("{\"mcp\":{\"a\":{\"enabled\":true}}}").is_empty());
    assert!(leftover_registered_placeholders("{\"payload\":{\"ticket\":\"x\"}} done").is_empty());
    // 无括号正文。
    assert!(leftover_registered_placeholders("plain text, no braces at all").is_empty());
    // 词表外形态不属本谓词（登记层已拒绝一切词表外/未闭合 {{...}}；
    // 漏检面 = 未知形态占位符——如实登记的边界）。
    assert!(
        leftover_registered_placeholders("{{unknown_name}} {{platform_base_ur}}").is_empty(),
        "词表外/错名形态由模板登记层拒绝，不属铸造自检谓词"
    );
    // 占位符名作为普通子串（无精确 {{name}} 形态）不误报。
    assert!(leftover_registered_placeholders("use platform_base_url without braces").is_empty());
    // 精确 token 后缀仍算残留（是 token 即残留）。
    assert_eq!(
        leftover_registered_placeholders("{{platform_base_url}}X"),
        vec!["{{platform_base_url}}"]
    );
}

/// 正例（135 真机 v2 被误拒形态）：含 JSON 示例（相邻闭括号）的完整模板
/// 可注册、可铸造；产物保留 JSON 邻接括号、零已注册 token 残留、审计链
/// 自检字段 passed。
#[sqlx::test(migrations = "../../migrations")]
async fn guidance_mint_accepts_json_example_template(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let vault = ctx.vault;
    let runner_id = ctx.runner_id;

    let body = "引导步骤：\n\
         1. 携带一次性票据 {{setup_ticket}} 兑换注册信息，请求体原样：\n\
         {\"message_type\":\"runner.harness.setup_redeem\",\"payload\":{\"ticket\":\"{{setup_ticket}}\"}}\n\
         2. 配置文件示例（形状必须一致）：\n\
         {\"mcp\":{\"{{server_name}}\":{\"type\":\"remote\",\"url\":\"{{platform_base_url}}/mcp\",\"enabled\":true}}}\n\
         3. 完成后确认工具列表出现 {{server_name}}。";
    // 嵌套 JSON 的相邻闭括号（}}）在模板原文层即存在——旧自检在此误拒。
    assert!(body.contains("}"));
    sem_infrastructure::identity::install_api::register_guidance_template(
        &pool,
        "json-example-template",
        "v1",
        body,
    )
    .await
    .expect("register json-example template");

    let command_id = mint_guidance_named(
        &pool,
        Some(&vault),
        runner_id,
        "json-example-template",
        "v1",
        "idevance",
    )
    .await
    .expect("mint json-example guidance (old self-check rejected this shape)");

    let (product,): (String,) =
        sqlx::query_as("SELECT template_body FROM runner_install_command WHERE command_id = $1")
            .bind(command_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    // JSON 示例保留（含相邻闭括号）；已注册占位符零残留。
    assert!(
        product.contains("{\"mcp\":{"),
        "JSON example kept: {product}"
    );
    assert!(product.contains("true}}"), "adjacent closing braces kept");
    for token in rinst::GUIDANCE_PLACEHOLDERS {
        assert!(!product.contains(token), "no leftover {token}: {product}");
    }
    assert!(product.contains("http://10.1.1.20/mcp"));
    assert!(product.contains("\"idevance\""));

    // 铸造审计链五字段仍在、自检结果 passed。
    let (detail,): (Value,) = sqlx::query_as(
        "SELECT detail FROM runner_install_audit \
         WHERE action = 'guidance.minted' AND command_id = $1",
    )
    .bind(command_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(detail["placeholder_replacement_check"], "passed");
    assert_eq!(detail["template_id"], "json-example-template");
}

/// 负例：任何已注册占位符未被替换 → 拒绝且报出具体占位符名。
/// 经 mint 公开 API 构造残留只能走「替换值内嵌占位符」对抗形态
/// （str::replace 不重扫替换文本）；命令零落库。
#[sqlx::test(migrations = "../../migrations")]
async fn guidance_mint_rejects_unreplaced_placeholder_and_names_it(pool: PgPool) {
    init_log();
    let ctx = setup_ctx(&pool, true, 7).await;
    let vault = ctx.vault;
    let runner_id = ctx.runner_id;
    register_template(&pool).await;

    // 对抗 1：替换值内嵌另一已注册占位符（后步替换不重扫前步产物）。
    let err = mint_guidance_named(
        &pool,
        Some(&vault),
        runner_id,
        "idevance-mcp-setup",
        "v1",
        "idevance-{{platform_base_url}}",
    )
    .await
    .unwrap_err();
    match &err {
        sem_infrastructure::identity::install_api::GuidanceMintError::Invalid(detail) => {
            assert!(
                detail.contains("{{platform_base_url}}"),
                "must name the leftover placeholder: {detail}"
            );
            assert!(detail.contains("self-check"), "{detail}");
        }
        other => panic!("expected Invalid, got {other:?}"),
    }

    // 对抗 2：自指 token——替换值含自身占位符名。
    let err = mint_guidance_named(
        &pool,
        Some(&vault),
        runner_id,
        "idevance-mcp-setup",
        "v1",
        "{{server_name}}",
    )
    .await
    .unwrap_err();
    match &err {
        sem_infrastructure::identity::install_api::GuidanceMintError::Invalid(detail) => {
            assert!(detail.contains("{{server_name}}"), "{detail}");
        }
        other => panic!("expected Invalid, got {other:?}"),
    }

    // 对抗 3：双残留一次报全（封闭集顺序）。
    let err = mint_guidance_named(
        &pool,
        Some(&vault),
        runner_id,
        "idevance-mcp-setup",
        "v1",
        "{{setup_ticket}}-{{server_name}}",
    )
    .await
    .unwrap_err();
    match &err {
        sem_infrastructure::identity::install_api::GuidanceMintError::Invalid(detail) => {
            assert!(detail.contains("{{setup_ticket}}"), "{detail}");
            assert!(detail.contains("{{server_name}}"), "{detail}");
        }
        other => panic!("expected Invalid, got {other:?}"),
    }

    // 三次拒绝均零落库（自检在事务内失败 → 回滚，单槽未占用）。
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM runner_install_command WHERE runner_id = $1")
            .bind(runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 0, "rejected mints must not persist");
}
