//! SEM / Runner 双向密钥轮换 V1 集成测试（真 PostgreSQL + 真 HTTP 路由 + 真 Ed25519）。
//!
//! A（Runner 主动换钥）：一次性凭证的绑定 / 一次性 / 取代 / 跨 Runner 隔离；
//! 连续多轮轮换后旧钥全部失效、RunnerId/ComputerId 不变。
//! B（SEM 主动换钥）：announce → verify 响应投递（旧钥签名通知）→ Runner
//! 签名 ack → status；错误签名/错误 nonce/未知通知/已关闭通知的确定性拒绝。
//!
//! 任务书第 9 节对应：错误身份拒绝、错误版本拒绝、凭证隔离、幂等重试、
//! 并发单一成功（见 runner_identity_auth_rotation）、审计正确、
//! SEM→Runner 完整轮换、同一身份多次轮换、旧公钥不能继续认证。

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

use sem_application::identity::{
    announce_sem_key_rotation, issue_enrollment, AnnounceSemKeyRotationCommand,
    IssueEnrollmentCommand,
};
use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
    Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
use sem_protocol::{
    ChallengeEnvelope, RotationTranscriptFields, SemKeyRotationAckFields,
    SemKeyRotationNoticeFields,
};

const AUTHORITY: &str = "sem.internal:8080";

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
        "sem-mutual-rot-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json")).expect("service key")
}

fn runner_router_with_key(pool: PgPool, key: Arc<ServiceIdentityKey>) -> axum::Router {
    runner_router_with_authority(pool, key, AUTHORITY)
}

fn runner_router_with_authority(
    pool: PgPool,
    key: Arc<ServiceIdentityKey>,
    authority: &'static str,
) -> axum::Router {
    let canonical = CanonicalAuthority::parse(authority).expect("authority");
    let state = RunnerChannelState {
        mode: ChannelMode::Https,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".to_string()),
        authority: Some(canonical),
        ports: Arc::new(test_ports(key)),
        pool,
    };
    sem_infrastructure::identity::router(Arc::new(state))
}

async fn post_json(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("host", AUTHORITY)
        .header(
            "x-sem-trusted-ingress-token",
            "test-ingress-token-0123456789abcdef",
        )
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.expect("respond");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn envelope_from(value: &Value) -> ChallengeEnvelope {
    serde_json::from_value(value["envelope"].clone()).expect("envelope")
}

fn sign_auth(envelope: &ChallengeEnvelope, authority: &str, key: &SigningKey) -> String {
    let bytes = sem_protocol::auth_signed_bytes(envelope, authority, None).expect("bytes");
    STANDARD.encode(key.sign(&bytes).to_bytes())
}

fn sign_rotation(
    envelope: &ChallengeEnvelope,
    authority: &str,
    rotation: &RotationTranscriptFields,
    key: &SigningKey,
) -> String {
    let bytes =
        sem_protocol::auth_signed_bytes(envelope, authority, Some(rotation)).expect("bytes");
    STANDARD.encode(key.sign(&bytes).to_bytes())
}

/// 注册一台 Runner（真 redeem 通道），返回 (computer_id, runner_id, K1)。
async fn enroll_runner(
    pool: &PgPool,
    key: &Arc<ServiceIdentityKey>,
) -> (uuid::Uuid, uuid::Uuid, SigningKey) {
    let ports = Arc::new(test_ports(Arc::clone(key)));
    let mut tx = PgIdentityTx::begin(pool).await.expect("tx");
    let issued = issue_enrollment(
        &mut tx,
        &ports,
        IssueEnrollmentCommand {
            display_name: "mutual-rot-it".into(),
            operator: "it".into(),
            ttl_seconds: None,
        },
    )
    .await
    .expect("issue");
    tx.commit().await.expect("commit");

    let k1 = SigningKey::from_bytes(&[0x42; 32]);
    let app = runner_router_with_key(pool.clone(), Arc::clone(key));
    let body = json!({
        "message_type": "runner.enrollment.redeem",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "computer_id": issued.computer_id,
            "enrollment_code": issued.code,
            "public_key": STANDARD.encode(k1.verifying_key().to_bytes()),
            "algorithm": "ed25519",
            "runner_metadata": {}
        }
    });
    let (status, result) = post_json(&app, "/internal/runner/v1/enrollments/redeem", body).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let runner_id: uuid::Uuid = result["runner_id"].as_str().unwrap().parse().unwrap();
    (issued.computer_id, runner_id, k1)
}

async fn request_auth_challenge(
    app: &axum::Router,
    computer_id: uuid::Uuid,
    purpose: &str,
) -> (StatusCode, Value) {
    post_json(
        app,
        "/internal/runner/v1/auth/challenges",
        json!({
            "message_type": "runner.auth.challenge",
            "schema_version": 1,
            "request_id": uuid::Uuid::new_v4(),
            "payload": { "computer_id": computer_id, "purpose": purpose }
        }),
    )
    .await
}

/// 换钥凭证签发（真 HTTP 通道）。
async fn request_rotation_credential(
    app: &axum::Router,
    computer_id: uuid::Uuid,
    current_key: &SigningKey,
    new_public_key: &str,
    request_id: uuid::Uuid,
) -> String {
    let (_, challenge) = request_auth_challenge(app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: new_public_key.to_string(),
        new_key_version: envelope.key_version + 1,
    };
    let body = json!({
        "message_type": "runner.key.rotation_request",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "runner_id": envelope.runner_id,
            "current_key_version": envelope.key_version,
            "new_public_key": rotation.new_public_key,
            "new_key_version": rotation.new_key_version,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, current_key)
        }
    });
    let (status, result) = post_json(app, "/internal/runner/v1/keys/rotation-requests", body).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    result["rotation_credential"].as_str().unwrap().to_string()
}

/// 完整的 Runner 主动换钥（凭证申请 + 切换），返回切换结果。
async fn full_runner_rotation(
    app: &axum::Router,
    computer_id: uuid::Uuid,
    current_key: &SigningKey,
    new_public_key: &str,
) -> Value {
    let request_id = uuid::Uuid::new_v4();
    let credential =
        request_rotation_credential(app, computer_id, current_key, new_public_key, request_id)
            .await;
    let (_, challenge) = request_auth_challenge(app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: new_public_key.to_string(),
        new_key_version: envelope.key_version + 1,
    };
    let body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": new_public_key,
            "new_key_version": envelope.key_version + 1,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, current_key),
            "rotation_credential": credential
        }
    });
    let (status, result) = post_json(app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    result
}

/// 管理员 announce 一次 SEM Service Key 轮换（假 staged 钥材料）。
async fn announce_rotation(
    pool: &PgPool,
    key: &Arc<ServiceIdentityKey>,
    new_key_id: &str,
) -> (uuid::Uuid, u64) {
    let ports = Arc::new(test_ports(Arc::clone(key)));
    let mut tx = PgIdentityTx::begin(pool).await.expect("tx");
    let outcome = announce_sem_key_rotation(
        &mut tx,
        &ports,
        AnnounceSemKeyRotationCommand {
            old_key_id: key.key_id().to_string(),
            new_key_id: new_key_id.to_string(),
            new_public_key: [0x5B; 32],
            operator: "ops-admin".into(),
            ttl_seconds: None,
        },
    )
    .await
    .expect("announce");
    tx.commit().await.expect("commit");
    (outcome.notice_id, outcome.service_key_version)
}

/// announce 必须拒绝与当前进程实际签名钥不一致的 old_key_id。
#[sqlx::test(migrations = "../../migrations")]
async fn sem_rotation_announce_rejects_mismatched_signer_key_id(pool: PgPool) {
    let key = service_key();
    let ports = Arc::new(test_ports(Arc::clone(&key)));
    let mut tx = PgIdentityTx::begin(&pool).await.expect("tx");
    let result = announce_sem_key_rotation(
        &mut tx,
        &ports,
        AnnounceSemKeyRotationCommand {
            old_key_id: "not-the-running-signer".into(),
            new_key_id: "sem-identity-next1".into(),
            new_public_key: [0x5B; 32],
            operator: "ops-admin".into(),
            ttl_seconds: None,
        },
    )
    .await;
    assert!(result.is_err(), "mismatched old_key_id must fail closed");
    tx.rollback().await.expect("rollback");
}

/// Runner 认证一次并返回（assertion 结果, 通知若投递）。
async fn authenticate(
    app: &axum::Router,
    computer_id: uuid::Uuid,
    key: &SigningKey,
) -> (Value, Option<Value>) {
    let (_, challenge) = request_auth_challenge(app, computer_id, "authenticate").await;
    let envelope = envelope_from(&challenge);
    let verify = json!({
        "message_type": "runner.auth.verify",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "signature": sign_auth(&envelope, AUTHORITY, key)
        }
    });
    let (status, result) = post_json(app, "/internal/runner/v1/auth/verifications", verify).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let notice = if result["sem_key_rotation"].is_null() {
        None
    } else {
        Some(result["sem_key_rotation"].clone())
    };
    (result, notice)
}

// ---------------------------------------------------------------------------
// A：Runner 主动换钥 —— 凭证绑定 / 一次性 / 取代 / 隔离 / 连续轮换
// ---------------------------------------------------------------------------

/// 凭证绑定新公钥：换一把新钥重签名也过不了绑定校验。
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_credential_binds_new_public_key(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let request_id = uuid::Uuid::new_v4();
    let requested_pk = STANDARD.encode(SigningKey::from_bytes(&[0x66; 32]).verifying_key());
    let credential =
        request_rotation_credential(&app, computer_id, &k1, &requested_pk, request_id).await;

    // 提交时换了一个不同的新公钥（签名对其有效），但凭证绑定的是原公钥。
    let other_pk = STANDARD.encode(SigningKey::from_bytes(&[0x77; 32]).verifying_key());
    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: other_pk.clone(),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": other_pk,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1),
            "rotation_credential": credential
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"]["code"], "ROTATION_CREDENTIAL_INVALID");
}

/// 凭证跨 Runner 隔离：Runner A 的凭证不能授权 Runner B 的轮换。
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_credential_is_runner_bound(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_a, _, k_a) = enroll_runner(&pool, &key).await;
    let (computer_b, _, k_b) = enroll_runner(&pool, &key).await;

    let pk_a = STANDARD.encode(SigningKey::from_bytes(&[0x31; 32]).verifying_key());
    let cred_a =
        request_rotation_credential(&app, computer_a, &k_a, &pk_a, uuid::Uuid::new_v4()).await;

    // B 用自己的 challenge + 自己的签名 + A 的凭证 → 绑定不符。
    let request_id_b = uuid::Uuid::new_v4();
    let pk_b = STANDARD.encode(SigningKey::from_bytes(&[0x32; 32]).verifying_key());
    let (_, challenge_b) = request_auth_challenge(&app, computer_b, "key_rotation").await;
    let envelope_b = envelope_from(&challenge_b);
    let rotation_b = RotationTranscriptFields {
        request_id: request_id_b,
        new_public_key: pk_b.clone(),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id_b,
        "payload": {
            "computer_id": computer_b,
            "challenge_id": envelope_b.challenge_id,
            "nonce": envelope_b.nonce,
            "new_public_key": pk_b,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope_b, AUTHORITY, &rotation_b, &k_b),
            "rotation_credential": cred_a
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"]["code"], "ROTATION_CREDENTIAL_INVALID");
}

/// 凭证一次性 + 取代：同 request 重新签发后旧凭证作废，新凭证完成轮换。
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_credential_reissuance_supersedes_old(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let request_id = uuid::Uuid::new_v4();
    let pk = STANDARD.encode(SigningKey::from_bytes(&[0x66; 32]).verifying_key());
    let old_credential = request_rotation_credential(&app, computer_id, &k1, &pk, request_id).await;

    // 同 request_id 重新申请 → superseded=true（200），拿到新凭证。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: pk.clone(),
        new_key_version: 2,
    };
    let reissue = json!({
        "message_type": "runner.key.rotation_request",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "runner_id": envelope.runner_id,
            "current_key_version": envelope.key_version,
            "new_public_key": pk,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    let (status, reissued) =
        post_json(&app, "/internal/runner/v1/keys/rotation-requests", reissue).await;
    assert_eq!(status, StatusCode::OK, "{reissued}");
    assert_eq!(reissued["superseded"], true);
    let new_credential = reissued["rotation_credential"].as_str().unwrap();
    assert_ne!(new_credential, old_credential);

    // 旧凭证已被取代 → 提交轮换 409 ROTATION_CREDENTIAL_SUPERSEDED。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": pk,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1),
            "rotation_credential": old_credential
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"]["code"], "ROTATION_CREDENTIAL_SUPERSEDED");

    // 新凭证完成轮换。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": pk,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1),
            "rotation_credential": new_credential
        }
    });
    let (status, result) = post_json(&app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    assert_eq!(result["key_version"], 2);

    // 审计能区分：凭证签发 / 取代 / 轮换完成。
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM identity_audit_event ORDER BY occurred_at")
            .fetch_all(&pool)
            .await
            .unwrap();
    for expected in [
        "runner.rotation_credential_issued",
        "runner.rotation_credential_superseded",
        "runner.key_rotated",
    ] {
        assert!(
            actions.contains(&expected.to_string()),
            "缺少审计事件 {expected}"
        );
    }
}

/// 同一身份连续多次轮换：每次都需要新凭证，旧钥逐个失效，身份不变。
#[sqlx::test(migrations = "../../migrations")]
async fn consecutive_rotations_preserve_identity_and_retire_old_keys(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, runner_id, k1) = enroll_runner(&pool, &key).await;

    let mut current = k1;
    for round in 0..3u8 {
        let next = SigningKey::from_bytes(&[0x60 + round; 32]);
        let pk = STANDARD.encode(next.verifying_key());
        let result = full_runner_rotation(&app, computer_id, &current, &pk).await;
        assert_eq!(result["key_version"], round + 2);
        assert_eq!(result["runner_id"], runner_id.to_string());
        assert_eq!(result["computer_id"], computer_id.to_string());
        // 旧钥立即失效。
        let (_, challenge) = request_auth_challenge(&app, computer_id, "authenticate").await;
        let envelope = envelope_from(&challenge);
        let verify = json!({
            "message_type": "runner.auth.verify",
            "schema_version": 1,
            "request_id": uuid::Uuid::new_v4(),
            "payload": {
                "challenge_id": envelope.challenge_id,
                "nonce": envelope.nonce,
                "signature": sign_auth(&envelope, AUTHORITY, &current)
            }
        });
        let (status, _) = post_json(&app, "/internal/runner/v1/auth/verifications", verify).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "旧钥（第 {round} 轮）必须失效"
        );
        current = next;
    }

    // 身份不变、唯一 active key、版本 = 4。
    let (runner_row_count, computer_row_count, active, current_version): (i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT \
             (SELECT count(*) FROM runner WHERE computer_id = $1), \
             (SELECT count(*) FROM computer WHERE computer_id = $1), \
             (SELECT count(*) FROM runner_public_key WHERE status='active'), \
             (SELECT current_key_version FROM runner)",
        )
        .bind(computer_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (
            runner_row_count,
            computer_row_count,
            active,
            current_version
        ),
        (1, 1, 1, 4),
        "轮换不重建身份、不留双活钥"
    );
}

// ---------------------------------------------------------------------------
// B：SEM 主动换钥 —— 投递 / 验签 / ack / 关闭
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "../../migrations")]
async fn sem_rotation_notice_delivered_signed_and_acked(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, runner_id, k1) = enroll_runner(&pool, &key).await;

    // announce 前无通知。
    let (_, notice) = authenticate(&app, computer_id, &k1).await;
    assert!(notice.is_none(), "announce 前不得投递通知");

    let (notice_id, version) = announce_rotation(&pool, &key, "sem-identity-next1").await;

    // announce 后第一次认证即收到通知；旧钥签名可用 pinned 公钥验证。
    let (_, notice) = authenticate(&app, computer_id, &k1).await;
    let notice = notice.expect("announce 后必须投递通知");
    assert_eq!(notice["notice_id"], notice_id.to_string());
    assert_eq!(notice["old_key_id"], key.key_id());
    assert_eq!(notice["new_key_id"], "sem-identity-next1");
    assert_eq!(notice["service_key_version"], version);
    let notice: sem_protocol::SemKeyRotationNotice =
        serde_json::from_value(notice).expect("notice DTO");
    let fields = SemKeyRotationNoticeFields {
        notice_id: notice.notice_id,
        computer_id,
        runner_id,
        old_key_id: &notice.old_key_id,
        new_key_id: &notice.new_key_id,
        new_public_key: &notice.new_public_key,
        service_key_version: notice.service_key_version,
        nonce: &notice.nonce,
        issued_at: notice.issued_at,
        expires_at: notice.expires_at,
    };
    let bytes = sem_protocol::sem_key_rotation_notice_signed_bytes(&fields).unwrap();
    let sig = Signature::from_slice(&STANDARD.decode(&notice.sem_service.signature).unwrap())
        .expect("signature bytes");
    VerifyingKey::from_bytes(key.public_key_bytes())
        .unwrap()
        .verify(&bytes, &sig)
        .expect("通知必须由旧 SEM 私钥签名");

    // 重复投递同一签名通知（重发语义：同 nonce 同签名）。
    let (_, notice2) = authenticate(&app, computer_id, &k1).await;
    let notice2: sem_protocol::SemKeyRotationNotice =
        serde_json::from_value(notice2.expect("重复投递")).unwrap();
    assert_eq!(notice2.nonce, notice.nonce);
    assert_eq!(notice2.sem_service.signature, notice.sem_service.signature);

    // Runner 用当前 active 私钥签 ack。
    let ack_fields = SemKeyRotationAckFields {
        notice_id,
        computer_id,
        runner_id,
        old_key_id: &notice.old_key_id,
        new_key_id: &notice.new_key_id,
        service_key_version: notice.service_key_version,
        nonce: &notice.nonce,
        authority: AUTHORITY,
    };
    let ack_bytes = sem_protocol::sem_key_rotation_ack_signed_bytes(&ack_fields).unwrap();
    let ack_body = json!({
        "message_type": "runner.sem_key_rotation.ack",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "notice_id": notice_id,
            "computer_id": computer_id,
            "runner_id": runner_id,
            "nonce": notice.nonce,
            "signature": STANDARD.encode(k1.sign(&ack_bytes).to_bytes())
        }
    });
    let (status, result) = post_json(
        &app,
        "/internal/runner/v1/keys/sem-rotation-acks",
        ack_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    assert_eq!(result["replay"], false);

    // 幂等重放。
    let (status, replay) =
        post_json(&app, "/internal/runner/v1/keys/sem-rotation-acks", ack_body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["replay"], true);
    assert_eq!(replay["acked_at"], result["acked_at"]);

    // 审计：已发送 + 已接受。
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM identity_audit_event WHERE runner_id = $1 ORDER BY occurred_at",
    )
    .bind(runner_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(actions.contains(&"sem.rotation_notice_delivered".to_string()));
    assert!(actions.contains(&"sem.rotation_notice_accepted".to_string()));
}

/// 一个 Runner 的 ack 不能替其他 Runner 背书；错误签名 fail-closed。
#[sqlx::test(migrations = "../../migrations")]
async fn sem_rotation_ack_is_runner_and_key_bound(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_a, runner_a, k_a) = enroll_runner(&pool, &key).await;
    let (computer_b, runner_b, _k_b) = enroll_runner(&pool, &key).await;

    let (notice_id, _version) = announce_rotation(&pool, &key, "sem-identity-next1").await;
    let (_, notice_a) = authenticate(&app, computer_a, &k_a).await;
    let notice_a: sem_protocol::SemKeyRotationNotice =
        serde_json::from_value(notice_a.expect("投递")).unwrap();

    // B 声称自己收到 A 的通知（runner_id/nonce 都是 A 的），签名用 B 的钥。
    let ack_fields = SemKeyRotationAckFields {
        notice_id,
        computer_id: computer_a,
        runner_id: runner_a,
        old_key_id: &notice_a.old_key_id,
        new_key_id: &notice_a.new_key_id,
        service_key_version: notice_a.service_key_version,
        nonce: &notice_a.nonce,
        authority: AUTHORITY,
    };
    let bytes = sem_protocol::sem_key_rotation_ack_signed_bytes(&ack_fields).unwrap();
    let stranger = SigningKey::from_bytes(&[0xEE; 32]);
    let body = json!({
        "message_type": "runner.sem_key_rotation.ack",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "notice_id": notice_id,
            "computer_id": computer_a,
            "runner_id": runner_a,
            "nonce": notice_a.nonce,
            "signature": STANDARD.encode(stranger.sign(&bytes).to_bytes())
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/sem-rotation-acks", body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"]["code"], "SIGNATURE_INVALID");

    // B 自己从未收到通知实例（B 未认证过）：即使用 B 的正确签名也 404。
    let b_fields = SemKeyRotationAckFields {
        nonce: &notice_a.nonce, // nonce 属于 A 的实例
        computer_id: computer_b,
        runner_id: runner_b,
        ..ack_fields
    };
    let b_bytes = sem_protocol::sem_key_rotation_ack_signed_bytes(&b_fields).unwrap();
    let body = json!({
        "message_type": "runner.sem_key_rotation.ack",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "notice_id": notice_id,
            "computer_id": computer_b,
            "runner_id": runner_b,
            "nonce": notice_a.nonce,
            "signature": STANDARD.encode(k_a.sign(&b_bytes).to_bytes())
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/sem-rotation-acks", body).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{err}");
    assert_eq!(err["error"]["code"], "SEM_ROTATION_UNKNOWN");

    // nonce 回显错误 → 归入签名失败类（fail-closed，不提供区分 oracle）。
    let wrong_nonce_fields = SemKeyRotationAckFields {
        nonce: &URL_SAFE_NO_PAD.encode([7u8; 32]),
        ..ack_fields
    };
    let wrong_bytes = sem_protocol::sem_key_rotation_ack_signed_bytes(&wrong_nonce_fields).unwrap();
    let body = json!({
        "message_type": "runner.sem_key_rotation.ack",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "notice_id": notice_id,
            "computer_id": computer_a,
            "runner_id": runner_a,
            "nonce": URL_SAFE_NO_PAD.encode([7u8; 32]),
            "signature": STANDARD.encode(k_a.sign(&wrong_bytes).to_bytes())
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/sem-rotation-acks", body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"]["code"], "SIGNATURE_INVALID");
}

#[sqlx::test(migrations = "../../migrations")]
async fn sem_rotation_close_stops_delivery_and_acks(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, runner_id, k1) = enroll_runner(&pool, &key).await;

    let (notice_id, _version) = announce_rotation(&pool, &key, "sem-identity-next1").await;
    let (_, notice) = authenticate(&app, computer_id, &k1).await;
    let notice: sem_protocol::SemKeyRotationNotice =
        serde_json::from_value(notice.expect("投递")).unwrap();

    // 未知通知 → 404。
    let ack_fields = SemKeyRotationAckFields {
        notice_id: uuid::Uuid::new_v4(),
        computer_id,
        runner_id,
        old_key_id: &notice.old_key_id,
        new_key_id: &notice.new_key_id,
        service_key_version: notice.service_key_version,
        nonce: &notice.nonce,
        authority: AUTHORITY,
    };
    let bytes = sem_protocol::sem_key_rotation_ack_signed_bytes(&ack_fields).unwrap();
    let unknown = json!({
        "message_type": "runner.sem_key_rotation.ack",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "notice_id": ack_fields.notice_id,
            "computer_id": computer_id,
            "runner_id": runner_id,
            "nonce": notice.nonce,
            "signature": STANDARD.encode(k1.sign(&bytes).to_bytes())
        }
    });
    let (status, err) =
        post_json(&app, "/internal/runner/v1/keys/sem-rotation-acks", unknown).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{err}");
    assert_eq!(err["error"]["code"], "SEM_ROTATION_UNKNOWN");

    // 关闭通知（操作员裁决点）。
    let ports = Arc::new(test_ports(Arc::clone(&key)));
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    sem_application::identity::close_sem_key_rotation(
        &mut tx,
        &ports,
        sem_application::identity::CloseSemKeyRotationCommand {
            notice_id,
            operator: "ops-admin".into(),
            reason: Some("all_runners_acked_and_server_switched".into()),
        },
    )
    .await
    .expect("close");
    tx.commit().await.unwrap();

    // 关闭后不再投递；ack 被确定性拒绝。
    let (_, notice_after) = authenticate(&app, computer_id, &k1).await;
    assert!(notice_after.is_none(), "关闭后不得继续投递");
    let body = json!({
        "message_type": "runner.sem_key_rotation.ack",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "notice_id": notice_id,
            "computer_id": computer_id,
            "runner_id": runner_id,
            "nonce": notice.nonce,
            "signature": STANDARD.encode(k1.sign(&bytes).to_bytes())
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/sem-rotation-acks", body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"]["code"], "SEM_ROTATION_CLOSED");

    // 审计：关闭事件落账。
    let closed: Option<String> = sqlx::query_scalar(
        "SELECT action FROM identity_audit_event WHERE action = 'sem.key_rotation_notice_closed'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert!(closed.is_some());
}

/// 同一时间至多一个开放通知（数据库 partial unique 兜底）。
#[sqlx::test(migrations = "../../migrations")]
async fn only_one_open_sem_rotation_notice_allowed(pool: PgPool) {
    let key = service_key();
    announce_rotation(&pool, &key, "sem-identity-next1").await;
    let ports = Arc::new(test_ports(Arc::clone(&key)));
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    let second = announce_sem_key_rotation(
        &mut tx,
        &ports,
        AnnounceSemKeyRotationCommand {
            old_key_id: key.key_id().to_string(),
            new_key_id: "sem-identity-next2".into(),
            new_public_key: [0x5C; 32],
            operator: "ops-admin".into(),
            ttl_seconds: None,
        },
    )
    .await;
    tx.rollback().await;
    assert!(
        matches!(second, Err(sem_domain::IdentityError::StoreConflict(_))),
        "第二个开放通知必须被拒（先 close 再 announce）"
    );
}
