//! Runner 通道 PoP 认证 / 在线轮换 / 丢钥恢复集成测试（真 PostgreSQL + 真 HTTP 路由）。
//! 覆盖任务书 12.5/12.6/12.7：正误签名、nonce 重放/并发、轮换竞争与幂等、
//! 重启后新钥有效、恢复不改 ComputerId 且不触碰 execution。
//! 轮换为单因子授权（旧钥签名直换）：正常换钥、错误旧私钥/ComputerId、
//! 旧 key_version、challenge 用途/过期/重复消费、request_id 重放与 payload
//! 冲突、并发换钥、失败零副作用。

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
use sem_application::identity_ports::IdentityPorts;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
    Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
use sem_protocol::{ChallengeEnvelope, RotationTranscriptFields, AUTH_DOMAIN_PREFIX};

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
        "sem-auth-it-{}-{}",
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

/// 指定 canonical authority 的部署（同一数据库可并存多个，用于跨 authority
/// 的 challenge/verify/rotation 一致性测试）。
fn runner_router_with_authority(
    pool: PgPool,
    key: Arc<ServiceIdentityKey>,
    authority: &str,
) -> axum::Router {
    let state = RunnerChannelState {
        mode: ChannelMode::Https,
        trusted_ingress_token: Some("test-ingress-token-0123456789abcdef".into()),
        authority: Some(CanonicalAuthority::parse(authority).expect("canonical authority")),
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
        .header("host", "sem.internal:8080")
        .header(
            "x-sem-trusted-ingress-token",
            "test-ingress-token-0123456789abcdef",
        )
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.expect("responds");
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

/// 注册一台 Runner（走真 redeem 通道），返回 (computer_id, runner_id, K1)。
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
            display_name: "auth-it".into(),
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

const AUTHORITY: &str = "sem.internal:8080";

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

#[sqlx::test(migrations = "../../migrations")]
async fn authenticate_with_real_key_and_replay_nonce(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let (status, challenge) = request_auth_challenge(&app, computer_id, "authenticate").await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let envelope = envelope_from(&challenge);

    // SEM challenge 信封签名可用其公钥验证（防钓鱼校验面）。
    let sem_signature = challenge["sem_service"]["signature"].as_str().unwrap();
    let sem_bytes = sem_protocol::challenge_envelope_signed_bytes(&envelope, AUTHORITY).unwrap();
    // 从 service key 文件取公钥（同进程）。
    let sem_public = key.public_key_bytes();
    let sem_sig = Signature::from_slice(&STANDARD.decode(sem_signature).unwrap()).unwrap();
    VerifyingKey::from_bytes(sem_public)
        .unwrap()
        .verify(&sem_bytes, &sem_sig)
        .expect("challenge envelope signature verifies");

    // canonical_transcript 与 envelope 重建一致（客户端互操作面）。
    let rebuilt = String::from_utf8(
        sem_protocol::canonical::canonical_json(&sem_protocol::auth_transcript(
            &envelope, AUTHORITY, None,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rebuilt, challenge["canonical_transcript"].as_str().unwrap());

    // 正确私钥签名 → 200 + assertion。
    let verify_body = json!({
        "message_type": "runner.auth.verify",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "signature": sign_auth(&envelope, AUTHORITY, &k1)
        }
    });
    let (status, result) = post_json(
        &app,
        "/internal/runner/v1/auth/verifications",
        verify_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["key_version"], 1);
    assert!(result["assertion_canonical"].as_str().is_some());

    // nonce 重放 → 409（challenge 已消费）。
    let (status, err) =
        post_json(&app, "/internal/runner/v1/auth/verifications", verify_body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], "CHALLENGE_ALREADY_USED");

    // last_authenticated_at 已更新。
    let touched: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT last_authenticated_at FROM runner WHERE runner_id = $1")
            .bind(runner_id_of(&pool).await)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(touched.is_some());
}

async fn runner_id_of(pool: &PgPool) -> uuid::Uuid {
    sqlx::query_scalar("SELECT runner_id FROM runner LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn authenticate_rejects_wrong_key_and_tampered_transcript(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let (_, challenge) = request_auth_challenge(&app, computer_id, "authenticate").await;
    let envelope = envelope_from(&challenge);

    // 错误私钥。
    let impostor = SigningKey::from_bytes(&[0xEE; 32]);
    let wrong = json!({
        "message_type": "runner.auth.verify",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "signature": sign_auth(&envelope, AUTHORITY, &impostor)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/auth/verifications", wrong).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], "SIGNATURE_INVALID");

    // 修改 challenge 内容（nonce 换成别的高熵值 → 哈希不匹配）。
    let tampered = json!({
        "message_type": "runner.auth.verify",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope.challenge_id,
            "nonce": URL_SAFE_NO_PAD.encode([9u8; 32]),
            "signature": sign_auth(&envelope, AUTHORITY, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/auth/verifications", tampered).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "nonce 哈希不匹配按签名失败类 fail-closed"
    );
    assert_eq!(err["error"]["code"], "SIGNATURE_INVALID");

    // challenge 过期（直接改库）→ 410。
    let (_, challenge2) = request_auth_challenge(&app, computer_id, "authenticate").await;
    let envelope2 = envelope_from(&challenge2);
    sqlx::query("UPDATE runner_auth_challenge SET expires_at = now() - interval '1s' WHERE challenge_id = $1")
        .bind(envelope2.challenge_id)
        .execute(&pool)
        .await
        .unwrap();
    let expired = json!({
        "message_type": "runner.auth.verify",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope2.challenge_id,
            "nonce": envelope2.nonce,
            "signature": sign_auth(&envelope2, AUTHORITY, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/auth/verifications", expired).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(err["error"]["code"], "CHALLENGE_EXPIRED");
}

#[sqlx::test(migrations = "../../migrations")]
async fn rotation_swaps_keys_atomically(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    // 挑战绑定 version 1。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    assert_eq!(envelope.key_version, 1);

    let k2 = SigningKey::from_bytes(&[0x66; 32]);
    let request_id = uuid::Uuid::new_v4();
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode(k2.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let rotate_body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    let (status, result) = post_json(
        &app,
        "/internal/runner/v1/keys/rotations",
        rotate_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    assert_eq!(result["key_version"], 2);
    assert_eq!(result["replay"], false);
    let rotated_at = result["rotated_at"].clone();

    // 原子切换：v1 revoked、v2 active、current_key_version=2。
    let (v1_status, v2_status, current): (String, String, i64) = sqlx::query_as(
        "SELECT \
         (SELECT status FROM runner_public_key WHERE key_version = 1), \
         (SELECT status FROM runner_public_key WHERE key_version = 2), \
         (SELECT current_key_version FROM runner)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (v1_status.as_str(), v2_status.as_str(), current),
        ("revoked", "active", 2)
    );

    // 同 request_id 重试 → 幂等回执（响应丢失恢复路径）。
    let (status, replay) = post_json(&app, "/internal/runner/v1/keys/rotations", rotate_body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["replay"], true);
    assert_eq!(replay["key_version"], 2);
    assert_eq!(
        replay["rotated_at"], rotated_at,
        "replay must preserve the original rotation timestamp"
    );

    // K1 立即失效：新 challenge（version 2）用 K1 签 → 401；K2 → 200。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "authenticate").await;
    let envelope = envelope_from(&challenge);
    assert_eq!(envelope.key_version, 2, "新 challenge 绑定当前 key version");
    let old_key = json!({
        "message_type": "runner.auth.verify",
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "signature": sign_auth(&envelope, AUTHORITY, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/auth/verifications", old_key).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], "SIGNATURE_INVALID");

    // 旧钥 K1 不能授权任何轮换：新 challenge（version 2）上旧钥签名
    // 直接被拒（单一授权因子=旧钥签名，401 且零副作用）。
    let (_, rot_challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let rot_envelope = envelope_from(&rot_challenge);
    assert_eq!(rot_envelope.key_version, 2);
    let forged = RotationTranscriptFields {
        request_id: uuid::Uuid::new_v4(),
        new_public_key: STANDARD.encode([0x77u8; 32]),
        new_key_version: 3,
    };
    let forged_body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": forged.request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": rot_envelope.challenge_id,
            "nonce": rot_envelope.nonce,
            "new_public_key": forged.new_public_key,
            "new_key_version": 3,
            "signature": sign_rotation(&rot_envelope, AUTHORITY, &forged, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", forged_body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "旧钥 K1 不能授权任何轮换");
    assert_eq!(err["error"]["code"], "SIGNATURE_INVALID");
    let (active, rotations): (i64, i64) = sqlx::query_as(
        "SELECT \
         (SELECT count(*) FROM runner_public_key WHERE status = 'active'), \
         (SELECT count(*) FROM runner_key_rotation)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((active, rotations), (1, 1), "被拒轮换零副作用");
}

/// 声明的 ComputerId 与 challenge 归属不一致：换到另一台已注册机器 →
/// fail-closed 401（transcript 与声明身份不符）；未知机器 → 404。
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_rejects_mismatched_computer_id(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;
    let (foreign_computer, _foreign_runner, _k_foreign) = enroll_runner(&pool, &key).await;

    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let request_id = uuid::Uuid::new_v4();
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode([0x66u8; 32]),
        new_key_version: envelope.key_version + 1,
    };
    let signed = sign_rotation(&envelope, AUTHORITY, &rotation, &k1);
    // 签名对原 challenge 有效，但 payload 声明了别的（已注册）ComputerId。
    let body = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": foreign_computer,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": rotation.new_key_version,
            "signature": signed
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"]["code"], "SIGNATURE_INVALID");

    // 未知 ComputerId 在绑定检查之前即被拒。
    let unknown = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": uuid::Uuid::new_v4(),
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": rotation.new_key_version,
            "signature": signed
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", unknown).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{err}");
    assert_eq!(err["error"]["code"], "COMPUTER_UNKNOWN");

    // challenge 未被消费：同一 challenge + 正确 ComputerId 随后仍可完成换钥。
    let good = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": rotation.new_key_version,
            "signature": signed
        }
    });
    let (status, result) = post_json(&app, "/internal/runner/v1/keys/rotations", good).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    assert_eq!(result["key_version"], envelope.key_version + 1);
}

/// challenge 过期 → 410；已消费的 challenge 换新 request_id 再用 → 409。
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_rejects_expired_and_consumed_challenge(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    // 过期：SQL 直改 expires_at → 410 CHALLENGE_EXPIRED，零副作用。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    sqlx::query(
        "UPDATE runner_auth_challenge SET expires_at = now() - interval '1s' \
         WHERE challenge_id = $1",
    )
    .bind(envelope.challenge_id)
    .execute(&pool)
    .await
    .unwrap();
    let request_id = uuid::Uuid::new_v4();
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode([0x66u8; 32]),
        new_key_version: 2,
    };
    let expired = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": rotation.new_key_version,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", expired).await;
    assert_eq!(status, StatusCode::GONE, "{err}");
    assert_eq!(err["error"]["code"], "CHALLENGE_EXPIRED");

    // 重复消费：challenge A 完成第一次轮换后，用同一 challenge A +
    // 不同 request_id 再换 → 409 CHALLENGE_ALREADY_USED（并发重放 fail-closed）。
    let (_, challenge_a) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let env_a = envelope_from(&challenge_a);
    let first_request_id = uuid::Uuid::new_v4();
    let first_rotation = RotationTranscriptFields {
        request_id: first_request_id,
        new_public_key: STANDARD.encode([0x66u8; 32]),
        new_key_version: 2,
    };
    let first = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": first_request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": env_a.challenge_id,
            "nonce": env_a.nonce,
            "new_public_key": first_rotation.new_public_key,
            "new_key_version": first_rotation.new_key_version,
            "signature": sign_rotation(&env_a, AUTHORITY, &first_rotation, &k1)
        }
    });
    let (status, result) = post_json(&app, "/internal/runner/v1/keys/rotations", first).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");

    let second_request_id = uuid::Uuid::new_v4();
    let second_rotation = RotationTranscriptFields {
        request_id: second_request_id,
        new_public_key: STANDARD.encode([0x77u8; 32]),
        new_key_version: 3,
    };
    let second = json!({
        "message_type": "runner.key.rotation",
        "schema_version": 1,
        "request_id": second_request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": env_a.challenge_id,
            "nonce": env_a.nonce,
            "new_public_key": second_rotation.new_public_key,
            "new_key_version": second_rotation.new_key_version,
            "signature": sign_rotation(&env_a, AUTHORITY, &second_rotation, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", second).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"]["code"], "CHALLENGE_ALREADY_USED");

    // 全程只有一次真实切换。
    let (active, rotations): (i64, i64) = sqlx::query_as(
        "SELECT \
         (SELECT count(*) FROM runner_public_key WHERE status = 'active'), \
         (SELECT count(*) FROM runner_key_rotation)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((active, rotations), (1, 1));
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_rotation_single_winner(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    // 两个轮换挑战都在 version 1 签发（模拟并发竞争）。
    let (_, ch_a) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let (_, ch_b) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let env_a = envelope_from(&ch_a);
    let env_b = envelope_from(&ch_b);
    assert_eq!(env_a.key_version, 1);
    assert_eq!(env_b.key_version, 1);

    let k2a = SigningKey::from_bytes(&[0x88; 32]);
    let k2b = SigningKey::from_bytes(&[0x99; 32]);
    let rot_a = RotationTranscriptFields {
        request_id: uuid::Uuid::new_v4(),
        new_public_key: STANDARD.encode(k2a.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let rot_b = RotationTranscriptFields {
        request_id: uuid::Uuid::new_v4(),
        new_public_key: STANDARD.encode(k2b.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let body_a = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": rot_a.request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": env_a.challenge_id,
            "nonce": env_a.nonce,
            "new_public_key": rot_a.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&env_a, AUTHORITY, &rot_a, &k1)
        }
    });
    let body_b = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": rot_b.request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": env_b.challenge_id,
            "nonce": env_b.nonce,
            "new_public_key": rot_b.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&env_b, AUTHORITY, &rot_b, &k1)
        }
    });

    // 并发提交（各自独立 HTTP 请求）。
    let (ra, rb) = tokio::join!(
        post_json(&app, "/internal/runner/v1/keys/rotations", body_a),
        post_json(&app, "/internal/runner/v1/keys/rotations", body_b),
    );
    // 行锁串行化：赢家 201，输家 412 STALE_KEY_VERSION（顺序不定）。
    let statuses = [(ra.0, &ra.1), (rb.0, &rb.1)];
    let created = statuses
        .iter()
        .filter(|(s, _)| *s == StatusCode::CREATED)
        .count();
    let stale = statuses
        .iter()
        .filter(|(s, r)| {
            *s == StatusCode::PRECONDITION_FAILED && r["error"]["code"] == "STALE_KEY_VERSION"
        })
        .count();
    assert_eq!(created, 1, "并发轮换恰一成功，实际 {statuses:?}");
    assert_eq!(stale, 1, "输家必须收到明确 stale key/version conflict");

    // 无分叉：active key 恰一、版本恰 2。
    let (active, current, rotations): (i64, i64, i64) = sqlx::query_as(
        "SELECT \
         (SELECT count(*) FROM runner_public_key WHERE status='active'), \
         (SELECT current_key_version FROM runner), \
         (SELECT count(*) FROM runner_key_rotation)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (active, current, rotations),
        (1, 2, 1),
        "无分叉、无重复幂等行"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn same_request_id_different_payload_conflicts(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let request_id = uuid::Uuid::new_v4();
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode([0x66u8; 32]),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    // 失败的提交不落幂等行（错误签名）。
    let mut bad = body.clone();
    bad["payload"]["signature"] = json!(STANDARD.encode([0u8; 64]));
    let (status, _) = post_json(&app, "/internal/runner/v1/keys/rotations", bad).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM runner_key_rotation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "失败轮换零副作用");
}

/// 成功的轮换后，同 request_id + 不同 payload（换新公钥并重新签名）
/// 必须 409 PAYLOAD_CONFLICT，不得复用幂等回执。
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_replay_with_different_payload_conflicts(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let request_id = uuid::Uuid::new_v4();
    let k2 = SigningKey::from_bytes(&[0x66; 32]);
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode(k2.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    let (status, _) = post_json(&app, "/internal/runner/v1/keys/rotations", body.clone()).await;
    assert_eq!(status, StatusCode::CREATED);

    // 同 request_id、不同 new_public_key（重新签名），挑战字段保持原样。
    let k3 = SigningKey::from_bytes(&[0x67; 32]);
    let conflicting = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode(k3.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let mut different = body;
    different["payload"]["new_public_key"] = json!(conflicting.new_public_key);
    different["payload"]["signature"] =
        json!(sign_rotation(&envelope, AUTHORITY, &conflicting, &k1));

    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", different).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"]["code"], "PAYLOAD_CONFLICT");
}

/// 幂等指纹绑定 authority：轮换经 authority A 的部署提交成功后，同
/// request_id + 同 body 经 authority B（另一 canonical 配置、同一数据库）重放
/// → 指纹不同 → 409 PAYLOAD_CONFLICT，不得复用幂等回执。
/// （Host 与配置不符的请求更早就被 gate 以 400 AUTHORITY_MISMATCH 拒绝，
/// 见 runner_identity_authority.rs。）
#[sqlx::test(migrations = "../../migrations")]
async fn rotation_replay_with_different_authority_conflicts(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let request_id = uuid::Uuid::new_v4();
    let k2 = SigningKey::from_bytes(&[0x66; 32]);
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode(k2.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    let (status, _) = post_json(&app, "/internal/runner/v1/keys/rotations", body.clone()).await;
    assert_eq!(status, StatusCode::CREATED);

    // 另一个 canonical authority 的部署（同一数据库、同一 service key）：
    // 同 body 重放 → authority 进入指纹 → 幂等冲突。
    let other_authority = "runner.example.net:8443";
    let other_app = runner_router_with_authority(pool.clone(), key, other_authority);
    let request = Request::builder()
        .method("POST")
        .uri("/internal/runner/v1/keys/rotations")
        .header("content-type", "application/json")
        .header("host", other_authority)
        .header(
            "x-sem-trusted-ingress-token",
            "test-ingress-token-0123456789abcdef",
        )
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = other_app.clone().oneshot(request).await.expect("respond");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let err: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err["error"]["code"], "PAYLOAD_CONFLICT");

    // 指纹冲突不得产生第二把 key 或第二条幂等行。
    let (active, rows): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM runner_public_key WHERE status = 'active'),          (SELECT count(*) FROM runner_key_rotation)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((active, rows), (1, 1));
}

/// 并发相同重试（丢失响应的重试风暴）：N 个字节级相同请求并发提交，
/// 恰一个 201，其余全部 200 幂等回执且结果一致；不得出现 409/500，
/// 也不得产生第二把 key。
#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_identical_rotation_retries_collapse_to_one(pool: PgPool) {
    let key = service_key();
    let app = Arc::new(runner_router_with_key(pool.clone(), key.clone()));
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let request_id = uuid::Uuid::new_v4();
    let k2 = SigningKey::from_bytes(&[0x66; 32]);
    let rotation = RotationTranscriptFields {
        request_id,
        new_public_key: STANDARD.encode(k2.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });

    let mut joinset = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let app = Arc::clone(&app);
        let body = body.clone();
        joinset.spawn(
            async move { post_json(&app, "/internal/runner/v1/keys/rotations", body).await },
        );
    }
    let mut created = 0u32;
    let mut replayed = 0u32;
    let mut rotated_at = None;
    while let Some(joined) = joinset.join_next().await {
        let (status, result) = joined.expect("task");
        match status {
            StatusCode::CREATED => {
                assert_eq!(result["replay"], false);
                created += 1;
            }
            StatusCode::OK => {
                assert_eq!(result["replay"], true, "并发重试必须走幂等回执");
                replayed += 1;
            }
            other => panic!("unexpected status {other}: {result}"),
        }
        assert_eq!(result["key_version"], 2);
        match &rotated_at {
            None => rotated_at = Some(result["rotated_at"].clone()),
            Some(expected) => assert_eq!(&result["rotated_at"], expected, "回执时间戳必须一致"),
        }
    }
    assert_eq!((created, replayed), (1, 7), "恰一次执行 + 七次回执");
    let active_keys: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runner_public_key WHERE status = 'active'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active_keys, 1, "并发重试不得产生第二把 active key");
}

#[sqlx::test(migrations = "../../migrations")]
async fn restart_preserves_rotated_identity(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    // K1 → K2。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let envelope = envelope_from(&challenge);
    let k2 = SigningKey::from_bytes(&[0x66; 32]);
    let rotation = RotationTranscriptFields {
        request_id: uuid::Uuid::new_v4(),
        new_public_key: STANDARD.encode(k2.verifying_key().to_bytes()),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": rotation.request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    let (status, _) = post_json(&app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::CREATED);

    // 「SEM 重启」：用同一 pool 重建全新 router/state。
    let restarted = runner_router_with_key(pool.clone(), key.clone());
    let (_, challenge) = request_auth_challenge(&restarted, computer_id, "authenticate").await;
    let envelope = envelope_from(&challenge);
    let verify = json!({
        "message_type": "runner.auth.verify", "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "signature": sign_auth(&envelope, AUTHORITY, &k2)
        }
    });
    let (status, result) =
        post_json(&restarted, "/internal/runner/v1/auth/verifications", verify).await;
    assert_eq!(status, StatusCode::OK, "重启后 K2 仍有效: {result}");
    assert_eq!(result["key_version"], 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_via_admin_service_preserves_computer_and_executions(pool: PgPool) {
    let key = service_key();
    let (computer_id, runner_id, _k1) = enroll_runner(&pool, &key).await;

    // 预置一行 execution（恢复不得触碰执行面）。
    let execution_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution (execution_id, infrastructure_state, prompt_content_type, \
         prompt_body, harness_profile, runner_requirements) \
         VALUES ($1, 'accepted', 'text/plain', 'opaque', 'codex', '{}')",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();

    // 未授权/未持钥者无法通过普通轮换接管（这里已由其他用例覆盖签名拒绝）。
    // 管理员恢复：走 admin 服务路径（PgIdentityTx + use case）。
    let ports = Arc::new(test_ports(Arc::clone(&key)));
    let new_public = [0xAB_u8; 32];
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    let outcome = sem_application::identity::recover_key(
        &mut tx,
        &ports,
        sem_application::identity::RecoverKeyCommand {
            computer_id,
            new_public_key: new_public.to_vec(),
            operator: "ops-admin".into(),
            reason: "private key lost on host".into(),
            process_isolation_evidence_ref: "incident/INC-204/host-isolation".into(),
            execution_ledger_reconciliation_ref: "incident/INC-204/ledger-reconciliation".into(),
        },
    )
    .await
    .expect("recover");
    tx.commit().await.unwrap();

    // ComputerId 不变；版本单调递增；旧钥失效。
    assert_eq!(outcome.computer_id, computer_id);
    assert_eq!(outcome.runner_id, runner_id);
    assert_eq!(outcome.new_key_version, 2);
    let (v1, v2, current): (String, String, i64) = sqlx::query_as(
        "SELECT \
         (SELECT status FROM runner_public_key WHERE key_version=1), \
         (SELECT status FROM runner_public_key WHERE key_version=2), \
         (SELECT current_key_version FROM runner)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (v1.as_str(), v2.as_str(), current),
        ("revoked", "active", 2)
    );

    // execution 行逐字段不变（未释放任何 reservation/未伪造 evidence）。
    let exec: (uuid::Uuid, String, String) = sqlx::query_as(
        "SELECT execution_id, infrastructure_state, prompt_body FROM execution WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(exec.0, execution_id);
    assert_eq!(exec.1, "accepted");
    assert_eq!(exec.2, "opaque");

    // 审计可追溯。
    let audit_actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM identity_audit_event WHERE computer_id = $1 ORDER BY occurred_at",
    )
    .bind(computer_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(audit_actions.contains(&"runner.key_recovered".to_string()));
    let recovered: Option<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT operator, detail FROM identity_audit_event WHERE action = 'runner.key_recovered' AND computer_id = $1",
    )
    .bind(computer_id)
    .fetch_optional(&pool)
    .await
    .unwrap();
    let (operator, detail) = recovered.expect("recovery audit");
    assert_eq!(operator, "ops-admin");
    assert_eq!(detail["reason"], "private key lost on host");
    assert_eq!(detail["from_key_version"], 1);
    assert_eq!(detail["to_key_version"], 2);
}

#[sqlx::test(migrations = "../../migrations")]
async fn cross_purpose_challenge_is_rejected(pool: PgPool) {
    let key = service_key();
    let app = runner_router_with_key(pool.clone(), key.clone());
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    // authenticate 挑战用于轮换 → purpose mismatch。
    let (_, challenge) = request_auth_challenge(&app, computer_id, "authenticate").await;
    let envelope = envelope_from(&challenge);
    let rotation = RotationTranscriptFields {
        request_id: uuid::Uuid::new_v4(),
        new_public_key: STANDARD.encode([0x66u8; 32]),
        new_key_version: 2,
    };
    let body = json!({
        "message_type": "runner.key.rotation", "schema_version": 1,
        "request_id": rotation.request_id,
        "payload": {
            "computer_id": computer_id,
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "new_public_key": rotation.new_public_key,
            "new_key_version": 2,
            "signature": sign_rotation(&envelope, AUTHORITY, &rotation, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/keys/rotations", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "CHALLENGE_PURPOSE_MISMATCH");

    // key_rotation 挑战用于认证 → purpose mismatch。
    let (_, rot) = request_auth_challenge(&app, computer_id, "key_rotation").await;
    let rot_envelope = envelope_from(&rot);
    let verify = json!({
        "message_type": "runner.auth.verify", "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": {
            "challenge_id": rot_envelope.challenge_id,
            "nonce": rot_envelope.nonce,
            "signature": sign_auth(&rot_envelope, AUTHORITY, &k1)
        }
    });
    let (status, err) = post_json(&app, "/internal/runner/v1/auth/verifications", verify).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "CHALLENGE_PURPOSE_MISMATCH");

    // 跨用途签名不可复用：authenticate transcript 签名贴到 rotation
    // transcript（字段不同 → 字节不同）——由 domain separation 保证。
    let auth_bytes = sem_protocol::auth_signed_bytes(&envelope, AUTHORITY, None).unwrap();
    let rot_bytes =
        sem_protocol::auth_signed_bytes(&rot_envelope, AUTHORITY, Some(&rotation)).unwrap();
    assert_ne!(auth_bytes, rot_bytes);
    assert!(auth_bytes.starts_with(AUTH_DOMAIN_PREFIX.as_bytes()));
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_nonce_verification_single_winner(pool: PgPool) {
    let key = service_key();
    let app = Arc::new(runner_router_with_key(pool.clone(), key.clone()));
    let (computer_id, _runner_id, k1) = enroll_runner(&pool, &key).await;

    let (_, challenge) = request_auth_challenge(&app, computer_id, "authenticate").await;
    let envelope = envelope_from(&challenge);
    let signature = sign_auth(&envelope, AUTHORITY, &k1);

    // 同一 challenge nonce 并发验证：恰一成功。
    let mut joinset = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let app = Arc::clone(&app);
        let payload = json!({
            "challenge_id": envelope.challenge_id,
            "nonce": envelope.nonce,
            "signature": signature
        });
        joinset.spawn(async move {
            let request = Request::builder()
                .method("POST")
                .uri("/internal/runner/v1/auth/verifications")
                .header("content-type", "application/json")
                .header("host", AUTHORITY)
                // 与 post_json 一致：HTTPS 模式必须经可信 ingress 注入令牌，
                // 否则 fail-closed 门禁会以 403 拒绝。
                .header(
                    "x-sem-trusted-ingress-token",
                    "test-ingress-token-0123456789abcdef",
                )
                .body(Body::from(
                    json!({
                        "message_type": "runner.auth.verify",
                        "schema_version": 1,
                        "request_id": uuid::Uuid::new_v4(),
                        "payload": payload
                    })
                    .to_string(),
                ))
                .unwrap();
            axum::Router::clone(&app)
                .oneshot(request)
                .await
                .expect("respond")
                .status()
        });
    }
    let mut ok = 0;
    let mut replay = 0;
    while let Some(joined) = joinset.join_next().await {
        let status = joined.expect("task");
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::CONFLICT => replay += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!((ok, replay), (1, 9), "nonce 并发重放恰一成功");
}
