//! SDK↔server 全链对拍：`SemClient`（真 RFC9421 签名）打本地 sem-server 路由，
//! 覆盖 submit 幂等/快照 ETag/304/release fencing/404/坏签名拒收。
//! 数据库用 sqlx::test 临时库 + 本迁移链。

use std::sync::Arc;

use axum::routing::get;
use axum::{Json, Router};
use sqlx::PgPool;

use cognivance_sem_protocol::{
    Acceptance, ExecutionReleaseRequest, ExecutionRequest, ExpectedBindingUnbound,
    InfrastructureState, Prompt, ReleaseDisposition, RunnerRequirements, SupervisionMode,
    UnboundReleaseRequest,
};
use cognivance_sem_sdk::{
    Ed25519RequestSigner, Ed25519ResponseVerifier, ExecutionRead, GetExecutionRequest,
    ReleaseExecutionRequest, SemClient, SemClientConfig, StaticPeerKeys, SubmitExecutionRequest,
    TransportSecurity,
};
use sem_infrastructure::execution_api;
use sem_infrastructure::state::SemState;

/// D-04 vectors 的 deterministic 测试 seed（两个角色复用同一 seed，
/// 以 keyid 区分；仅测试）。
const TEST_SEED_B64: &str = "n4Ni-Hh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSk";
const TEST_SEED_PUB_B64: &str = "bQnCOHoAPXfpR3g8OAtJH5pz8rDnwtsiYb9xfd8DZK0=";

async fn spawn_server(pool: PgPool) -> String {
    let state = SemState::with_keys(pool, TEST_SEED_PUB_B64, TEST_SEED_B64, "sem-key-v1")
        .expect("server signature material");
    let app = Router::new()
        .route("/health/live", get(|| async { "alive" }))
        .merge(execution_api::router(Arc::new(state)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

fn client(base_url: &str) -> SemClient {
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

fn submit_request(execution_id: uuid::Uuid, request_id: uuid::Uuid) -> SubmitExecutionRequest {
    SubmitExecutionRequest {
        request_id,
        message_id: uuid::Uuid::new_v4(),
        correlation_id: None,
        payload: ExecutionRequest {
            execution_id,
            prompt: Prompt {
                content_type: "text/plain; charset=utf-8".to_string(),
                body: "opaque prompt bytes".to_string(),
            },
            harness_profile: "codex".to_string(),
            runner_requirements: RunnerRequirements {
                capabilities: vec!["linux".to_string()],
                supervision_mode: SupervisionMode::Unattended,
            },
        },
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_is_idempotent_per_request_id(pool: PgPool) {
    let base = spawn_server(pool).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();

    let first = client
        .submit_execution(submit_request(execution_id, request_id))
        .await
        .expect("first submit");
    assert_eq!(first.acceptance, Acceptance::Accepted);
    assert_eq!(first.execution_id, execution_id);

    // 同 request_id 重试 → duplicate 回执（幂等受理，无新行）。
    let retry = client
        .submit_execution(submit_request(execution_id, request_id))
        .await
        .expect("retry submit");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);
}

#[sqlx::test(migrations = "../../migrations")]
async fn get_returns_snapshot_and_304(pool: PgPool) {
    let base = spawn_server(pool).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    client
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");

    let read = client
        .get_execution(GetExecutionRequest {
            execution_id,
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            condition: None,
        })
        .await
        .expect("get");
    let (snapshot, etag) = match read {
        ExecutionRead::Modified { snapshot, etag } => (snapshot, etag),
        ExecutionRead::NotModified { .. } => panic!("first read must be Modified"),
    };
    assert_eq!(snapshot.execution_id, execution_id);
    assert_eq!(snapshot.infrastructure_state, InfrastructureState::Accepted);
    assert!(snapshot.binding_epoch.is_none());

    // 条件读：同 ETag → 304 NotModified（响应签名仍覆盖 etag 分支）。
    let etag = etag.expect("200 carries ETag");
    let conditional = client
        .get_execution(GetExecutionRequest {
            execution_id,
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            condition: Some(etag),
        })
        .await
        .expect("conditional get");
    assert!(matches!(conditional, ExecutionRead::NotModified { .. }));
}

#[sqlx::test(migrations = "../../migrations")]
async fn unbound_release_is_fenced_and_idempotent(pool: PgPool) {
    let base = spawn_server(pool).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    client
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");

    let release = |request_id| {
        client.request_release(ReleaseExecutionRequest {
            request_id,
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                execution_id,
                release_id: uuid::Uuid::new_v4(),
                expected_binding: ExpectedBindingUnbound,
            }),
        })
    };
    let first = release(uuid::Uuid::new_v4()).await.expect("first release");
    assert_eq!(first.acceptance, Acceptance::Accepted);
    assert_eq!(
        first.release_disposition,
        ReleaseDisposition::UnboundReleaseFenced
    );

    // 重复 release（新 request_id，同一执行）→ duplicate echo 原 disposition。
    let retry = release(uuid::Uuid::new_v4()).await.expect("repeat release");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);
    assert_eq!(
        retry.release_disposition,
        ReleaseDisposition::UnboundReleaseFenced
    );
    assert_eq!(retry.release_id, first.release_id);

    // 受理后快照推进到 release_requested。
    let read = client
        .get_execution(GetExecutionRequest {
            execution_id,
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            condition: None,
        })
        .await
        .expect("get after release");
    match read {
        ExecutionRead::Modified { snapshot, .. } => {
            assert_eq!(
                snapshot.infrastructure_state,
                InfrastructureState::ReleaseRequested
            )
        }
        ExecutionRead::NotModified { .. } => panic!("condition-less read must be Modified"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_execution_is_404(pool: PgPool) {
    let base = spawn_server(pool).await;
    let client = client(&base);
    let err = client
        .get_execution(GetExecutionRequest {
            execution_id: uuid::Uuid::new_v4(),
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            condition: None,
        })
        .await
        .expect_err("unknown id must 404");
    assert!(
        matches!(err, cognivance_sem_sdk::SemSdkError::NotFound(_)),
        "got: {err:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn bad_signature_is_rejected_unverified(pool: PgPool) {
    let base = spawn_server(pool).await;
    // 未知 keyid 的请求签名（服务端 StaticPeerKeys 只认 ai-pm-key-v1）→ 401，
    // 且 401 响应无签名头 → 客户端按 UnverifiedPreAuthentication 分流。
    let wrong_peers = StaticPeerKeys::new();
    let config = SemClientConfig {
        base_url: url::Url::parse(&base).expect("base url"),
        transport_security: TransportSecurity::InternalHttpAllowed,
        request_signer: Arc::new(
            Ed25519RequestSigner::new(TEST_SEED_B64, "unknown-key").expect("signer"),
        ),
        response_verifier: Arc::new(Ed25519ResponseVerifier::new(Arc::new(wrong_peers))),
        request_timeout: std::time::Duration::from_secs(10),
        max_response_bytes: 2 * 1024 * 1024,
    };
    let client = SemClient::new(config).expect("client");
    let err = client
        .submit_execution(submit_request(uuid::Uuid::new_v4(), uuid::Uuid::new_v4()))
        .await
        .expect_err("unknown key must 401");
    assert!(
        matches!(
            err,
            cognivance_sem_sdk::SemSdkError::UnverifiedPreAuthentication { status: 401 }
        ),
        "got: {err:?}"
    );
}
