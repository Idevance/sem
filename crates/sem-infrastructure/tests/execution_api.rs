//! SDK↔server 全链对拍：`SemClient`（真 RFC9421 签名）打本地 sem-server 路由，
//! 覆盖 submit 幂等/快照 ETag/304/release fencing/404/坏签名拒收。
//! 数据库用 sqlx::test 临时库 + 本迁移链。

use std::sync::Arc;

use axum::routing::get;
use axum::Router;
use sqlx::PgPool;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};
use idevance_sem_protocol::{
    Acceptance, BoundReleaseRequest, ExecutionReleaseRequest, ExecutionRequest,
    ExpectedBindingBound, ExpectedBindingUnbound, InfrastructureState, Prompt, ReleaseDisposition,
    RunnerRequirements, StopPolicy, StopPolicyMode, SupervisionMode, UnboundReleaseRequest,
};
use idevance_sem_sdk::{
    Ed25519RequestSigner, Ed25519ResponseVerifier, ExecutionRead, GetExecutionRequest,
    ReleaseExecutionRequest, SemClient, SemClientConfig, StaticPeerKeys, SubmitExecutionRequest,
    TransportSecurity,
};
use sem_infrastructure::execution_api;
use sem_infrastructure::state::SemState;
use serde_json::{json, Value};
use tower::ServiceExt;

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
        // 60s：屏障用例里真实签名请求（release）可能与停泊事务、饱和数据库
        // 并存；客户端超时必须宽于锁屏障观察窗口（30s），否则请求会在客户端
        // 侧先死，锁屏障证据失效（已真实复现 10s 超时）。
        request_timeout: std::time::Duration::from_secs(60),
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
            bootstrap: None,
            credential: None,
        },
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_duplicate_submissions_create_one_execution_and_outbox(pool: PgPool) {
    let pool_for_assert = pool.clone();
    let base = spawn_server(pool).await;
    let first_client = client(&base);
    let second_client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();

    let (first, second) = tokio::join!(
        first_client.submit_execution(submit_request(execution_id, request_id)),
        second_client.submit_execution(submit_request(execution_id, request_id))
    );
    let first = first.expect("first concurrent submit");
    let second = second.expect("second concurrent submit");
    assert_ne!(first.acceptance, second.acceptance);

    let inbox_count: i64 = sqlx::query_scalar("SELECT count(*) FROM inbox WHERE request_id = $1")
        .bind(request_id)
        .fetch_one(&pool_for_assert)
        .await
        .unwrap();
    let execution_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    let outbox_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!((inbox_count, execution_count, outbox_count), (1, 1, 1));
}

#[sqlx::test(migrations = "../../migrations")]
async fn duplicate_retry_repairs_missing_legacy_allocation_intent(pool: PgPool) {
    let pool_for_assert = pool.clone();
    let base = spawn_server(pool).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();
    let request = submit_request(execution_id, request_id);

    client
        .submit_execution(request.clone())
        .await
        .expect("initial submit");
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool_for_assert)
        .await
        .unwrap();
    // Simulate a pre-0009 Inbox row that has not yet had its canonical hash backfilled.
    sqlx::query("UPDATE inbox SET payload_hash = NULL WHERE request_id = $1")
        .bind(request_id)
        .execute(&pool_for_assert)
        .await
        .unwrap();

    let retry = client
        .submit_execution(request)
        .await
        .expect("duplicate retry repairs outbox");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);
    let hash_length: i32 =
        sqlx::query_scalar("SELECT octet_length(payload_hash) FROM inbox WHERE request_id = $1")
            .bind(request_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(hash_length, 32);
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(state, "pending");
}

// BUG-03/BUG-04 回归：upgrade 窗口内已存在有效投递（queued/delivered/
// receipt_accepted）但 Outbox 意图行丢失的 Execution，重复受理重试必须把
// 意图补齐为 completed（镜像 reconcile_one_missing_outbox 的语义），绝不
// 能补成 pending——否则 allocator 会对同一 Execution 创建第二条投递。
#[sqlx::test(migrations = "../../migrations")]
async fn duplicate_retry_never_requeues_execution_with_active_delivery(pool: PgPool) {
    use sem_infrastructure::allocator::allocate_one;
    use sem_infrastructure::identity::DataDispatchPolicy;

    let pool_for_assert = pool.clone();
    let base = spawn_server(pool).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();
    let request = submit_request(execution_id, request_id);

    client
        .submit_execution(request.clone())
        .await
        .expect("initial submit");
    // 一台有资格的 Computer/Runner + 心跳/资源快照，使 allocator 能创建投递。
    let computer_id = uuid::Uuid::new_v4();
    let runner_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'dup-retry-it')",
    )
    .bind(computer_id)
    .execute(&pool_for_assert)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version) \
         VALUES ($1, $2, 'active', 1)",
    )
    .bind(runner_id)
    .bind(computer_id)
    .execute(&pool_for_assert)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_heartbeat_state (runner_id, last_beat_at, supervisor_state, \
         accepting_work, draining, active_execution_count, transport) \
         VALUES ($1, now(), 'healthy', true, false, 0, 'internal-http')",
    )
    .bind(runner_id)
    .execute(&pool_for_assert)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner_resource_report (resource_report_id, runner_id, sampled_at, payload) \
         VALUES ($1, $2, now(), '{}'::jsonb)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(runner_id)
    .execute(&pool_for_assert)
    .await
    .unwrap();
    // Allocator 创建 provisional queued 投递并将意图置 completed。
    assert!(allocate_one(
        &pool_for_assert,
        DataDispatchPolicy::default(),
        uuid::Uuid::new_v4()
    )
    .await
    .expect("first allocation"));
    let seeded_delivery: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_delivery WHERE execution_id = $1 AND state = 'queued'",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(
        seeded_delivery, 1,
        "test setup must have one queued delivery"
    );
    // 模拟升级窗口中的意图行丢失（历史/运维不一致状态）。
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool_for_assert)
        .await
        .unwrap();

    let retry = client
        .submit_execution(request)
        .await
        .expect("duplicate retry with active delivery");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);

    let (state, delivery_count): (String, i64) = sqlx::query_as(
        "SELECT o.state, \
         (SELECT count(*) FROM execution_delivery d WHERE d.execution_id = o.execution_id) \
         FROM execution_allocation_outbox o WHERE o.execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(
        (state.as_str(), delivery_count),
        ("completed", 1),
        "repair must reflect the existing queued delivery, not requeue it"
    );
    // 修复后的意图不得触发第二次分配。
    assert!(!allocate_one(
        &pool_for_assert,
        DataDispatchPolicy::default(),
        uuid::Uuid::new_v4()
    )
    .await
    .expect("second allocation must be a no-op"));
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(delivery_count, 1);
}

// BUG-01/BUG-02 回归：缺失意图巡检与真实签名 release 并发（tokio::join! 两个
// 顺序都可能赢）。不变量：release 必 202 受理；无论交错顺序如何，最终
// release_id 已持久，意图要么不存在要么为 cancelled，绝不残留 pending/
// completed 等可派发状态，allocator 不得为已释放执行创建任何投递。
#[sqlx::test(migrations = "../../migrations")]
async fn reconciliation_race_with_real_release_never_redispatches(pool: PgPool) {
    use sem_infrastructure::allocator::reconcile_one_missing_outbox;

    let pool_for_assert = pool.clone();
    let base = spawn_server(pool).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    client
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");
    // 制造 upgrade 窗口缺口：意图行丢失。
    sqlx::query("DELETE FROM execution_allocation_outbox WHERE execution_id = $1")
        .bind(execution_id)
        .execute(&pool_for_assert)
        .await
        .unwrap();

    let release_request_id = uuid::Uuid::new_v4();
    let (release, repaired) = tokio::join!(
        client.request_release(ReleaseExecutionRequest {
            request_id: release_request_id,
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                execution_id,
                release_id: uuid::Uuid::new_v4(),
                expected_binding: ExpectedBindingUnbound,
            }),
        }),
        reconcile_one_missing_outbox(&pool_for_assert)
    );
    let release = release.expect("release must be accepted");
    assert_eq!(release.acceptance, Acceptance::Accepted);
    assert_eq!(
        release.release_disposition,
        ReleaseDisposition::UnboundReleaseFenced
    );
    repaired.expect("reconcile must not error");

    let released: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT release_id FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert!(released.is_some(), "release must have committed");

    let (intent_count, dispatchable): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE state IN ('pending', 'retry_wait', 'leased')) \
         FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(
        dispatchable, 0,
        "no dispatchable intent may survive a released execution"
    );
    assert!(
        intent_count == 0 || intent_count == 1,
        "at most one reconciled intent row may exist"
    );
    if intent_count == 1 {
        let state: String = sqlx::query_scalar(
            "SELECT state FROM execution_allocation_outbox WHERE execution_id = $1",
        )
        .bind(execution_id)
        .fetch_one(&pool_for_assert)
        .await
        .unwrap();
        assert_eq!(
            state, "cancelled",
            "release must fence the reconciled intent"
        );
    }

    assert!(!sem_infrastructure::allocator::allocate_one(
        &pool_for_assert,
        sem_infrastructure::identity::DataDispatchPolicy::default(),
        uuid::Uuid::new_v4(),
    )
    .await
    .expect("allocator must be a no-op for released execution"));
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(delivery_count, 0);
}

// BUG-04/BUG-19 回归：release 已把意图置 cancelled 后，重复受理重试不得把
// cancelled 意图复活为 pending（ON CONFLICT DO NOTHING 只补缺失行）。
#[sqlx::test(migrations = "../../migrations")]
async fn duplicate_retry_after_release_keeps_outbox_cancelled(pool: PgPool) {
    let pool_for_assert = pool.clone();
    let base = spawn_server(pool).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();
    let request = submit_request(execution_id, request_id);

    client
        .submit_execution(request.clone())
        .await
        .expect("initial submit");
    let release = client
        .request_release(ReleaseExecutionRequest {
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                execution_id,
                release_id: uuid::Uuid::new_v4(),
                expected_binding: ExpectedBindingUnbound,
            }),
        })
        .await
        .expect("release");
    assert_eq!(release.acceptance, Acceptance::Accepted);

    let retry = client
        .submit_execution(request)
        .await
        .expect("duplicate retry after release");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);
    let state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(
        state, "cancelled",
        "cancelled intent must never be resurrected"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn submit_is_idempotent_per_request_id(pool: PgPool) {
    let pool_for_assert = pool.clone();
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

    // Durable acceptance and allocation intent commit together; no delivery is
    // created synchronously in the request handler.
    let outbox_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM execution_allocation_outbox WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(outbox_count, 1);
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(delivery_count, 0);

    // Same semantic payload + request_id returns the original acceptance.
    let retry = client
        .submit_execution(submit_request(execution_id, request_id))
        .await
        .expect("retry submit");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);
    assert_eq!(retry.message_id, first.message_id);

    // Reusing the same request_id with a changed semantic payload is a signed 409.
    let mut changed = submit_request(execution_id, request_id);
    changed.payload.prompt.body = "different prompt body".to_owned();
    let error = client
        .submit_execution(changed)
        .await
        .expect_err("same request_id with different payload must conflict");
    assert!(
        matches!(error, idevance_sem_sdk::SemSdkError::IdempotencyConflict(_)),
        "got: {error:?}"
    );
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
    let pool_for_assert = pool.clone();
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
    let outbox_state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(outbox_state, "cancelled");
    let allocated = sem_infrastructure::allocator::allocate_one(
        &pool_for_assert,
        sem_infrastructure::identity::DataDispatchPolicy::default(),
        uuid::Uuid::new_v4(),
    )
    .await
    .unwrap();
    assert!(!allocated, "cancelled outbox must never be leased again");
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(delivery_count, 0);

    // 重复 release（新 request_id，同一执行）→ duplicate echo 原 disposition。
    let retry = release(uuid::Uuid::new_v4()).await.expect("repeat release");
    assert_eq!(retry.acceptance, Acceptance::Duplicate);
    assert_eq!(
        retry.release_disposition,
        ReleaseDisposition::UnboundReleaseFenced
    );
    assert_eq!(retry.release_id, first.release_id);

    // 受理后快照推进到 released_unbound（DEV-TASK-162：release 受理即
    // execution 终态；unbound fenced 态不含绑定事实）。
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
                InfrastructureState::ReleasedUnbound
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
        matches!(err, idevance_sem_sdk::SemSdkError::NotFound(_)),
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
            idevance_sem_sdk::SemSdkError::UnverifiedPreAuthentication { status: 401 }
        ),
        "got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// R2-01/R2-03（数据通道联动）：release 栅栏与 execution 绑定填充。
// 平台通道走 SemClient（真签名）；Runner 通道走本地 router + tower oneshot。
// ---------------------------------------------------------------------------

const RUNNER_AUTHORITY: &str = "sem.internal:8080";
const RUNNER_INGRESS_TOKEN: &str = "test-ingress-token-0123456789abcdef";

fn runner_service_key() -> std::sync::Arc<sem_infrastructure::identity::ServiceIdentityKey> {
    let dir = std::env::temp_dir().join(format!(
        "sem-exec-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    sem_infrastructure::identity::ServiceIdentityKey::load_or_create(
        &dir.join("sem-service-key.json"),
    )
    .expect("service key")
}

/// 最小身份行（仅满足 FK/活跃约束；身份流程另有专测）。
async fn seed_runner_minimal(pool: &PgPool) -> (uuid::Uuid, uuid::Uuid) {
    let computer_id = uuid::Uuid::new_v4();
    let runner_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'it')",
    )
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version)          VALUES ($1, $2, 'active', 1)",
    )
    .bind(runner_id)
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    (computer_id, runner_id)
}

async fn seed_queued_delivery(
    pool: &PgPool,
    execution_id: uuid::Uuid,
    runner_id: uuid::Uuid,
    computer_id: uuid::Uuid,
) -> uuid::Uuid {
    let delivery_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id,          binding_epoch, harness_profile, prompt_content_type, prompt_body, state)          VALUES ($1, $2, $3, $4, 1, 'codex', 'text/plain', 'prompt', 'queued')",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .bind(runner_id)
    .bind(computer_id)
    .execute(pool)
    .await
    .unwrap();
    delivery_id
}

async fn runner_post(
    app: &axum::Router,
    path: &str,
    body: Value,
    session: Option<&str>,
) -> (axum::http::StatusCode, Value) {
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("host", RUNNER_AUTHORITY)
        .header("x-sem-trusted-ingress-token", RUNNER_INGRESS_TOKEN);
    if let Some(session) = session {
        builder = builder.header("x-sem-runner-session", session);
    }
    let request = builder
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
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

fn runner_envelope(message_type: &str, payload: Value) -> Value {
    json!({
        "message_type": message_type,
        "schema_version": 1,
        "request_id": uuid::Uuid::new_v4(),
        "payload": payload,
    })
}

#[sqlx::test(migrations = "../../migrations")]
async fn unbound_release_retracts_queued_delivery(pool: PgPool) {
    // R2-03：release 先赢时 queued 投递必须被栅栏终结为 retracted，
    // dispatch 不得在 release 已受理后推翻裁决（§8.2）。
    let pool1 = pool.clone();
    let base = spawn_server(pool1).await;
    let client = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    client
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");

    let (computer_id, runner_id) = seed_runner_minimal(&pool).await;
    let delivery_id = seed_queued_delivery(&pool, execution_id, runner_id, computer_id).await;
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'completed', completed_at = now() \
         WHERE execution_id = $1",
    )
    .bind(execution_id)
    .execute(&pool)
    .await
    .unwrap();

    let release = client
        .request_release(ReleaseExecutionRequest {
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                execution_id,
                release_id: uuid::Uuid::new_v4(),
                expected_binding: ExpectedBindingUnbound,
            }),
        })
        .await
        .expect("unbound release accepted");
    assert_eq!(release.acceptance, Acceptance::Accepted);
    assert_eq!(
        release.release_disposition,
        ReleaseDisposition::UnboundReleaseFenced
    );

    let (state, release_requested): (String, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT state, release_requested_at FROM execution_delivery WHERE delivery_id = $1",
        )
        .bind(delivery_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        state, "retracted",
        "queued delivery must be fenced to retracted"
    );
    assert!(
        release_requested.is_none(),
        "retracted queued delivery never hands out a release"
    );
    let outbox_state: String =
        sqlx::query_scalar("SELECT state FROM execution_allocation_outbox WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outbox_state, "cancelled");

    // 受理后快照推进到 released_unbound（DEV-TASK-162：release 受理即
    // execution 终态）。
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
                InfrastructureState::ReleasedUnbound
            );
            assert_eq!(snapshot.binding_epoch, None, "retraction never binds");
        }
        ExecutionRead::NotModified { .. } => panic!("condition-less read must be Modified"),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn claim_binds_execution_and_release_fencing_reaches_runner(pool: PgPool) {
    // R2-01+R2-03 跨通道联动：claim 同事务填充 execution 绑定 →
    // unbound release 变为 dispatch-wins（409）→ bound release（对齐
    // epoch）受理 → Runner 下一次 poll 恰一次拿到 release 指令。
    let pool1 = pool.clone();
    let base = spawn_server(pool1).await;
    let platform = client(&base);

    // Runner 通道 router（与 runner_data_channel 测试同一门禁形态）。
    let service_key = runner_service_key();
    let sem_public: VerifyingKey = service_key.signing().verifying_key();
    let runner_app = {
        use sem_application::identity_ports::IdentityPorts;
        use sem_infrastructure::identity::crypto::{
            Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
            Sha256CodeHasher, SystemClock,
        };
        use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
        let ports = IdentityPorts {
            clock: std::sync::Arc::new(SystemClock),
            ids: std::sync::Arc::new(OsIdGenerator),
            random: std::sync::Arc::new(OsRandomSource),
            hasher: std::sync::Arc::new(Sha256CodeHasher),
            verifier: std::sync::Arc::new(Ed25519RunnerKeyVerifier),
            signer: std::sync::Arc::new(ServiceKeySignerAdapter::new(service_key)),
        };
        let state = RunnerChannelState {
            mode: ChannelMode::InternalHttp,
            trusted_ingress_token: Some(RUNNER_INGRESS_TOKEN.into()),
            authority: Some(CanonicalAuthority::parse(RUNNER_AUTHORITY).unwrap()),
            ports: std::sync::Arc::new(ports),
            pool: pool.clone(),
            dispatch: Default::default(),
            install: Default::default(),
        };
        sem_infrastructure::identity::router(std::sync::Arc::new(state))
    };

    // 真实 enroll（issue_enrollment + redeem）拿 runner 身份。
    use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
    use sem_infrastructure::identity::store::PgIdentityTx;
    // admin 侧 ports（仅用 ids/clock；signer/verifier 在 enroll 路径不使用）。
    struct AdminNoopSigner;
    impl sem_application::identity_ports::ServiceKeySigner for AdminNoopSigner {
        fn key_id(&self) -> &str {
            "admin-unused"
        }
        fn sign(&self, _: &[u8]) -> Result<[u8; 64], sem_domain::IdentityError> {
            Err(sem_domain::IdentityError::SignatureInvalid)
        }
    }
    struct AdminNoopVerifier;
    impl sem_application::identity_ports::RunnerKeyVerifier for AdminNoopVerifier {
        fn verify(
            &self,
            _: &[u8; 32],
            _: &[u8],
            _: &[u8; 64],
        ) -> Result<(), sem_domain::IdentityError> {
            Err(sem_domain::IdentityError::SignatureInvalid)
        }
    }
    let admin_ports = sem_application::identity_ports::IdentityPorts {
        clock: std::sync::Arc::new(sem_infrastructure::identity::crypto::SystemClock),
        ids: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsIdGenerator),
        random: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsRandomSource),
        hasher: std::sync::Arc::new(sem_infrastructure::identity::crypto::Sha256CodeHasher),
        verifier: std::sync::Arc::new(AdminNoopVerifier),
        signer: std::sync::Arc::new(AdminNoopSigner),
    };
    let runner_key = SigningKey::from_bytes(&[50u8; 32]);
    let issued = {
        let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
        let issued = issue_enrollment(
            &mut tx,
            &admin_ports,
            IssueEnrollmentCommand {
                display_name: "exec-it".into(),
                operator: "test".into(),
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
        &runner_app,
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
    assert_eq!(status, axum::http::StatusCode::CREATED, "redeem: {body}");
    let computer_id: uuid::Uuid = body["computer_id"].as_str().unwrap().parse().unwrap();
    let runner_id: uuid::Uuid = body["runner_id"].as_str().unwrap().parse().unwrap();

    // 开数据会话（PoP 四步序）。
    let session_id = open_data_session(&runner_app, &sem_public, &runner_key, computer_id).await;
    let (status, body) = runner_post(
        &runner_app,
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
    assert_eq!(status, axum::http::StatusCode::OK, "heartbeat: {body}");
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/resource-reports",
        runner_envelope(
            "runner.data.resource_report",
            json!({"sampled_at": 1u64, "cpu": {"logical_cores": {"value": 4}}}),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "report: {body}");

    // 平台受理 + 投递 + claim。
    let execution_id = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");
    let delivery_id = seed_queued_delivery(&pool, execution_id, runner_id, computer_id).await;
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "poll: {body}");
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["deliveries"][0]["delivery_id"], json!(delivery_id));

    // claim 已绑定 execution（R2-01）。
    let bound_epoch: Option<i64> =
        sqlx::query_scalar("SELECT binding_epoch FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bound_epoch, Some(1));

    // unbound release → dispatch wins（409 + actual epoch）。
    let err = platform
        .request_release(ReleaseExecutionRequest {
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                execution_id,
                release_id: uuid::Uuid::new_v4(),
                expected_binding: ExpectedBindingUnbound,
            }),
        })
        .await
        .expect_err("dispatch must win against unbound release");
    match err {
        idevance_sem_sdk::SemSdkError::FencingConflict(
            idevance_sem_sdk::FencingConflict::DispatchWins {
                actual_binding_epoch,
            },
        ) => assert_eq!(actual_binding_epoch, 1),
        other => panic!("expected DispatchWins, got {other:?}"),
    }

    // bound release（对齐 epoch 1）受理；投递打 release_requested。
    let release_id = uuid::Uuid::new_v4();
    let release = platform
        .request_release(ReleaseExecutionRequest {
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Bound(BoundReleaseRequest {
                execution_id,
                release_id,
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

    // Runner 下一次 poll 恰一次拿到 release 指令。
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "handout poll: {body}");
    let releases = body["releases"].as_array().unwrap();
    assert_eq!(releases.len(), 1, "{body}");
    assert_eq!(releases[0]["execution_id"], json!(execution_id));
    assert_eq!(releases[0]["release_id"], json!(release.release_id));
    let (_, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(
        body["releases"].as_array().unwrap().len(),
        0,
        "exactly-once"
    );
}

/// 演练断点 B 端到端等价合成场景（真机 execution c93b93ca）：E1 claim +
/// receipt 后平台 bound release（真端点）——投递必须终态 retracted 且
/// release 指令仍恰一次交接；随后 E2 经 allocator 立即分配到同一计算机
/// （修复前被滞留投递永久排除，无限 NO_ELIGIBLE_COMPUTER 重试）。
#[sqlx::test(migrations = "../../migrations")]
async fn bound_release_terminalizes_delivery_and_unblocks_allocation(pool: PgPool) {
    use sem_infrastructure::allocator::allocate_one;
    use sem_infrastructure::identity::DataDispatchPolicy;

    let pool1 = pool.clone();
    let base = spawn_server(pool1).await;
    let platform = client(&base);

    // Runner 通道 router（与 claim_binds 测试同一门禁形态）+ 真实 enroll +
    // 数据会话 + 心跳 + 资源上报（满足 allocator 资格谓词）。
    let service_key = runner_service_key();
    let sem_public: VerifyingKey = service_key.signing().verifying_key();
    let runner_app = {
        use sem_application::identity_ports::IdentityPorts;
        use sem_infrastructure::identity::crypto::{
            Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
            Sha256CodeHasher, SystemClock,
        };
        use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
        let ports = IdentityPorts {
            clock: std::sync::Arc::new(SystemClock),
            ids: std::sync::Arc::new(OsIdGenerator),
            random: std::sync::Arc::new(OsRandomSource),
            hasher: std::sync::Arc::new(Sha256CodeHasher),
            verifier: std::sync::Arc::new(Ed25519RunnerKeyVerifier),
            signer: std::sync::Arc::new(ServiceKeySignerAdapter::new(service_key)),
        };
        let state = RunnerChannelState {
            mode: ChannelMode::InternalHttp,
            trusted_ingress_token: Some(RUNNER_INGRESS_TOKEN.into()),
            authority: Some(CanonicalAuthority::parse(RUNNER_AUTHORITY).unwrap()),
            ports: std::sync::Arc::new(ports),
            pool: pool.clone(),
            dispatch: Default::default(),
            install: Default::default(),
        };
        sem_infrastructure::identity::router(std::sync::Arc::new(state))
    };
    use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
    use sem_infrastructure::identity::store::PgIdentityTx;
    struct AdminNoopSigner;
    impl sem_application::identity_ports::ServiceKeySigner for AdminNoopSigner {
        fn key_id(&self) -> &str {
            "admin-unused"
        }
        fn sign(&self, _: &[u8]) -> Result<[u8; 64], sem_domain::IdentityError> {
            Err(sem_domain::IdentityError::SignatureInvalid)
        }
    }
    struct AdminNoopVerifier;
    impl sem_application::identity_ports::RunnerKeyVerifier for AdminNoopVerifier {
        fn verify(
            &self,
            _: &[u8; 32],
            _: &[u8],
            _: &[u8; 64],
        ) -> Result<(), sem_domain::IdentityError> {
            Err(sem_domain::IdentityError::SignatureInvalid)
        }
    }
    let admin_ports = sem_application::identity_ports::IdentityPorts {
        clock: std::sync::Arc::new(sem_infrastructure::identity::crypto::SystemClock),
        ids: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsIdGenerator),
        random: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsRandomSource),
        hasher: std::sync::Arc::new(sem_infrastructure::identity::crypto::Sha256CodeHasher),
        verifier: std::sync::Arc::new(AdminNoopVerifier),
        signer: std::sync::Arc::new(AdminNoopSigner),
    };
    let runner_key = SigningKey::from_bytes(&[60u8; 32]);
    let issued = {
        let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
        let issued = issue_enrollment(
            &mut tx,
            &admin_ports,
            IssueEnrollmentCommand {
                display_name: "rehearsal-it".into(),
                operator: "test".into(),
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
        &runner_app,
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
    assert_eq!(status, axum::http::StatusCode::CREATED, "redeem: {body}");
    let computer_id: uuid::Uuid = body["computer_id"].as_str().unwrap().parse().unwrap();
    let runner_id: uuid::Uuid = body["runner_id"].as_str().unwrap().parse().unwrap();
    let session_id = open_data_session(&runner_app, &sem_public, &runner_key, computer_id).await;
    let (status, body) = runner_post(
        &runner_app,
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
    assert_eq!(status, axum::http::StatusCode::OK, "heartbeat: {body}");
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/resource-reports",
        runner_envelope(
            "runner.data.resource_report",
            json!({"sampled_at": 1u64, "cpu": {"logical_cores": {"value": 4}}}),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "report: {body}");

    // E1：平台受理（accept 建 pending outbox）→ 投递（模拟 allocator 已完成
    // 分配）→ poll claim → receipt。
    let e1 = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(e1, uuid::Uuid::new_v4()))
        .await
        .expect("submit e1");
    let delivery_id = seed_queued_delivery(&pool, e1, runner_id, computer_id).await;
    sqlx::query(
        "UPDATE execution_allocation_outbox SET state = 'completed', completed_at = now() \
         WHERE execution_id = $1",
    )
    .bind(e1)
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "claim poll: {body}");
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 1, "{body}");
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/receipts",
        runner_envelope(
            "runner.data.execution_receipt",
            json!({"delivery_id": delivery_id}),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "receipt: {body}");
    assert_eq!(body["receipt"], json!("accepted"));

    // 平台 bound release（真端点）：投递终态 retracted + 打标。
    let release = platform
        .request_release(ReleaseExecutionRequest {
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Bound(BoundReleaseRequest {
                execution_id: e1,
                release_id: uuid::Uuid::new_v4(),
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
    let (d1_state, release_requested): (String, Option<chrono::DateTime<chrono::Utc>>) =
        sqlx::query_as(
            "SELECT state, release_requested_at FROM execution_delivery WHERE delivery_id = $1",
        )
        .bind(delivery_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        d1_state, "retracted",
        "platform release terminalizes delivery"
    );
    assert!(release_requested.is_some(), "release provenance preserved");

    // release 指令仍恰一次交接（终态投递不丢失交接）。
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "handout poll: {body}");
    let releases = body["releases"].as_array().unwrap();
    assert_eq!(releases.len(), 1, "{body}");
    assert_eq!(releases[0]["execution_id"], json!(e1));
    assert_eq!(releases[0]["release_id"], json!(release.release_id));
    let (_, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(
        body["releases"].as_array().unwrap().len(),
        0,
        "exactly-once"
    );

    // E2（演练 execution c93b93ca 等价物）：同一计算机重新 eligible。
    let e2 = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(e2, uuid::Uuid::new_v4()))
        .await
        .expect("submit e2");
    assert!(
        allocate_one(&pool, DataDispatchPolicy::default(), uuid::Uuid::new_v4())
            .await
            .unwrap()
    );
    let (d2_computer, d2_state): (uuid::Uuid, String) =
        sqlx::query_as("SELECT computer_id, state FROM execution_delivery WHERE execution_id = $1")
            .bind(e2)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(d2_computer, computer_id);
    assert_eq!(d2_state, "queued");
}

/// 数据会话 PoP 全流程（challenge 验签 → transcript → PoP → session id）。
async fn open_data_session(
    app: &axum::Router,
    sem_public: &VerifyingKey,
    runner_key: &SigningKey,
    computer_id: uuid::Uuid,
) -> String {
    use ed25519_dalek::{Signer, Verifier};
    use sem_protocol::runner_identity::{auth_signed_bytes, AuthChallengeResult};
    let (status, challenge) = runner_post(
        app,
        "/internal/runner/v1/auth/challenges",
        runner_envelope(
            "runner.auth.challenge",
            json!({"computer_id": computer_id, "purpose": "data_session"}),
        ),
        None,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "challenge: {challenge}");
    let result: AuthChallengeResult = serde_json::from_value(challenge).unwrap();
    // SEM 挑战验签（pinned key）——与身份通道同一信任序。
    let signed = sem_protocol::runner_identity::challenge_envelope_signed_bytes(
        &result.envelope,
        RUNNER_AUTHORITY,
    )
    .unwrap();
    let rebuilt = sem_protocol::canonical::canonical_json(
        &sem_protocol::runner_identity::auth_transcript(&result.envelope, RUNNER_AUTHORITY, None),
    )
    .unwrap();
    assert_eq!(rebuilt, result.canonical_transcript.as_bytes());
    let signature = ed25519_dalek::Signature::from_slice(
        &STANDARD.decode(&result.sem_service.signature).unwrap(),
    )
    .unwrap();
    sem_public
        .verify(&signed, &signature)
        .expect("SEM challenge signature verifies");
    let transcript = auth_signed_bytes(&result.envelope, RUNNER_AUTHORITY, None).unwrap();
    let signature = STANDARD.encode(runner_key.sign(&transcript).to_bytes());
    let (status, body) = runner_post(
        app,
        "/internal/runner/v1/data/sessions",
        runner_envelope(
            "runner.data.session",
            json!({
                "computer_id": computer_id,
                "challenge_id": result.envelope.challenge_id,
                "nonce": result.envelope.nonce,
                "signature": signature,
            }),
        ),
        None,
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "session: {body}");
    body["session_id"].as_str().unwrap().to_owned()
}

// ---------------------------------------------------------------------------
// R3-01：Claim×Release 行锁全局序——claim 先赢镜像场景（真 PostgreSQL）
// ---------------------------------------------------------------------------

/// 观察专用连接池：`#[sqlx::test]` 交给测试的池上限为 5 连接，而屏障
/// 用例中 claim / reconcile / release 的停泊事务必须持有处理器池连接
/// 直到屏障提交；若屏障事务与 pg_blocking_pids 探针与之共用同一池，在
/// 多用例并行把数据库 saturate 时会被 acquire 排队饿死（已真实复现
/// PoolTimedOut）。按 DATABASE_URL 直连同一测试库另开观察池，使观测
/// 通道（屏障 + 探针）的容量与处理器通道互不影响。
async fn observer_pool(test_pool: &PgPool) -> PgPool {
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(test_pool)
        .await
        .expect("current database");
    let mut url = url::Url::parse(&std::env::var("DATABASE_URL").expect("DATABASE_URL set"))
        .expect("DATABASE_URL parses");
    url.set_path(&database);
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .connect(url.as_str())
        .await
        .expect("observer pool connects to the test database")
}

/// pg_stat_activity 超时现场行：(pid, state, wait_event_type, wait_event, query)。
type PgActivityRow = (i32, Option<String>, Option<String>, Option<String>, String);

/// 确定性锁屏障：等待某个后端事务被 `blocker_pid` 阻塞（以
/// pg_stat_activity/pg_blocking_pids 的真实数据库状态为同步点，
/// 不靠 sleep 猜测时序），返回被阻塞的 pid。超时即失败，但失败前先
/// dump 本测试库全部后端的真实状态（state/wait_event/当前语句），把
/// 锁屏障证据失败变成可审计的现场。
async fn wait_for_blocked_by(pool: &PgPool, blocker_pid: i32, timeout: std::time::Duration) -> i32 {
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
        if tokio::time::Instant::now() >= deadline {
            let rows: Vec<PgActivityRow> = sqlx::query_as(
                "SELECT pid, state, wait_event_type, wait_event, coalesce(left(query, 160), '') \
                     FROM pg_stat_activity WHERE datname = current_database()",
            )
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            panic!(
                "no backend became blocked by pid {blocker_pid} within {timeout:?}; \
                 backends at timeout: {rows:?}"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// R3-01 镜像场景（claim 先赢）：屏障事务 T2 先持有 delivery 行锁；claim
/// 依修复后的锁序先锁 execution 行、再停泊在 delivery 行 UPDATE 上——此时
/// 它持有 execution 行锁（NOWAIT 探针报 55P03 即运行时锁序判据；修复前的
/// delivery→execution 顺序下 claim 会经 SKIP LOCKED 跳过被锁行直接返回，
/// execution 行不会被锁住）。随后真实签名 release 进入，其第一条语句
/// （execution FOR UPDATE）停泊在 claim 持有的 execution 行锁上，阻塞者
/// 必为 claim 事务而非测试屏障事务。屏障提交后 claim 完成绑定与交付，
/// release 按栅栏受理（bound、epoch 对齐），下一次 poll 恰一次拿到
/// release 交接——全链无死锁，最终状态为合法串行化结果。
#[sqlx::test(migrations = "../../migrations")]
async fn release_blocks_on_claim_execution_lock_not_delivery(pool: PgPool) {
    let pool1 = pool.clone();
    let obs = observer_pool(&pool).await;
    let base = spawn_server(pool1).await;
    let platform = client(&base);

    // Runner 通道 router（与 claim_binds_execution_and_release_fencing_reaches_runner 同一形态）。
    let service_key = runner_service_key();
    let sem_public: VerifyingKey = service_key.signing().verifying_key();
    let runner_app = {
        use sem_application::identity_ports::IdentityPorts;
        use sem_infrastructure::identity::crypto::{
            Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
            Sha256CodeHasher, SystemClock,
        };
        use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};
        let ports = IdentityPorts {
            clock: std::sync::Arc::new(SystemClock),
            ids: std::sync::Arc::new(OsIdGenerator),
            random: std::sync::Arc::new(OsRandomSource),
            hasher: std::sync::Arc::new(Sha256CodeHasher),
            verifier: std::sync::Arc::new(Ed25519RunnerKeyVerifier),
            signer: std::sync::Arc::new(ServiceKeySignerAdapter::new(service_key)),
        };
        let state = RunnerChannelState {
            mode: ChannelMode::InternalHttp,
            trusted_ingress_token: Some(RUNNER_INGRESS_TOKEN.into()),
            authority: Some(CanonicalAuthority::parse(RUNNER_AUTHORITY).unwrap()),
            ports: std::sync::Arc::new(ports),
            pool: pool.clone(),
            dispatch: Default::default(),
            install: Default::default(),
        };
        sem_infrastructure::identity::router(std::sync::Arc::new(state))
    };

    // 真实 enroll（issue_enrollment + redeem）拿 runner 身份。
    use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
    use sem_infrastructure::identity::store::PgIdentityTx;
    struct AdminNoopSigner;
    impl sem_application::identity_ports::ServiceKeySigner for AdminNoopSigner {
        fn key_id(&self) -> &str {
            "admin-unused"
        }
        fn sign(&self, _: &[u8]) -> Result<[u8; 64], sem_domain::IdentityError> {
            Err(sem_domain::IdentityError::SignatureInvalid)
        }
    }
    struct AdminNoopVerifier;
    impl sem_application::identity_ports::RunnerKeyVerifier for AdminNoopVerifier {
        fn verify(
            &self,
            _: &[u8; 32],
            _: &[u8],
            _: &[u8; 64],
        ) -> Result<(), sem_domain::IdentityError> {
            Err(sem_domain::IdentityError::SignatureInvalid)
        }
    }
    let admin_ports = sem_application::identity_ports::IdentityPorts {
        clock: std::sync::Arc::new(sem_infrastructure::identity::crypto::SystemClock),
        ids: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsIdGenerator),
        random: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsRandomSource),
        hasher: std::sync::Arc::new(sem_infrastructure::identity::crypto::Sha256CodeHasher),
        verifier: std::sync::Arc::new(AdminNoopVerifier),
        signer: std::sync::Arc::new(AdminNoopSigner),
    };
    let runner_key = SigningKey::from_bytes(&[60u8; 32]);
    let issued = {
        let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
        let issued = issue_enrollment(
            &mut tx,
            &admin_ports,
            IssueEnrollmentCommand {
                display_name: "lock-order-it".into(),
                operator: "test".into(),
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
        &runner_app,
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
    assert_eq!(status, axum::http::StatusCode::CREATED, "redeem: {body}");
    let computer_id: uuid::Uuid = body["computer_id"].as_str().unwrap().parse().unwrap();
    let runner_id: uuid::Uuid = body["runner_id"].as_str().unwrap().parse().unwrap();
    let session_id = open_data_session(&runner_app, &sem_public, &runner_key, computer_id).await;
    let (status, body) = runner_post(
        &runner_app,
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
    assert_eq!(status, axum::http::StatusCode::OK, "heartbeat: {body}");
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/resource-reports",
        runner_envelope(
            "runner.data.resource_report",
            json!({"sampled_at": 1u64, "cpu": {"logical_cores": {"value": 4}}}),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "report: {body}");

    // 平台受理 + queued 投递。
    let execution_id = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");
    let delivery_id = seed_queued_delivery(&pool, execution_id, runner_id, computer_id).await;

    // T2：持有 delivery 行锁（观察池连接，与处理器池互不挤占）。
    let (t2, barrier_pid) = delivery_lock_barrier(&obs, delivery_id).await;

    // 并发 claim：停泊在 delivery 行 UPDATE 上（已持 execution 行锁）。
    let claim_task = tokio::spawn({
        let runner_app = runner_app.clone();
        let session_id = session_id.clone();
        async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                runner_post(
                    &runner_app,
                    "/internal/runner/v1/data/executions/poll",
                    runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
                    Some(&session_id),
                ),
            )
            .await
            .expect("claim completes within timeout")
        }
    });
    let claim_pid =
        wait_for_blocked_by(&obs, barrier_pid, std::time::Duration::from_secs(30)).await;

    // 锁序探针：execution 行此刻必被停泊中的 claim 持有（55P03）。
    let probe_err =
        sqlx::query("SELECT 1 FROM execution WHERE execution_id = $1 FOR UPDATE NOWAIT")
            .bind(execution_id)
            .fetch_optional(&pool)
            .await
            .expect_err("execution row must be locked by the parked claim (fixed order)");
    assert_eq!(
        probe_err.as_database_error().unwrap().code().as_deref(),
        Some("55P03")
    );

    // 并发 release（真签名通道）：首条语句停泊在 claim 的 execution 行锁上。
    let release_task = tokio::spawn(async move {
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            platform.request_release(ReleaseExecutionRequest {
                request_id: uuid::Uuid::new_v4(),
                message_id: uuid::Uuid::new_v4(),
                correlation_id: None,
                payload: ExecutionReleaseRequest::Bound(BoundReleaseRequest {
                    execution_id,
                    release_id: uuid::Uuid::new_v4(),
                    expected_binding: ExpectedBindingBound::Bound { binding_epoch: 1 },
                    stop_policy: StopPolicy {
                        mode: StopPolicyMode::GracefulThenForce,
                        grace_period_seconds: 5,
                    },
                }),
            }),
        )
        .await
        .expect("release completes within timeout")
    });
    let release_pid =
        wait_for_blocked_by(&obs, claim_pid, std::time::Duration::from_secs(30)).await;
    // release 的阻塞者必是 claim（而非 delivery 行屏障）——execution 锁先于 delivery 锁。
    let blockers: Vec<i32> = sqlx::query_scalar("SELECT pg_blocking_pids($1)")
        .bind(release_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        blockers.contains(&claim_pid),
        "release must queue behind the claim's execution lock, got {blockers:?}"
    );
    assert!(
        !blockers.contains(&barrier_pid),
        "release must not queue behind the delivery-row barrier, got {blockers:?}"
    );

    // 屏障放行：claim 完成绑定 + 交付；release 被栅栏受理。
    t2.commit().await.unwrap();
    let (status, poll) = claim_task.await.expect("join");
    assert_eq!(status, axum::http::StatusCode::OK, "{poll}");
    assert_eq!(poll["deliveries"].as_array().unwrap().len(), 1, "{poll}");

    let release = release_task
        .await
        .expect("join")
        .expect("bound release accepted");
    assert_eq!(release.acceptance, Acceptance::Accepted);
    assert_eq!(
        release.release_disposition,
        ReleaseDisposition::BoundReleaseAccepted
    );

    // 有效串行化结果：绑定成立，release 随后受理并终态化投递（平台释放即
    // 交付终结；release_requested_at 保留来源事实）。
    let (bound,): (Option<i64>,) =
        sqlx::query_as("SELECT binding_epoch FROM execution WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bound, Some(1));
    let (state, requested): (String, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT state, release_requested_at FROM execution_delivery WHERE delivery_id = $1",
    )
    .bind(delivery_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, "retracted");
    assert!(requested.is_some());

    // 下一次 poll 恰一次拿到 release 交接（binding epoch 一致，delivery 打交接标）。
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": 0})),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 0, "{body}");
    let releases = body["releases"].as_array().unwrap();
    assert_eq!(releases.len(), 1, "{body}");
    assert_eq!(releases[0]["binding_epoch"], json!(1));
    let (handed,): (Option<chrono::DateTime<chrono::Utc>>,) = sqlx::query_as(
        "SELECT release_delivered_at FROM execution_delivery WHERE delivery_id = $1",
    )
    .bind(delivery_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(handed.is_some(), "handover must stamp release_delivered_at");
}

// ---------------------------------------------------------------------------
// D-1 并发最终验证：真实生产 Runner poll/claim 端点 × stale reallocation /
// release（独立审查要求的真实端点并发对拍；全部真实 PostgreSQL migration，
// 顺序由 pg_blocking_pids 行锁屏障确定性控制，不靠 sleep 或 task 启动序）。
// ---------------------------------------------------------------------------

/// enroll/admin 路径的 noop signer/verifier（enroll 流程不使用签名/验签）。
struct FixtureNoopSigner;
impl sem_application::identity_ports::ServiceKeySigner for FixtureNoopSigner {
    fn key_id(&self) -> &str {
        "admin-unused"
    }
    fn sign(&self, _: &[u8]) -> Result<[u8; 64], sem_domain::IdentityError> {
        Err(sem_domain::IdentityError::SignatureInvalid)
    }
}
struct FixtureNoopVerifier;
impl sem_application::identity_ports::RunnerKeyVerifier for FixtureNoopVerifier {
    fn verify(
        &self,
        _: &[u8; 32],
        _: &[u8],
        _: &[u8; 64],
    ) -> Result<(), sem_domain::IdentityError> {
        Err(sem_domain::IdentityError::SignatureInvalid)
    }
}

/// 真实 Runner 通道完整夹具：生产 identity router + 真实 enroll/redeem +
/// PoP 数据会话 + 真实 heartbeat/资源上报端点。后续 poll 走同一 router。
async fn spawn_real_runner_fixture(
    pool: &PgPool,
) -> (axum::Router, String, uuid::Uuid, uuid::Uuid) {
    use sem_application::identity_ports::IdentityPorts;
    use sem_infrastructure::identity::crypto::{
        Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, ServiceKeySignerAdapter,
        Sha256CodeHasher, SystemClock,
    };
    use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode, RunnerChannelState};

    let service_key = runner_service_key();
    let sem_public: VerifyingKey = service_key.signing().verifying_key();
    let ports = IdentityPorts {
        clock: std::sync::Arc::new(SystemClock),
        ids: std::sync::Arc::new(OsIdGenerator),
        random: std::sync::Arc::new(OsRandomSource),
        hasher: std::sync::Arc::new(Sha256CodeHasher),
        verifier: std::sync::Arc::new(Ed25519RunnerKeyVerifier),
        signer: std::sync::Arc::new(ServiceKeySignerAdapter::new(service_key)),
    };
    let state = RunnerChannelState {
        mode: ChannelMode::InternalHttp,
        trusted_ingress_token: Some(RUNNER_INGRESS_TOKEN.into()),
        authority: Some(CanonicalAuthority::parse(RUNNER_AUTHORITY).unwrap()),
        ports: std::sync::Arc::new(ports),
        pool: pool.clone(),
        dispatch: Default::default(),
        install: Default::default(),
    };
    let runner_app = sem_infrastructure::identity::router(std::sync::Arc::new(state));

    // 真实 enroll（issue_enrollment + redeem 端点）。
    use sem_application::identity::{issue_enrollment, IssueEnrollmentCommand};
    use sem_infrastructure::identity::store::PgIdentityTx;
    let admin_ports = sem_application::identity_ports::IdentityPorts {
        clock: std::sync::Arc::new(sem_infrastructure::identity::crypto::SystemClock),
        ids: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsIdGenerator),
        random: std::sync::Arc::new(sem_infrastructure::identity::crypto::OsRandomSource),
        hasher: std::sync::Arc::new(sem_infrastructure::identity::crypto::Sha256CodeHasher),
        verifier: std::sync::Arc::new(FixtureNoopVerifier),
        signer: std::sync::Arc::new(FixtureNoopSigner),
    };
    let runner_key = SigningKey::from_bytes(&[71u8; 32]);
    let issued = {
        let mut tx = PgIdentityTx::begin(pool).await.unwrap();
        let issued = issue_enrollment(
            &mut tx,
            &admin_ports,
            IssueEnrollmentCommand {
                display_name: "d1-concurrency-it".into(),
                operator: "test".into(),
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
        &runner_app,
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
    assert_eq!(status, axum::http::StatusCode::CREATED, "redeem: {body}");
    let computer_id: uuid::Uuid = body["computer_id"].as_str().unwrap().parse().unwrap();
    let runner_id: uuid::Uuid = body["runner_id"].as_str().unwrap().parse().unwrap();

    // 真实数据会话（PoP 四步序）。
    let session_id = open_data_session(&runner_app, &sem_public, &runner_key, computer_id).await;

    // 真实 heartbeat + 资源上报端点（派发资格夹具）。
    post_heartbeat(&runner_app, &session_id, true).await;
    let (status, body) = runner_post(
        &runner_app,
        "/internal/runner/v1/data/resource-reports",
        runner_envelope(
            "runner.data.resource_report",
            json!({"sampled_at": 1u64, "cpu": {"logical_cores": {"value": 4}}}),
        ),
        Some(&session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CREATED, "report: {body}");

    (runner_app, session_id, computer_id, runner_id)
}

/// 通过真实 heartbeat 端点写入心跳：`accepting_work` 直接控制派发资格
/// 谓词（false = 失格，true = 复格并刷新 last_beat_at）。仅可在无人
/// 停泊持有 session FOR SHARE 锁的窗口调用（见 TEST-01 注释）。
async fn post_heartbeat(runner_app: &axum::Router, session_id: &str, accepting_work: bool) {
    let (status, body) = runner_post(
        runner_app,
        "/internal/runner/v1/data/heartbeats",
        runner_envelope(
            "runner.data.heartbeat",
            json!({
                "supervisor_state": "healthy",
                "accepting_work": accepting_work,
                "draining": false,
                "active_execution_count": 0,
            }),
        ),
        Some(session_id),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "heartbeat: {body}");
}

/// 真实 poll 请求（生产 poll_endpoint → claim_once 全链）。
async fn real_poll(
    runner_app: &axum::Router,
    session_id: &str,
    wait_ms: u64,
) -> (axum::http::StatusCode, Value) {
    runner_post(
        runner_app,
        "/internal/runner/v1/data/executions/poll",
        runner_envelope("runner.data.execution_poll", json!({"wait_ms": wait_ms})),
        Some(session_id),
    )
    .await
}

/// 锁屏障：独立测试事务持有 delivery 行锁并记录本事务后端 pid。生产
/// 写者（claim/reconcile/release）依其固定语句序先取 execution 行锁、
/// 再停泊在该行锁上——停泊即构成「已持有 execution 行锁」的运行时
/// 证据；顺序由 pg_blocking_pids 观测（见 wait_for_blocked_by），
/// 不靠 sleep 或 task 启动序。
async fn delivery_lock_barrier(
    pool: &PgPool,
    delivery_id: uuid::Uuid,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32) {
    let mut barrier = pool.begin().await.expect("barrier transaction");
    sqlx::query("SELECT 1 FROM execution_delivery WHERE delivery_id = $1 FOR UPDATE")
        .bind(delivery_id)
        .fetch_optional(&mut *barrier)
        .await
        .expect("barrier row lock")
        .expect("queued delivery row must exist");
    let barrier_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *barrier)
        .await
        .expect("barrier backend pid");
    (barrier, barrier_pid)
}

/// TEST-01（claim 先赢，双真实端点）：真实 poll 在 claim_once 中先取
/// execution 行锁、停泊在 delivery UPDATE（屏障事务持 delivery 行锁）；
/// 此时 stale reallocation 进入生产 reconcile 路径，被 pg_blocking_pids
/// 证实停泊在 claim 持有的 execution 行锁上；屏障提交后 claim 绑定提交，
/// reconcile 锁下重验失败退出。全链无死锁、无第二条投递、无错误重绑。
#[sqlx::test(migrations = "../../migrations")]
async fn real_claim_wins_and_parks_stale_reconciliation_on_execution_lock(pool: PgPool) {
    use sem_infrastructure::allocator::{allocate_one, reconcile_one_stale_queued};
    use sem_infrastructure::identity::DataDispatchPolicy;

    let pool_for_assert = pool.clone();
    let obs = observer_pool(&pool_for_assert).await;
    let base = spawn_server(pool).await;
    let platform = client(&base);
    let (runner_app, session_id, _computer_id, runner_id) =
        spawn_real_runner_fixture(&pool_for_assert).await;

    // 平台受理 + 真实 allocator 创建 queued 投递（生产 writer，非夹具 insert）。
    let execution_id = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");
    assert!(allocate_one(
        &pool_for_assert,
        DataDispatchPolicy::default(),
        uuid::Uuid::new_v4()
    )
    .await
    .expect("allocator creates the queued delivery"));
    let delivery_id: uuid::Uuid = sqlx::query_scalar(
        "SELECT delivery_id FROM execution_delivery WHERE execution_id = $1 AND state = 'queued'",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();

    // 锁屏障：持 delivery 行锁，让真实 claim_once 停泊在 delivery UPDATE
    // （该语句在 execution FOR UPDATE 之后，故停泊即证明 claim 持有
    // execution 行锁——生产代码语句序固定，无需修改生产代码）。
    let (barrier, barrier_pid) = delivery_lock_barrier(&obs, delivery_id).await;

    let poll_app = runner_app.clone();
    let poll_session = session_id.clone();
    let poll_task = tokio::spawn(async move { real_poll(&poll_app, &poll_session, 0).await });
    let claim_pid =
        wait_for_blocked_by(&obs, barrier_pid, std::time::Duration::from_secs(30)).await;

    // Runner 失声（夹具直改心跳行；生产语义等价于心跳停发）→ queued 投递
    // 成为 stale reallocation 候选。
    sqlx::query(
        "UPDATE runner_heartbeat_state SET last_beat_at = now() - interval '2 hours' \
         WHERE runner_id = $1",
    )
    .bind(runner_id)
    .execute(&pool_for_assert)
    .await
    .unwrap();

    // 生产 reconcile 进入：初始候选读可见 queued（claim 未提交），随后必须
    // 停泊在 claim 持有的 execution 行锁上（锁序证据）。
    let reconcile_pool = pool_for_assert.clone();
    let reconcile_task = tokio::spawn(async move {
        reconcile_one_stale_queued(&reconcile_pool, DataDispatchPolicy::default()).await
    });
    let reconcile_pid =
        wait_for_blocked_by(&obs, claim_pid, std::time::Duration::from_secs(30)).await;
    assert_ne!(
        reconcile_pid, claim_pid,
        "reconciliation must be the blocked backend"
    );

    // Runner 恢复心跳：这里必须用夹具直写心跳行——真实 heartbeat 端点的
    // 会话中间件会 UPDATE runner_data_session.last_seen_at，而 claim 事务
    // 恰持有该行的 FOR SHARE 锁直至提交，屏障期间走端点会构造出
    // heartbeat→claim→barrier→测试线程 的循环等待（已在真实数据库中复现
    // 并定位）。心跳行直写与 heartbeat 端点的持久化效果等价；真实端点在
    // 本夹具构建与 TEST-02（无 claim 停泊窗口）均有真实覆盖。claim 的
    // 资格谓词在其 UPDATE 时点重新求值，恢复后的心跳使其成立。
    sqlx::query("UPDATE runner_heartbeat_state SET last_beat_at = now() WHERE runner_id = $1")
        .bind(runner_id)
        .execute(&pool_for_assert)
        .await
        .unwrap();

    barrier.commit().await.unwrap();
    let (poll_status, poll_body) = poll_task.await.unwrap();
    assert_eq!(poll_status, axum::http::StatusCode::OK, "poll: {poll_body}");
    let deliveries = poll_body["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 1, "real claim must win: {poll_body}");
    assert_eq!(deliveries[0]["delivery_id"], json!(delivery_id));

    assert!(
        !reconcile_task
            .await
            .unwrap()
            .expect("reconcile must not error"),
        "reconciliation must bail once the real claim has bound the execution"
    );

    // 终态：真实 claim 的绑定恰一次建立，投递 delivered，无第二条有效投递。
    let (delivery_state, binding): (String, (Option<uuid::Uuid>, Option<i64>)) = sqlx::query_as(
        "SELECT (SELECT state FROM execution_delivery WHERE delivery_id = $1), \
         (SELECT (runner_id, binding_epoch) FROM execution WHERE execution_id = $2)",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(
        delivery_state, "delivered",
        "claimed delivery must not be retracted"
    );
    assert_eq!(binding, (Some(runner_id), Some(1)));
    let (active_count, total_count): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE state IN ('queued', 'delivered', 'receipt_accepted')), \
         count(*) FROM execution_delivery WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!((active_count, total_count), (1, 1));
    let (outbox_state, release_id): (String, Option<uuid::Uuid>) = sqlx::query_as(
        "SELECT (SELECT state FROM execution_allocation_outbox WHERE execution_id = $1), \
         (SELECT release_id FROM execution WHERE execution_id = $1)",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(outbox_state, "completed");
    assert_eq!(release_id, None);
}

/// TEST-02（stale reallocation 先赢，真实并发锁屏障）：真实 reconcile 依
/// 生产语句序（execution FOR UPDATE → outbox → delivery FOR UPDATE）先取
/// execution 行锁、停泊在 delivery 行锁屏障上；资格经真实 heartbeat 端点
/// 恢复后，真实 poll 的 claim 被 pg_blocking_pids 证实停泊在 reconcile
/// 持有的 execution 行锁上——poll 在 reconciliation 持锁未提交期间真实
/// 等待。屏障提交后 reconcile 撤回旧投递并提交；claim 锁下重跑资格谓词
/// 时投递已 retracted → 空手而归。资格翻转双向均走真实 heartbeat 端点
/// （accepting_work=false 失格 / true 复格）：两个窗口内都没有 claim 停泊
/// （无人持有 session FOR SHARE 锁），真实端点无锁冲突、无循环等待。
/// 终态断言与串行版一致：retracted/retry_wait/未绑定/不得复活/无第二条。
#[sqlx::test(migrations = "../../migrations")]
async fn real_poll_cannot_retrieve_retracted_delivery_after_reconciliation_wins(pool: PgPool) {
    use sem_infrastructure::allocator::{allocate_one, reconcile_one_stale_queued};
    use sem_infrastructure::identity::DataDispatchPolicy;

    let pool_for_assert = pool.clone();
    let obs = observer_pool(&pool_for_assert).await;
    let base = spawn_server(pool).await;
    let platform = client(&base);
    let (runner_app, session_id, _computer_id, _runner_id) =
        spawn_real_runner_fixture(&pool_for_assert).await;

    let execution_id = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");
    assert!(allocate_one(
        &pool_for_assert,
        DataDispatchPolicy::default(),
        uuid::Uuid::new_v4()
    )
    .await
    .expect("allocator creates the queued delivery"));
    let delivery_id: uuid::Uuid = sqlx::query_scalar(
        "SELECT delivery_id FROM execution_delivery WHERE execution_id = $1 AND state = 'queued'",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();

    // Runner 经真实 heartbeat 端点失格（accepting_work=false）：生产心跳
    // 路径把资格谓词翻为 false，reconcile 的 stale 候选读据此选中该 queued
    // 投递。此刻尚无任何 claim 停泊，真实端点无锁冲突。
    post_heartbeat(&runner_app, &session_id, false).await;

    // 锁屏障：持 delivery 行锁；reconcile 停泊在 delivery FOR UPDATE 上即
    // 证明其已持有 execution 行锁（语句序固定，无需修改生产代码）。
    let (barrier, barrier_pid) = delivery_lock_barrier(&obs, delivery_id).await;

    let reconcile_pool = pool_for_assert.clone();
    let reconcile_task = tokio::spawn(async move {
        reconcile_one_stale_queued(&reconcile_pool, DataDispatchPolicy::default()).await
    });
    let reconcile_pid =
        wait_for_blocked_by(&obs, barrier_pid, std::time::Duration::from_secs(30)).await;
    assert_ne!(
        reconcile_pid, barrier_pid,
        "reconciliation must be the backend parked on the delivery barrier"
    );

    // reconcile 已持 execution 锁停泊、claim 尚未进入（无人持有 session
    // FOR SHARE 锁）→ 经真实 heartbeat 端点恢复资格是安全的。恢复不改变
    // reconcile 的裁决：其候选判定已在锁前定格，锁下重验只覆盖
    // binding/outbox/delivery 状态，不含心跳。
    post_heartbeat(&runner_app, &session_id, true).await;

    // 真实 poll：claim 的快照候选读此刻可见 queued 投递（reconcile 未提
    // 交），随后必须停泊在 reconcile 持有的 execution 行锁上。
    let poll_app = runner_app.clone();
    let poll_session = session_id.clone();
    let poll_task = tokio::spawn(async move { real_poll(&poll_app, &poll_session, 0).await });
    let claim_pid =
        wait_for_blocked_by(&obs, reconcile_pid, std::time::Duration::from_secs(30)).await;
    assert_ne!(
        claim_pid, reconcile_pid,
        "real poll claim must be the backend blocked by reconciliation's execution lock"
    );

    barrier.commit().await.unwrap();
    // reconciliation 先赢：撤回旧投递、意图转 retry_wait。
    assert!(
        reconcile_task
            .await
            .unwrap()
            .expect("reconcile must not error"),
        "reconciliation must retract the ineligible queued delivery"
    );
    let (status, body) = poll_task.await.unwrap();
    assert_eq!(status, axum::http::StatusCode::OK, "poll: {body}");
    assert_eq!(
        body["deliveries"].as_array().unwrap().len(),
        0,
        "retracted delivery must not be claimable: {body}"
    );

    // 终态：execution 仍未绑定；retracted 未被复活；无错误绑定；无第二条
    // 有效投递。
    let (delivery_state, outbox_state): (String, String) = sqlx::query_as(
        "SELECT (SELECT state FROM execution_delivery WHERE delivery_id = $1), \
         (SELECT state FROM execution_allocation_outbox WHERE execution_id = $2)",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    let (binding, release_id): ((Option<uuid::Uuid>, Option<i64>), Option<uuid::Uuid>) =
        sqlx::query_as(
            "SELECT (SELECT (runner_id, binding_epoch) FROM execution WHERE execution_id = $1), \
             (SELECT release_id FROM execution WHERE execution_id = $1)",
        )
        .bind(execution_id)
        .fetch_one(&pool_for_assert)
        .await
        .unwrap();
    assert_eq!(
        (delivery_state.as_str(), outbox_state.as_str()),
        ("retracted", "retry_wait")
    );
    assert_eq!(binding, (None, None));
    assert_eq!(release_id, None);
    let delivery_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_one(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(delivery_count, 1, "no second delivery may appear");
}

/// TEST-03（真实 claim × 真实 release，双顺序）：
/// ① claim 先赢——真实 poll 停泊于 delivery UPDATE（持 execution 锁），
///    真实签名 release 被 pg_blocking_pids 证实停泊在 claim 的 execution
///    锁上；屏障提交后 claim 绑定，release 按既定栅栏语义获得 dispatch-wins
///    409（附实际 epoch 1），绝不出现 retracted+bound 的矛盾终态；
/// ② release 先赢——真实签名 release 先取 execution 行锁、停泊于 delivery
///    行锁屏障；真实 poll 被 pg_blocking_pids 证实停泊在 release 持有的
///    execution 锁上（poll 在 release 持锁未提交期间真实等待）。屏障提交后
///    release 终结 queued 投递并取消意图，poll 拿不到任何投递、execution
///    不绑定、allocator 不得重新派发、无 retracted+bound 矛盾终态。
#[sqlx::test(migrations = "../../migrations")]
async fn real_claim_and_real_release_serialize_on_execution_lock(pool: PgPool) {
    use sem_infrastructure::allocator::allocate_one;
    use sem_infrastructure::identity::DataDispatchPolicy;

    let pool_for_assert = pool.clone();
    let obs = observer_pool(&pool_for_assert).await;
    let base = spawn_server(pool).await;
    let platform = client(&base);
    let (runner_app, session_id, _computer_id, runner_id) =
        spawn_real_runner_fixture(&pool_for_assert).await;

    // —— 顺序 ①：claim 先赢 ——
    let execution_id = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");
    assert!(allocate_one(
        &pool_for_assert,
        DataDispatchPolicy::default(),
        uuid::Uuid::new_v4()
    )
    .await
    .expect("allocator creates the queued delivery"));
    let delivery_id: uuid::Uuid = sqlx::query_scalar(
        "SELECT delivery_id FROM execution_delivery WHERE execution_id = $1 AND state = 'queued'",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();

    let (barrier, barrier_pid) = delivery_lock_barrier(&obs, delivery_id).await;

    let poll_app = runner_app.clone();
    let poll_session = session_id.clone();
    let poll_task = tokio::spawn(async move { real_poll(&poll_app, &poll_session, 0).await });
    let claim_pid =
        wait_for_blocked_by(&obs, barrier_pid, std::time::Duration::from_secs(30)).await;

    // 真实签名 unbound release 并发进入：其第一条语句（execution FOR UPDATE）
    // 必须停泊在 claim 持有的 execution 行锁上（R3-01 全局序证据）。
    let release_platform = client(&base);
    let release_task = tokio::spawn(async move {
        release_platform
            .request_release(ReleaseExecutionRequest {
                request_id: uuid::Uuid::new_v4(),
                message_id: uuid::Uuid::new_v4(),
                correlation_id: None,
                payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                    execution_id,
                    release_id: uuid::Uuid::new_v4(),
                    expected_binding: ExpectedBindingUnbound,
                }),
            })
            .await
    });
    let release_pid =
        wait_for_blocked_by(&obs, claim_pid, std::time::Duration::from_secs(30)).await;
    assert_ne!(
        release_pid, claim_pid,
        "release must be the backend blocked by claim"
    );

    barrier.commit().await.unwrap();
    let (poll_status, poll_body) = poll_task.await.unwrap();
    assert_eq!(poll_status, axum::http::StatusCode::OK, "poll: {poll_body}");
    assert_eq!(
        poll_body["deliveries"].as_array().unwrap().len(),
        1,
        "{poll_body}"
    );
    match release_task.await.unwrap() {
        Err(idevance_sem_sdk::SemSdkError::FencingConflict(
            idevance_sem_sdk::FencingConflict::DispatchWins {
                actual_binding_epoch,
            },
        )) => assert_eq!(
            actual_binding_epoch, 1,
            "dispatch wins with the actual epoch"
        ),
        other => panic!("expected DispatchWins fencing, got {other:?}"),
    }

    let (delivery_state, binding): (String, (Option<uuid::Uuid>, Option<i64>)) = sqlx::query_as(
        "SELECT (SELECT state FROM execution_delivery WHERE delivery_id = $1), \
         (SELECT (runner_id, binding_epoch) FROM execution WHERE execution_id = $2)",
    )
    .bind(delivery_id)
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(
        delivery_state, "delivered",
        "claim-first must never retract"
    );
    assert_eq!(binding, (Some(runner_id), Some(1)));

    // —— 顺序 ②：release 先赢（真实并发锁屏障）——
    // 顺序 ① 的 Computer 槽位仍被其 delivered 投递占据（C3 部分唯一索引），
    // allocator 正确地不会向它派第二条；顺序 ② 用一台全新真实 Runner/Computer
    // 夹具承载 release-first 场景。
    let (runner_app2, session_id2, _computer_id2, _runner_id2) =
        spawn_real_runner_fixture(&pool_for_assert).await;
    let execution_id = uuid::Uuid::new_v4();
    platform
        .submit_execution(submit_request(execution_id, uuid::Uuid::new_v4()))
        .await
        .expect("submit");
    assert!(allocate_one(
        &pool_for_assert,
        DataDispatchPolicy::default(),
        uuid::Uuid::new_v4()
    )
    .await
    .expect("allocator creates the queued delivery"));
    let delivery_id2: uuid::Uuid = sqlx::query_scalar(
        "SELECT delivery_id FROM execution_delivery WHERE execution_id = $1 AND state = 'queued'",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();

    // 锁屏障：持 delivery 行锁；真实签名 release 依生产语句序先取
    // execution FOR UPDATE（栅栏锚点）、再停泊在 delivery UPDATE 上——
    // 停泊即证明它持有 execution 行锁。
    let (barrier, barrier_pid) = delivery_lock_barrier(&obs, delivery_id2).await;

    let release_platform = client(&base);
    let release_task = tokio::spawn(async move {
        release_platform
            .request_release(ReleaseExecutionRequest {
                request_id: uuid::Uuid::new_v4(),
                message_id: uuid::Uuid::new_v4(),
                correlation_id: None,
                payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                    execution_id,
                    release_id: uuid::Uuid::new_v4(),
                    expected_binding: ExpectedBindingUnbound,
                }),
            })
            .await
    });
    let release_pid =
        wait_for_blocked_by(&obs, barrier_pid, std::time::Duration::from_secs(30)).await;
    assert_ne!(
        release_pid, barrier_pid,
        "release must be the backend parked on the delivery barrier"
    );

    // 真实 poll：claim 的快照候选读此刻可见 queued 投递（release 未提
    // 交），随后必须停泊在 release 持有的 execution 行锁上。
    let poll_app2 = runner_app2.clone();
    let poll_session2 = session_id2.clone();
    let poll_task2 = tokio::spawn(async move { real_poll(&poll_app2, &poll_session2, 0).await });
    let claim_pid2 =
        wait_for_blocked_by(&obs, release_pid, std::time::Duration::from_secs(30)).await;
    assert_ne!(
        claim_pid2, release_pid,
        "real poll claim must be the backend blocked by release's execution lock"
    );

    barrier.commit().await.unwrap();

    // Release 经真实签名 endpoint 受理。
    let release = release_task
        .await
        .unwrap()
        .expect("release-first must be accepted");
    assert_eq!(
        release.release_disposition,
        ReleaseDisposition::UnboundReleaseFenced
    );

    // 真实 poll 在 release 提交后收尾：不得领取、不得绑定。
    let (status, body) = poll_task2.await.unwrap();
    assert_eq!(status, axum::http::StatusCode::OK, "poll: {body}");
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 0, "{body}");
    let (binding, release_state, outbox_state): (
        (Option<uuid::Uuid>, Option<i64>),
        String,
        String,
    ) = sqlx::query_as(
        "SELECT (SELECT (runner_id, binding_epoch) FROM execution WHERE execution_id = $1), \
             (SELECT infrastructure_state FROM execution WHERE execution_id = $1), \
             (SELECT state FROM execution_allocation_outbox WHERE execution_id = $1)",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(binding, (None, None), "release-first must never bind");
    assert_eq!(release_state, "released_unbound");
    assert_eq!(outbox_state, "cancelled");

    // 已释放 Execution 不得被 allocator 重新派发。
    assert!(!allocate_one(
        &pool_for_assert,
        DataDispatchPolicy::default(),
        uuid::Uuid::new_v4()
    )
    .await
    .expect("allocator must be a no-op for released execution"));
    let delivery_states: Vec<String> =
        sqlx::query_scalar("SELECT state FROM execution_delivery WHERE execution_id = $1")
            .bind(execution_id)
            .fetch_all(&pool_for_assert)
            .await
            .unwrap();
    assert_eq!(delivery_states, vec!["retracted".to_string()]);
}

// ---------------------------------------------------------------------------
// PLATFORM-001 0.3 §3.1 `bootstrap` / §3A-2 + D27-10 `credential` 受理面
// （additive：无 bootstrap 提交 = legacy 行为零变化）
// ---------------------------------------------------------------------------

use idevance_sem_protocol::{
    ExecutionBootstrap, ExecutionCredential, ExecutionCredentialKind, ExecutionMcpRegistration,
    ExecutionMcpTransport,
};
use sem_infrastructure::identity::credential_vault::CredentialVault;
use std::collections::BTreeMap;

/// 带 vault 的服务端装配（凭据面启用）。
async fn spawn_server_with_vault(pool: PgPool) -> String {
    let mut key = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut key);
    let vault = Arc::new(CredentialVault::from_key_bytes(&key).expect("vault key"));
    let state = SemState::with_keys_and_vault(
        pool,
        TEST_SEED_PUB_B64,
        TEST_SEED_B64,
        "sem-key-v1",
        Some(vault),
    )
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

fn sample_bootstrap(execution_id: uuid::Uuid) -> ExecutionBootstrap {
    ExecutionBootstrap {
        bootstrap_reference: execution_id.to_string(),
        instruction_profile: idevance_sem_protocol::BOOTSTRAP_INSTRUCTION_PROFILE_V1.to_string(),
        launch_metadata: BTreeMap::new(),
    }
}

fn sample_credential() -> ExecutionCredential {
    ExecutionCredential {
        kind: ExecutionCredentialKind::CpkApiKey,
        value: "cpk-device-lease-secret-value".to_string(),
        key_id: "platform-key-1".to_string(),
        mcp_registration: ExecutionMcpRegistration {
            server_name: "idevance".to_string(),
            url: "http://10.1.1.20:18090/mcp".to_string(),
            header_name: "Authorization".to_string(),
            transport: ExecutionMcpTransport::Http,
        },
    }
}

fn bootstrap_request(execution_id: uuid::Uuid, request_id: uuid::Uuid) -> SubmitExecutionRequest {
    let mut request = submit_request(execution_id, request_id);
    request.payload.bootstrap = Some(sample_bootstrap(execution_id));
    request.payload.credential = Some(sample_credential());
    request
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_submission_persists_vault_sealed_and_replays_duplicate(pool: PgPool) {
    let pool_for_assert = pool.clone();
    let base = spawn_server_with_vault(pool).await;
    let c = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();

    let first = c
        .submit_execution(bootstrap_request(execution_id, request_id))
        .await
        .expect("bootstrap submit");
    assert_eq!(first.acceptance, Acceptance::Accepted);

    // 幂等重放：same key + same canonical payload（含 bootstrap/credential）。
    let mut replay = bootstrap_request(execution_id, request_id);
    replay.message_id = uuid::Uuid::new_v4();
    let second = c.submit_execution(replay).await.expect("replay submit");
    assert_eq!(second.acceptance, Acceptance::Duplicate);

    // 落库断言：声明性字段 + vault 密文 + 指纹（TB-013：明文永不落库）。
    let row = sqlx::query_as::<
        _,
        (
            Option<String>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            Option<Vec<u8>>,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT bootstrap_instruction_profile, bootstrap_launch_metadata, \
         bootstrap_mcp_registration, credential_blob, credential_key_id, credential_fingerprint \
         FROM execution WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(
        row.0.as_deref(),
        Some(idevance_sem_protocol::BOOTSTRAP_INSTRUCTION_PROFILE_V1)
    );
    assert_eq!(row.1, Some(serde_json::json!({})));
    let registration = row.2.expect("mcp registration stored");
    assert_eq!(registration["server_name"], "idevance");
    assert_eq!(registration["transport"], "http");
    let blob = row.3.expect("credential blob stored");
    assert!(
        !String::from_utf8_lossy(&blob).contains("cpk-device-lease-secret-value"),
        "credential plaintext must never be stored"
    );
    assert_eq!(row.4.as_deref(), Some("platform-key-1"));
    // 指纹 = sha256(value) 前 16 hex（与 vault 模块一致）。
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(b"cpk-device-lease-secret-value");
    let expected_fp: String = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(row.5.as_deref(), Some(&expected_fp[..16]));

    // 幂等台账恰一行。
    let inbox_count: i64 = sqlx::query_scalar("SELECT count(*) FROM inbox WHERE request_id = $1")
        .bind(request_id)
        .fetch_one(&pool_for_assert)
        .await
        .unwrap();
    assert_eq!(inbox_count, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_bootstrap_submission_stays_byte_compatible(pool: PgPool) {
    let pool_for_assert = pool.clone();
    let base = spawn_server_with_vault(pool).await;
    let c = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();
    let accepted = c
        .submit_execution(submit_request(execution_id, request_id))
        .await
        .expect("legacy submit");
    assert_eq!(accepted.acceptance, Acceptance::Accepted);
    // 新列全部 NULL = legacy execution（additive 兼容不变量）。
    let nulls: (Option<String>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT bootstrap_instruction_profile, credential_blob \
         FROM execution WHERE execution_id = $1",
    )
    .bind(execution_id)
    .fetch_one(&pool_for_assert)
    .await
    .unwrap();
    assert_eq!(nulls, (None, None));
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_rejection_matrix_is_typed_400(pool: PgPool) {
    let base = spawn_server_with_vault(pool).await;
    let c = client(&base);

    async fn expect_400(c: &SemClient, request: SubmitExecutionRequest, marker: &str) {
        let error = c
            .submit_execution(request)
            .await
            .expect_err(&format!("{marker} must be rejected"));
        match error {
            idevance_sem_sdk::SemSdkError::Validation(envelope) => {
                assert_eq!(envelope.error.code, "PAYLOAD_INVALID", "{marker}");
                assert!(
                    envelope.error.detail.contains(marker),
                    "{marker}: detail must identify the violated clause: {}",
                    envelope.error.detail
                );
            }
            other => panic!("{marker}: unexpected error {other:?}"),
        }
    }

    let exec = uuid::Uuid::new_v4();
    let req = uuid::Uuid::new_v4();

    // reference 同值违例（D27-2）。
    let mut r = bootstrap_request(exec, req);
    r.payload.bootstrap.as_mut().unwrap().bootstrap_reference = uuid::Uuid::new_v4().to_string();
    expect_400(&c, r, "must equal execution_id").await;

    // reference 非 UUID / 空。
    let mut r = bootstrap_request(exec, req);
    r.payload.bootstrap.as_mut().unwrap().bootstrap_reference = "not-a-uuid".to_string();
    expect_400(&c, r, "must be a UUID string").await;
    let mut r = bootstrap_request(exec, req);
    r.payload.bootstrap.as_mut().unwrap().bootstrap_reference = String::new();
    expect_400(&c, r, "must be a UUID string").await;

    // 词表外 profile（D27-3 fail-closed）/ 空。
    let mut r = bootstrap_request(exec, req);
    r.payload.bootstrap.as_mut().unwrap().instruction_profile =
        "opencode-cli-bootstrap-v2".to_string();
    expect_400(&c, r, "outside the v1 vocabulary").await;
    let mut r = bootstrap_request(exec, req);
    r.payload.bootstrap.as_mut().unwrap().instruction_profile = String::new();
    expect_400(&c, r, "outside the v1 vocabulary").await;

    // launch_metadata 非空（v1 allowlist = 空对象）。
    let mut r = bootstrap_request(exec, req);
    r.payload
        .bootstrap
        .as_mut()
        .unwrap()
        .launch_metadata
        .insert("task_id".to_string(), "t-1".to_string());
    expect_400(&c, r, "must be the empty object").await;

    // bootstrap 与 credential 成对纪律。
    let mut r = bootstrap_request(exec, req);
    r.payload.credential = None;
    expect_400(&c, r, "paired credential member").await;
    let mut r = submit_request(exec, req);
    r.payload.credential = Some(sample_credential());
    expect_400(&c, r, "paired bootstrap member").await;

    // credential 形态（135 先例最小适配）。
    let mut r = bootstrap_request(exec, req);
    r.payload.credential.as_mut().unwrap().value = String::new();
    expect_400(&c, r, "1..8192 bytes").await;
    let mut r = bootstrap_request(exec, req);
    r.payload.credential.as_mut().unwrap().value = "x".repeat(8193);
    expect_400(&c, r, "1..8192 bytes").await;
    let mut r = bootstrap_request(exec, req);
    r.payload.credential.as_mut().unwrap().key_id = String::new();
    expect_400(&c, r, "1..128 characters").await;
    let mut r = bootstrap_request(exec, req);
    r.payload
        .credential
        .as_mut()
        .unwrap()
        .mcp_registration
        .server_name = String::new();
    expect_400(&c, r, "server_name must be 1..128").await;
    let mut r = bootstrap_request(exec, req);
    r.payload
        .credential
        .as_mut()
        .unwrap()
        .mcp_registration
        .header_name = "bad header!".to_string();
    expect_400(&c, r, "header_name must match").await;
    let mut r = bootstrap_request(exec, req);
    r.payload.credential.as_mut().unwrap().mcp_registration.url =
        "http://10.1.1.20/mcp?token=1".to_string();
    expect_400(&c, r, "without query or fragment").await;

    // 反例全部 400 后，合法形态仍可受理（fail-closed 未误伤正道）。
    let accepted = c
        .submit_execution(bootstrap_request(
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
        ))
        .await
        .expect("valid bootstrap still accepted");
    assert_eq!(accepted.acceptance, Acceptance::Accepted);
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_without_vault_is_fail_closed_503(pool: PgPool) {
    let base = spawn_server(pool).await; // 无 vault 装配
    let c = client(&base);
    let error = c
        .submit_execution(bootstrap_request(
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
        ))
        .await
        .expect_err("bootstrap without vault must fail closed");
    match error {
        idevance_sem_sdk::SemSdkError::TransientService(envelope) => {
            assert_eq!(envelope.error.code, "BOOTSTRAP_VAULT_UNAVAILABLE");
            assert!(envelope.error.retryable, "vault absence is transient");
        }
        other => panic!("unexpected error {other:?}"),
    }
    // 同一服务端上 legacy 提交不受影响。
    let accepted = c
        .submit_execution(submit_request(uuid::Uuid::new_v4(), uuid::Uuid::new_v4()))
        .await
        .expect("legacy submit unaffected by vault absence");
    assert_eq!(accepted.acceptance, Acceptance::Accepted);
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_payload_change_conflicts_on_same_request_id(pool: PgPool) {
    let base = spawn_server_with_vault(pool).await;
    let c = client(&base);
    let execution_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();
    c.submit_execution(bootstrap_request(execution_id, request_id))
        .await
        .expect("first submit");
    // same key + different payload → 409 IDEMPOTENCY_CONFLICT。
    let mut conflicting = bootstrap_request(execution_id, request_id);
    conflicting.payload.credential.as_mut().unwrap().value = "cpk-different-lease".to_string();
    let error = c
        .submit_execution(conflicting)
        .await
        .expect_err("conflicting payload must 409");
    match error {
        idevance_sem_sdk::SemSdkError::IdempotencyConflict(envelope) => {
            assert_eq!(envelope.error.code, "IDEMPOTENCY_CONFLICT");
        }
        other => panic!("unexpected error {other:?}"),
    }
}
