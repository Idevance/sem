//! Runner Install Channel HTTP API（`/internal/runner/v1/install/*`）。
//!
//! 契约：`IVP-SEM-RUNNER-INSTALL-001`（Approved 0.1.0）。复用身份/数据通道的
//! gate（传输门禁 + Host authority）与 data-channel 会话头（同
//! `(computer_id, runner_id, key_version)` 绑定、同 fail-closed 中间件）——
//! 本协议不引入新凭据体系、不重铸会话（协议 §2/§4）。
//!
//! 状态机（协议 §5.5，owner：SEM；PostgreSQL 持久）：
//! `queued →(poll)→ offered →(receipt)→ receipt_accepted →(result)→
//! succeeded/failed`；`queued/offered →(运维撤回)→ retracted`；全部终态
//! 不可重开，重试 = 新命令（`retries_command_id` 溯源）。**stale 是提示位
//! 不是状态**（`stale_hint_since` 列；不阻断 receipt/progress/result）。
//!
//! 单槽（协议 §8，双侧校验）：铸造时应用层预检 + 数据库部分唯一索引
//! （同 Runner 至多一条非终态命令）双重收口；poll 只投递当前槽内的
//! `queued`/`offered` 命令（`receipt_accepted` 不产生第二条投递）。
//! **O-8 实现级定案：第二命令拒绝（409 fail-closed），不排队**——排队会
//! 引入协议外状态与投递顺序语义；重试链已由 `retries_command_id` 承担。
//!
//! 凭据边界（协议 §6 / TB-013 / OC-5）：`credential.value` 仅存在于
//! SEM 密文存储（AES-256-GCM，`credential_vault`）、offer payload 线路、
//! Runner 写配置瞬时内存、Harness MCP 配置四处；日志/审计/错误消息/journal
//! 零出现——审计与日志只记 `key_id + fingerprint + 长度`（§5.6.1 脱敏视图）。
//! progress/result 的 `detail` 由 SEM 解密比对扫描（含凭据值 → 400
//! COMMAND_INVALID，redaction 三处扫描断言的服务端锚点）。
//!
//! **ops 发起面未实现（IVP-SEM-OPS-001 0.4.0 提案未获 Owner 批准）**：
//! 命令铸造/撤回经本模块的 `mint_install_command` / `retract_install_command`
//! 服务函数承载（供契约测试与未来 ops 端点复用同一校验与事务面），
//! 不暴露 HTTP 端点——未批准不实现 ops 端点。

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use sem_protocol::runner_install::{
    self as rinst, InstallCredential, InstallCredentialKind, InstallFactDisposition, InstallOffer,
    InstallOutcome,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use super::credential_vault::CredentialVault;
use super::data_api::{
    data_error, parse_envelope, require_data_session, storage_failed, VerifiedDataSession,
};
use super::runner_api::RunnerChannelState;

pub const INSTALL_API_PREFIX: &str = "/internal/runner/v1/install";
/// 长轮询内部重查间隔（同 DATA-001 口径）。
const POLL_RECHECK_INTERVAL: Duration = Duration::from_millis(300);

/// 安装通道装配参数（挂 `RunnerChannelState.install`）。
#[derive(Clone)]
pub struct InstallChannelConfig {
    /// 凭据静态加密保险库（O-3：AES-256-GCM）。`None` = 凭据面未启用：
    /// 含凭据命令铸造 fail-closed，poll 遇存量凭据命令不迁移状态。
    pub vault: Option<Arc<CredentialVault>>,
    /// 结果超时窗秒数（协议 §8：默认 6h；env `SEM_INSTALL_RESULT_TIMEOUT`）。
    pub stale_timeout_seconds: i64,
}

impl Default for InstallChannelConfig {
    fn default() -> Self {
        Self {
            vault: None,
            stale_timeout_seconds: rinst::INSTALL_RESULT_TIMEOUT_SECS,
        }
    }
}

impl InstallChannelConfig {
    /// 部署装配：读 `SEM_INSTALL_CREDENTIAL_KEY` 与 `SEM_INSTALL_RESULT_TIMEOUT`。
    pub fn from_env() -> Self {
        let vault = CredentialVault::from_env()
            .map_err(|err| panic!("install credential key misconfigured: {err}"))
            .ok()
            .flatten()
            .map(Arc::new);
        let stale_timeout_seconds = std::env::var("SEM_INSTALL_RESULT_TIMEOUT")
            .ok()
            .and_then(|raw| raw.trim().parse::<i64>().ok())
            .filter(|secs| *secs > 0)
            .unwrap_or(rinst::INSTALL_RESULT_TIMEOUT_SECS);
        Self {
            vault,
            stale_timeout_seconds,
        }
    }
}

pub(crate) fn install_routes(
    state: Arc<RunnerChannelState>,
) -> axum::Router<Arc<RunnerChannelState>> {
    // 四端点全部受 data-channel 会话头保护（协议 §4）；外层传输 gate 由
    // `runner_api::router` 统一施加。无 PoP 签发端点（会话复用 data 通道）。
    Router::new()
        .route(&format!("{INSTALL_API_PREFIX}/poll"), post(poll_endpoint))
        .route(
            &format!("{INSTALL_API_PREFIX}/receipts"),
            post(receipt_endpoint),
        )
        .route(
            &format!("{INSTALL_API_PREFIX}/progress"),
            post(progress_endpoint),
        )
        .route(
            &format!("{INSTALL_API_PREFIX}/results"),
            post(result_endpoint),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_data_session,
        ))
}

// ---------------------------------------------------------------------------
// poll（长轮询 + queued→offered 迁移 + at-least-once 重投）
// ---------------------------------------------------------------------------

async fn poll_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) = parse_envelope::<rinst::InstallPollPayload>(&body, rinst::MT_INSTALL_POLL)
    else {
        return install_envelope_error(&body);
    };
    if rinst::validate_install_poll_wait(envelope.payload.wait_ms).is_err() {
        return data_error(
            StatusCode::BAD_REQUEST,
            rinst::install_error_codes::COMMAND_INVALID,
            "wait_ms outside the allowed range",
        );
    }
    let deadline = std::time::Instant::now()
        + Duration::from_millis(
            envelope
                .payload
                .wait_ms
                .min(rinst::INSTALL_POLL_WAIT_MAX_MS),
        );
    loop {
        match offer_once(&state, &session).await {
            Ok(Some(offer)) => {
                return (
                    StatusCode::OK,
                    Json(rinst::InstallPollResult {
                        commands: vec![offer],
                    }),
                )
                    .into_response()
            }
            Ok(None) => {}
            Err(error) => {
                tracing::error!(error = %error, "install poll tick failed");
                return storage_failed();
            }
        }
        if std::time::Instant::now() >= deadline {
            return (
                StatusCode::OK,
                Json(rinst::InstallPollResult { commands: vec![] }),
            )
                .into_response();
        }
        tokio::time::sleep(POLL_RECHECK_INTERVAL).await;
    }
}

/// 单拍投递。会话重验（FOR SHARE，同数据通道 R2-02）→ 锁定当前槽内
/// `queued`/`offered` 命令 → queued 迁移 offered（同事务审计 + 凭据下发
/// 审计）→ 装载 offer（解密凭据）。凭据解密失败 → 回滚不迁移状态
/// （fail-closed，不确定绝不自动转事实），拍返回空闲。
async fn offer_once(
    state: &RunnerChannelState,
    session: &VerifiedDataSession,
) -> Result<Option<InstallOffer>, sqlx::Error> {
    let mut tx = state.pool.begin().await?;
    let revalidated = sqlx::query_as::<
        _,
        (
            Option<chrono::DateTime<chrono::Utc>>,
            chrono::DateTime<chrono::Utc>,
            i64,
            bool,
            Option<i64>,
            bool,
        ),
    >(
        "SELECT s.revoked_at, s.expires_at, s.key_version, (r.status = 'active'), \
         r.current_key_version, (c.status = 'active') \
         FROM runner_data_session s JOIN runner r ON r.runner_id = s.runner_id \
         JOIN computer c ON c.computer_id = s.computer_id \
         WHERE s.session_id = $1 \
         FOR SHARE OF s FOR SHARE OF r FOR SHARE OF c",
    )
    .bind(session.session_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((
        revoked_at,
        expires_at,
        key_version,
        runner_active,
        current_version,
        computer_active,
    )) = revalidated
    else {
        tx.rollback().await.ok();
        return Ok(None);
    };
    // 长轮询期间会话失效 → 本拍放弃（入口中间件在下一拍前给出终局错误）。
    if revoked_at.is_some()
        || !runner_active
        || !computer_active
        || current_version != Some(key_version)
        || expires_at <= Utc::now()
    {
        tx.rollback().await.ok();
        return Ok(None);
    }

    // 单槽投递（poll 侧校验）：只取当前 Runner 槽内 queued/offered 最旧一条。
    // 唯一索引保证非终态至多一条；receipt_accepted 不重投（§5.6.3）。
    let row: Option<InstallCommandRow> = sqlx::query_as(
        "SELECT command_id, command_kind, artifact_id, artifact_version, download_url, \
         size_bytes, signature, sha256, harness_profile, install_dir, config_path, \
         mcp_server_name, mcp_url, mcp_header_name, mcp_transport, credential_blob, \
         credential_kind, credential_key_id, credential_fingerprint, validate_args, \
         validate_expect_exit_code, retries_command_id, created_at \
         FROM runner_install_command \
         WHERE runner_id = $1 AND state IN ('queued', 'offered') \
         ORDER BY created_at ASC, command_id ASC LIMIT 1 \
         FOR UPDATE",
    )
    .bind(session.runner_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.commit().await.ok();
        return Ok(None);
    };
    let InstallCommandRow {
        command_id,
        command_kind: _,
        artifact_id,
        artifact_version,
        download_url,
        size_bytes,
        signature,
        sha256,
        harness_profile,
        install_dir,
        config_path,
        mcp_server_name,
        mcp_url,
        mcp_header_name,
        mcp_transport,
        credential_blob,
        credential_kind,
        credential_key_id,
        credential_fingerprint,
        validate_args,
        validate_expect_exit_code,
        retries_command_id,
        created_at,
    } = row;

    // 凭据装载：kind=cpk_api_key 必须有 vault 且解密成功；kind=none 值为空串。
    let credential_value = match credential_kind.as_str() {
        "none" => String::new(),
        _ => {
            let Some(vault) = state.install.vault.as_ref() else {
                tracing::error!(
                    command_id = %command_id,
                    "install credential vault unavailable; offer withheld (fail-closed)"
                );
                tx.rollback().await.ok();
                return Ok(None);
            };
            match credential_blob.as_ref().map(|blob| vault.decrypt(blob)) {
                Some(Ok(value)) => value,
                Some(Err(err)) => {
                    tracing::error!(
                        command_id = %command_id,
                        error = %err,
                        "install credential decrypt failed; offer withheld (fail-closed)"
                    );
                    tx.rollback().await.ok();
                    return Ok(None);
                }
                None => {
                    tracing::error!(
                        command_id = %command_id,
                        "install credential blob missing; offer withheld (fail-closed)"
                    );
                    tx.rollback().await.ok();
                    return Ok(None);
                }
            }
        }
    };

    let was_queued = sqlx::query_scalar::<_, String>(
        "SELECT state FROM runner_install_command WHERE command_id = $1",
    )
    .bind(command_id)
    .fetch_one(&mut *tx)
    .await?
        == "queued";
    if was_queued {
        let updated = sqlx::query(
            "UPDATE runner_install_command SET state = 'offered', offered_at = now() \
             WHERE command_id = $1 AND state = 'queued'",
        )
        .bind(command_id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            tx.rollback().await.ok();
            return Ok(None);
        }
        let audit_id = Uuid::new_v4();
        if let Err(error) = sqlx::query(
            "INSERT INTO runner_install_audit \
             (audit_id, command_id, runner_id, action, operator, detail) \
             VALUES ($1, $2, $3, 'command.offered', NULL, $4)",
        )
        .bind(audit_id)
        .bind(command_id)
        .bind(session.runner_id)
        .bind(serde_json::json!({ "command_id": command_id }))
        .execute(&mut *tx)
        .await
        {
            tracing::error!(error = %error, "install offer audit insert failed");
            tx.rollback().await.ok();
            return Err(error);
        }
        // 凭据下发事件：只记 key_id + fingerprint + 长度（TB-013）。
        if credential_kind == "cpk_api_key" {
            if let Err(error) = sqlx::query(
                "INSERT INTO runner_install_audit \
                 (audit_id, command_id, runner_id, action, operator, detail) \
                 VALUES ($1, $2, $3, 'credential.delivered', NULL, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(command_id)
            .bind(session.runner_id)
            .bind(serde_json::json!({
                "credential": {
                    "kind": "cpk_api_key",
                    "key_id": credential_key_id,
                    "fingerprint": credential_fingerprint,
                    "value_length": credential_value.len(),
                }
            }))
            .execute(&mut *tx)
            .await
            {
                tracing::error!(error = %error, "credential delivery audit insert failed");
                tx.rollback().await.ok();
                return Err(error);
            }
        }
    }
    tx.commit().await?;

    let args: Vec<String> = serde_json::from_value(validate_args).unwrap_or_default();
    Ok(Some(InstallOffer {
        command_id,
        command_kind: rinst::InstallCommandKind::HarnessInstall,
        artifact: rinst::InstallArtifact {
            artifact_id,
            version: artifact_version,
            download_url,
            sha256,
            size_bytes,
            signature,
        },
        target: rinst::InstallTarget {
            harness_profile,
            install_dir,
            config_path,
        },
        mcp_registration: rinst::McpRegistration {
            server_name: mcp_server_name,
            url: mcp_url,
            header_name: mcp_header_name,
            transport: serde_json::from_value(serde_json::json!(mcp_transport))
                .unwrap_or(rinst::McpTransport::Http),
        },
        credential: InstallCredential {
            kind: serde_json::from_value(serde_json::json!(credential_kind))
                .unwrap_or(InstallCredentialKind::None),
            value: credential_value,
            key_id: credential_key_id,
            fingerprint: credential_fingerprint,
        },
        validate: rinst::InstallValidate {
            version_command_args: args,
            expect_exit_code: i64::from(validate_expect_exit_code),
        },
        created_at,
        retries_command_id,
    }))
}

// ---------------------------------------------------------------------------
// receipts（offered→receipt_accepted；幂等 duplicate）
// ---------------------------------------------------------------------------

async fn receipt_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) =
        parse_envelope::<rinst::InstallReceiptPayload>(&body, rinst::MT_INSTALL_RECEIPT)
    else {
        return install_envelope_error(&body);
    };
    let command_id = envelope.payload.command_id;
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT runner_id, state FROM runner_install_command \
         WHERE command_id = $1 FOR UPDATE",
    )
    .bind(command_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((owner_runner, state_str))) = row else {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rinst::install_error_codes::COMMAND_UNKNOWN,
            "install command unknown to this runner",
        );
    };
    if owner_runner != session.runner_id {
        // 归属他 Runner：404 无存在性 oracle（协议 §2.3）。
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rinst::install_error_codes::COMMAND_UNKNOWN,
            "install command unknown to this runner",
        );
    }
    match state_str.as_str() {
        // stale 提示位不阻断（§5.2）：offered/receipt_accepted 照常受理。
        "offered" => {
            let updated = sqlx::query(
                "UPDATE runner_install_command SET state = 'receipt_accepted', \
                 receipt_accepted_at = now() WHERE command_id = $1 AND state = 'offered'",
            )
            .bind(command_id)
            .execute(&mut *tx)
            .await;
            if updated.map(|r| r.rows_affected() == 1).unwrap_or(false) {
                if let Err(error) = sqlx::query(
                    "INSERT INTO runner_install_audit \
                     (audit_id, command_id, runner_id, action, operator, detail) \
                     VALUES ($1, $2, $3, 'command.receipt_accepted', NULL, $4)",
                )
                .bind(Uuid::new_v4())
                .bind(command_id)
                .bind(session.runner_id)
                .bind(serde_json::json!({ "command_id": command_id }))
                .execute(&mut *tx)
                .await
                {
                    tracing::error!(error = %error, "install receipt audit insert failed");
                    tx.rollback().await.ok();
                    return storage_failed();
                }
                if tx.commit().await.is_err() {
                    return storage_failed();
                }
                return (
                    StatusCode::CREATED,
                    Json(rinst::InstallReceiptResult {
                        command_id,
                        receipt: rinst::InstallReceiptDisposition::Accepted,
                    }),
                )
                    .into_response();
            }
            tx.rollback().await.ok();
            storage_failed()
        }
        "receipt_accepted" => {
            tx.commit().await.ok();
            (
                StatusCode::OK,
                Json(rinst::InstallReceiptResult {
                    command_id,
                    receipt: rinst::InstallReceiptDisposition::Duplicate,
                }),
            )
                .into_response()
        }
        // queued（未投递先回执）/ 终态（retracted/succeeded/failed）→ 409。
        _ => {
            tx.rollback().await.ok();
            data_error(
                StatusCode::CONFLICT,
                rinst::install_error_codes::COMMAND_ALREADY_TERMINAL,
                "install command is not in the offered state",
            )
        }
    }
}

// ---------------------------------------------------------------------------
// progress（append-only 事实账；乱序不改状态机）
// ---------------------------------------------------------------------------

async fn progress_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) =
        parse_envelope::<rinst::InstallProgressPayload>(&body, rinst::MT_INSTALL_PROGRESS)
    else {
        return install_envelope_error(&body);
    };
    let payload = envelope.payload;
    if rinst::validate_detail_shape(payload.detail.as_deref()).is_err() {
        return data_error(
            StatusCode::BAD_REQUEST,
            rinst::install_error_codes::COMMAND_INVALID,
            "payload.detail exceeds 256 characters",
        );
    }
    let payload_hash = payload_sha256(&payload);
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    let row = sqlx::query_as::<_, (Uuid, String, String, Option<Vec<u8>>, String)>(
        "SELECT runner_id, state, credential_kind, credential_blob, credential_fingerprint \
         FROM runner_install_command WHERE command_id = $1 FOR UPDATE",
    )
    .bind(payload.command_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((owner_runner, state_str, credential_kind, credential_blob, _fp))) = row else {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rinst::install_error_codes::COMMAND_UNKNOWN,
            "install command unknown to this runner",
        );
    };
    if owner_runner != session.runner_id {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rinst::install_error_codes::COMMAND_UNKNOWN,
            "install command unknown to this runner",
        );
    }
    if state_str == "retracted" || state_str == "succeeded" || state_str == "failed" {
        // 终态命令上的 progress → 409 同码并丢弃（§7）。
        tx.rollback().await.ok();
        return data_error(
            StatusCode::CONFLICT,
            rinst::install_error_codes::COMMAND_ALREADY_TERMINAL,
            "install command is terminal",
        );
    }
    // redaction 扫描（服务端锚点）：detail 不得含凭据值（§5.3 纪律）。
    if let Err(response) = check_detail_redaction(
        state.install.vault.as_deref(),
        credential_kind.as_str(),
        credential_blob.as_deref(),
        payload.detail.as_deref(),
    ) {
        tx.rollback().await.ok();
        return *response;
    }
    // 幂等锚：同 progress_id 同 payload → 200 duplicate；异 payload → 409。
    let existing = sqlx::query_as::<_, ([u8; 32],)>(
        "SELECT payload_hash FROM runner_install_progress WHERE progress_id = $1",
    )
    .bind(payload.progress_id)
    .fetch_optional(&mut *tx)
    .await;
    // 幂等重放是本函数的终局分支（commit 消费事务，之后不再使用 tx）。
    #[allow(clippy::needless_return)]
    match existing {
        Ok(Some((hash,))) => {
            if hash.as_slice() != payload_hash.as_slice() {
                tx.rollback().await.ok();
                return data_error(
                    StatusCode::CONFLICT,
                    rinst::install_error_codes::PROGRESS_CONFLICT,
                    "same progress id carries a different payload",
                );
            }
            tx.commit().await.ok();
            return (
                StatusCode::OK,
                Json(rinst::InstallProgressResult {
                    progress_id: payload.progress_id,
                    disposition: InstallFactDisposition::Duplicate,
                }),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(error = %error, "install progress lookup failed");
            tx.rollback().await.ok();
            return storage_failed();
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO runner_install_progress \
         (progress_id, command_id, runner_id, phase, status, detail, payload_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(payload.progress_id)
    .bind(payload.command_id)
    .bind(session.runner_id)
    .bind(payload.phase.as_str())
    .bind(status_str(payload.status))
    .bind(payload.detail.clone())
    .bind(payload_hash.as_slice())
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        tracing::error!(error = %error, "install progress insert failed");
        tx.rollback().await.ok();
        return storage_failed();
    }
    if tx.commit().await.is_err() {
        return storage_failed();
    }
    (
        StatusCode::CREATED,
        Json(rinst::InstallProgressResult {
            progress_id: payload.progress_id,
            disposition: InstallFactDisposition::Accepted,
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// results（终态落定；重试链由新命令承担）
// ---------------------------------------------------------------------------

async fn result_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) =
        parse_envelope::<rinst::InstallResultPayload>(&body, rinst::MT_INSTALL_RESULT)
    else {
        return install_envelope_error(&body);
    };
    let payload = envelope.payload;
    // 形状与注册表校验（§5.4）：failed 必带 phase+reason_code 且配对合法；
    // succeeded 必省 reason_code（phase 可省）。
    if rinst::validate_detail_shape(payload.detail.as_deref()).is_err() {
        return data_error(
            StatusCode::BAD_REQUEST,
            rinst::install_error_codes::COMMAND_INVALID,
            "payload.detail exceeds 256 characters",
        );
    }
    if let Err(detail) = validate_result_shape(&payload) {
        return data_error(
            StatusCode::BAD_REQUEST,
            rinst::install_error_codes::COMMAND_INVALID,
            &detail,
        );
    }
    let payload_hash = payload_sha256(&payload);
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    let row = sqlx::query_as::<_, (Uuid, String, String, Option<Vec<u8>>, String)>(
        "SELECT runner_id, state, credential_kind, credential_blob, credential_fingerprint \
         FROM runner_install_command WHERE command_id = $1 FOR UPDATE",
    )
    .bind(payload.command_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((owner_runner, state_str, credential_kind, credential_blob, _fp))) = row else {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rinst::install_error_codes::COMMAND_UNKNOWN,
            "install command unknown to this runner",
        );
    };
    if owner_runner != session.runner_id {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::NOT_FOUND,
            rinst::install_error_codes::COMMAND_UNKNOWN,
            "install command unknown to this runner",
        );
    }
    // 幂等锚先于终态裁决：同 result_id 同 payload → 200 duplicate（§8 幂等
    // 矩阵）；同 id 异 payload → 409；其余终态重放 → 409 COMMAND_ALREADY_TERMINAL。
    let existing = sqlx::query_as::<_, ([u8; 32],)>(
        "SELECT payload_hash FROM runner_install_result WHERE result_id = $1",
    )
    .bind(payload.result_id)
    .fetch_optional(&mut *tx)
    .await;
    // 幂等重放是本函数的终局分支（commit 消费事务，之后不再使用 tx）。
    #[allow(clippy::needless_return)]
    match existing {
        Ok(Some((hash,))) => {
            if hash.as_slice() != payload_hash.as_slice() {
                tx.rollback().await.ok();
                return data_error(
                    StatusCode::CONFLICT,
                    rinst::install_error_codes::PROGRESS_CONFLICT,
                    "same result id carries a different payload",
                );
            }
            tx.commit().await.ok();
            return (
                StatusCode::OK,
                Json(rinst::InstallResultResponse {
                    result_id: payload.result_id,
                    disposition: InstallFactDisposition::Duplicate,
                }),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(error = %error, "install result lookup failed");
            tx.rollback().await.ok();
            return storage_failed();
        }
    }
    if state_str == "retracted" || state_str == "succeeded" || state_str == "failed" {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::CONFLICT,
            rinst::install_error_codes::COMMAND_ALREADY_TERMINAL,
            "install command is terminal",
        );
    }
    // receipt 前的 result 是乱序事实（§3 接受点：result = 终态落定；状态机
    // 只在 receipt_accepted 上收 result——queued/offered 收 result 同样落定，
    // 与「乱序不改状态机」不冲突：result 是终态事件本身）。本实现按协议
    // §5.5 表：receipt_accepted 是 progress* 的事实账前提，result 允许从
    // receipt_accepted 之外的**非终态**落定（Runner 回执丢失但已执行的
    // 恢复路径）；审计如实记录来源状态。
    if let Err(response) = check_detail_redaction(
        state.install.vault.as_deref(),
        credential_kind.as_str(),
        credential_blob.as_deref(),
        payload.detail.as_deref(),
    ) {
        tx.rollback().await.ok();
        return *response;
    }
    let (new_state, failed_phase, reason_code, installed_version) = match payload.outcome {
        InstallOutcome::Succeeded => (
            "succeeded",
            None,
            None::<String>,
            payload.installed_version.clone(),
        ),
        InstallOutcome::Failed => (
            "failed",
            payload.phase.map(|p| p.as_str().to_owned()),
            payload.reason_code.map(|r| r.as_str().to_owned()),
            None,
        ),
    };
    let updated = sqlx::query(
        "UPDATE runner_install_command SET state = $2, terminal_at = now(), outcome = $2, \
         failed_phase = $3, reason_code = $4, installed_version = $5 \
         WHERE command_id = $1 AND state NOT IN ('retracted', 'succeeded', 'failed')",
    )
    .bind(payload.command_id)
    .bind(new_state)
    .bind(failed_phase)
    .bind(reason_code)
    .bind(installed_version)
    .execute(&mut *tx)
    .await;
    match updated {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            tx.rollback().await.ok();
            return data_error(
                StatusCode::CONFLICT,
                rinst::install_error_codes::COMMAND_ALREADY_TERMINAL,
                "install command is terminal",
            );
        }
        Err(error) => {
            tracing::error!(error = %error, "install result update failed");
            tx.rollback().await.ok();
            return storage_failed();
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO runner_install_result \
         (result_id, command_id, runner_id, outcome, phase, reason_code, \
          installed_version, detail, payload_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(payload.result_id)
    .bind(payload.command_id)
    .bind(session.runner_id)
    .bind(match payload.outcome {
        InstallOutcome::Succeeded => "succeeded",
        InstallOutcome::Failed => "failed",
    })
    .bind(payload.phase.map(|p| p.as_str()))
    .bind(payload.reason_code.map(|r| r.as_str()))
    .bind(payload.installed_version.clone())
    .bind(payload.detail.clone())
    .bind(payload_hash.as_slice())
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        tracing::error!(error = %error, "install result insert failed");
        tx.rollback().await.ok();
        return storage_failed();
    }
    let action = match payload.outcome {
        InstallOutcome::Succeeded => "command.succeeded",
        InstallOutcome::Failed => "command.failed",
    };
    if let Err(error) = sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, $2, $3, $4, NULL, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(payload.command_id)
    .bind(session.runner_id)
    .bind(action)
    .bind(serde_json::json!({
        "command_id": payload.command_id,
        "result_id": payload.result_id,
        "phase": payload.phase.map(|p| p.as_str()),
        "reason_code": payload.reason_code.map(|r| r.as_str()),
    }))
    .execute(&mut *tx)
    .await
    {
        tracing::error!(error = %error, "install result audit insert failed");
        tx.rollback().await.ok();
        return storage_failed();
    }
    if tx.commit().await.is_err() {
        return storage_failed();
    }
    (
        StatusCode::CREATED,
        Json(rinst::InstallResultResponse {
            result_id: payload.result_id,
            disposition: InstallFactDisposition::Accepted,
        }),
    )
        .into_response()
}

/// poll 单拍取出的命令行（sqlx FromRow；列名与迁移 0012 一一对应）。
#[derive(Debug, sqlx::FromRow)]
struct InstallCommandRow {
    command_id: Uuid,
    #[allow(dead_code)]
    command_kind: String,
    artifact_id: String,
    artifact_version: String,
    download_url: String,
    size_bytes: i64,
    signature: Option<String>,
    sha256: String,
    harness_profile: String,
    install_dir: String,
    config_path: String,
    mcp_server_name: String,
    mcp_url: String,
    mcp_header_name: String,
    mcp_transport: String,
    credential_blob: Option<Vec<u8>>,
    credential_kind: String,
    credential_key_id: String,
    credential_fingerprint: String,
    validate_args: serde_json::Value,
    validate_expect_exit_code: i32,
    retries_command_id: Option<Uuid>,
    created_at: chrono::DateTime<chrono::Utc>,
}

// ---------------------------------------------------------------------------
// 铸造 / 撤回 / stale 提示位（服务函数；ops 端点归 OPS-001 0.4.0，未批准不实现）
// ---------------------------------------------------------------------------

/// 铸造规格（调用方 = 契约测试 / 未来 ops 端点；全部约束在函数内统一裁决）。
#[derive(Debug, Clone)]
pub struct MintInstallSpec {
    pub runner_id: Uuid,
    pub artifact: rinst::InstallArtifact,
    pub target: rinst::InstallTarget,
    pub mcp_registration: rinst::McpRegistration,
    pub credential_kind: InstallCredentialKind,
    /// 明文仅经手一次（加密后即弃）；调用方不得记录。
    pub credential_value: String,
    pub credential_key_id: String,
    pub validate: rinst::InstallValidate,
    /// 发起操作员身份（ops 令牌 sub；审计逐字记录）。
    pub operator: String,
    pub retries_command_id: Option<Uuid>,
}

#[derive(Debug)]
pub enum InstallMintError {
    RunnerUnknown,
    /// 单槽占用（O-8 定案：拒绝，不排队）。
    SlotOccupied,
    /// 白名单/形状违例（detail 为静态约束描述，不含 payload 内容回显）。
    Invalid(String),
    Vault(super::credential_vault::VaultError),
    Storage(sqlx::Error),
}

impl std::fmt::Display for InstallMintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstallMintError::RunnerUnknown => write!(f, "runner unknown or not active"),
            InstallMintError::SlotOccupied => write!(f, "install slot occupied"),
            InstallMintError::Invalid(detail) => write!(f, "install command invalid: {detail}"),
            InstallMintError::Vault(err) => write!(f, "credential vault: {err}"),
            InstallMintError::Storage(err) => write!(f, "storage: {err}"),
        }
    }
}

/// 铸造安装命令（queued）：白名单同检（§5.1，SEM 铸造时拒绝违例）+ 单槽
/// 双侧校验之铸造侧（预检 + 唯一索引兜底）+ 凭据加密落库 + 同事务审计。
/// 指纹由本函数从 value 派生（不信任调用方自报）。
pub async fn mint_install_command(
    pool: &PgPool,
    vault: Option<&CredentialVault>,
    spec: MintInstallSpec,
) -> Result<Uuid, InstallMintError> {
    if spec.operator.trim().is_empty() {
        return Err(InstallMintError::Invalid(
            "operator must be non-empty".into(),
        ));
    }
    // kind=none → value 必须为空串（协议 §5.1）。
    if spec.credential_kind == InstallCredentialKind::None && !spec.credential_value.is_empty() {
        return Err(InstallMintError::Invalid(
            "credential.value must be empty for kind=none".into(),
        ));
    }
    // 组装 offer 做全字段白名单同检（§5.1）；指纹由 value 派生后回填。
    // kind=none → key_id 一并清空（迁移 0012 ck_install_credential_none）。
    let credential_key_id = match spec.credential_kind {
        InstallCredentialKind::CpkApiKey => spec.credential_key_id.clone(),
        InstallCredentialKind::None => String::new(),
    };
    let credential = InstallCredential {
        kind: spec.credential_kind,
        value: spec.credential_value.clone(),
        key_id: credential_key_id.clone(),
        fingerprint: match spec.credential_kind {
            InstallCredentialKind::CpkApiKey => {
                super::credential_vault::credential_fingerprint(&spec.credential_value)
            }
            InstallCredentialKind::None => String::new(),
        },
    };
    let offer_shape = InstallOffer {
        command_id: Uuid::new_v4(),
        command_kind: rinst::InstallCommandKind::HarnessInstall,
        artifact: spec.artifact.clone(),
        target: spec.target.clone(),
        mcp_registration: spec.mcp_registration.clone(),
        credential: credential.clone(),
        validate: spec.validate.clone(),
        created_at: Utc::now(),
        retries_command_id: spec.retries_command_id,
    };
    rinst::validate_offer_shape(&offer_shape).map_err(InstallMintError::Invalid)?;

    // 凭据加密（O-3）：含凭据命令在 vault 缺席时 fail-closed。
    let credential_blob = match spec.credential_kind {
        InstallCredentialKind::CpkApiKey => {
            let Some(vault) = vault else {
                return Err(InstallMintError::Vault(
                    super::credential_vault::VaultError::KeyMissing,
                ));
            };
            Some(
                vault
                    .encrypt(&spec.credential_value)
                    .map_err(InstallMintError::Vault)?,
            )
        }
        InstallCredentialKind::None => None,
    };
    let value_length = spec.credential_value.len();
    let fingerprint = credential.fingerprint.clone();

    let command_id = Uuid::new_v4();
    let args = serde_json::to_value(&spec.validate.version_command_args)
        .map_err(|_| InstallMintError::Invalid("validate args are not serializable".into()))?;
    let mut tx = pool.begin().await.map_err(InstallMintError::Storage)?;
    // Runner 必须存在且活跃（fail-closed）。
    let runner_ok =
        sqlx::query_scalar::<_, bool>("SELECT status = 'active' FROM runner WHERE runner_id = $1")
            .bind(spec.runner_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(InstallMintError::Storage)?;
    if runner_ok != Some(true) {
        return Err(InstallMintError::RunnerUnknown);
    }
    let computer_id: Uuid =
        sqlx::query_scalar("SELECT computer_id FROM runner WHERE runner_id = $1")
            .bind(spec.runner_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(InstallMintError::Storage)?
            .ok_or(InstallMintError::RunnerUnknown)?;
    // 单槽预检（O-8：拒绝）。唯一索引兜底并发窗口。
    let slot = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM runner_install_command \
         WHERE runner_id = $1 AND state IN ('queued', 'offered', 'receipt_accepted')",
    )
    .bind(spec.runner_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(InstallMintError::Storage)?;
    if slot > 0 {
        return Err(InstallMintError::SlotOccupied);
    }
    let inserted = sqlx::query(
        "INSERT INTO runner_install_command \
         (command_id, runner_id, computer_id, command_kind, state, \
          artifact_id, artifact_version, download_url, sha256, size_bytes, signature, \
          harness_profile, install_dir, config_path, \
          mcp_server_name, mcp_url, mcp_header_name, mcp_transport, \
          credential_kind, credential_blob, credential_key_id, credential_fingerprint, \
          credential_value_length, validate_args, validate_expect_exit_code, \
          retries_command_id, operator) \
         VALUES ($1, $2, $3, 'harness_install', 'queued', \
          $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
          $17, $18, $19, $20, $21, $22, $23, $24, $25)",
    )
    .bind(command_id)
    .bind(spec.runner_id)
    .bind(computer_id)
    .bind(&spec.artifact.artifact_id)
    .bind(&spec.artifact.version)
    .bind(&spec.artifact.download_url)
    .bind(&spec.artifact.sha256)
    .bind(spec.artifact.size_bytes)
    .bind(spec.artifact.signature.clone())
    .bind(&spec.target.harness_profile)
    .bind(&spec.target.install_dir)
    .bind(&spec.target.config_path)
    .bind(&spec.mcp_registration.server_name)
    .bind(&spec.mcp_registration.url)
    .bind(&spec.mcp_registration.header_name)
    .bind(transport_str(spec.mcp_registration.transport))
    .bind(match spec.credential_kind {
        InstallCredentialKind::CpkApiKey => "cpk_api_key",
        InstallCredentialKind::None => "none",
    })
    .bind(credential_blob)
    .bind(&credential_key_id)
    .bind(&fingerprint)
    .bind(i32::try_from(value_length).unwrap_or(i32::MAX))
    .bind(args)
    .bind(spec.validate.expect_exit_code)
    .bind(spec.retries_command_id)
    .bind(spec.operator.trim())
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        // 唯一索引兜底：并发单槽占用（O-8 拒绝语义）。
        if error
            .as_database_error()
            .map(|db| {
                db.constraint()
                    .unwrap_or("")
                    .contains("uq_install_active_per_runner")
            })
            .unwrap_or(false)
        {
            return Err(InstallMintError::SlotOccupied);
        }
        return Err(InstallMintError::Storage(error));
    }
    // 铸造审计：凭据只记脱敏视图（kind/key_id/fingerprint/value_length）。
    let audit_detail = serde_json::json!({
        "command_id": command_id,
        "artifact_id": spec.artifact.artifact_id,
        "artifact_version": spec.artifact.version,
        "harness_profile": spec.target.harness_profile,
        "retries_command_id": spec.retries_command_id,
        "credential": {
            "kind": match spec.credential_kind {
                InstallCredentialKind::CpkApiKey => "cpk_api_key",
                InstallCredentialKind::None => "none",
            },
            "key_id": credential_key_id,
            "fingerprint": fingerprint,
            "value_length": value_length,
        }
    });
    if let Err(error) = sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, $2, $3, 'command.minted', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(spec.runner_id)
    .bind(spec.operator.trim())
    .bind(audit_detail)
    .execute(&mut *tx)
    .await
    {
        return Err(InstallMintError::Storage(error));
    }
    tx.commit().await.map_err(InstallMintError::Storage)?;
    Ok(command_id)
}

/// 运维撤回（queued/offered 可撤 → retracted 终态；receipt_accepted 不可撤，
/// 协议 §3）。operator 逐字入审计。
pub async fn retract_install_command(
    pool: &PgPool,
    command_id: Uuid,
    operator: &str,
) -> Result<(), InstallMintError> {
    let mut tx = pool.begin().await.map_err(InstallMintError::Storage)?;
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT runner_id, state FROM runner_install_command \
         WHERE command_id = $1 FOR UPDATE",
    )
    .bind(command_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(InstallMintError::Storage)?;
    let Some((runner_id, state_str)) = row else {
        return Err(InstallMintError::Invalid("command unknown".into()));
    };
    if state_str != "queued" && state_str != "offered" {
        return Err(InstallMintError::Invalid(format!(
            "command in state {state_str} is not retractable"
        )));
    }
    sqlx::query(
        "UPDATE runner_install_command SET state = 'retracted', terminal_at = now(), \
         outcome = NULL WHERE command_id = $1 AND state IN ('queued', 'offered')",
    )
    .bind(command_id)
    .execute(&mut *tx)
    .await
    .map_err(InstallMintError::Storage)?;
    sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, $2, $3, 'command.retracted', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(runner_id)
    .bind(operator.trim())
    .bind(serde_json::json!({ "command_id": command_id, "from_state": state_str }))
    .execute(&mut *tx)
    .await
    .map_err(InstallMintError::Storage)?;
    tx.commit().await.map_err(InstallMintError::Storage)?;
    Ok(())
}

/// stale 提示位（协议 §5.5）：非终态命令超过结果超时窗（默认 6h，env 可调）
/// 置 `stale_hint_since`（幂等，首次置位即固定）；**不改状态**，不阻断
/// receipt/progress/result。ops 读面呈现（归 OPS-001 0.4.0）。
pub async fn mark_stale_hints(
    pool: &PgPool,
    stale_timeout_seconds: i64,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE runner_install_command SET stale_hint_since = now() \
         WHERE stale_hint_since IS NULL \
         AND state IN ('queued', 'offered', 'receipt_accepted') \
         AND created_at < now() - make_interval(secs => $1)",
    )
    .bind(stale_timeout_seconds)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

// ---------------------------------------------------------------------------
// 小件
// ---------------------------------------------------------------------------

/// 结果形状校验（§5.4）：failed 必带 phase+reason_code 且 (reason_code, phase)
/// 落在注册表配对内；succeeded 必省 reason_code（phase 可省）。
fn validate_result_shape(payload: &rinst::InstallResultPayload) -> Result<(), String> {
    match payload.outcome {
        InstallOutcome::Succeeded => {
            if payload.reason_code.is_some() {
                return Err("payload.reason_code must be absent for succeeded".into());
            }
            Ok(())
        }
        InstallOutcome::Failed => {
            let Some(phase) = payload.phase else {
                return Err("payload.phase is required for failed".into());
            };
            let Some(reason_code) = payload.reason_code else {
                return Err("payload.reason_code is required for failed".into());
            };
            if !reason_code.allows_phase(phase) {
                return Err("payload.reason_code is not registered for the reported phase".into());
            }
            Ok(())
        }
    }
}

/// detail redaction 扫描（服务端锚点，TB-013）：detail 含凭据明文 → 400。
/// vault 缺席且凭据为 cpk_api_key 时 fail-closed（无法证明 redaction 即拒绝）。
fn check_detail_redaction(
    vault: Option<&CredentialVault>,
    credential_kind: &str,
    credential_blob: Option<&[u8]>,
    detail: Option<&str>,
) -> Result<(), Box<Response>> {
    if credential_kind != "cpk_api_key" || detail.is_none() {
        return Ok(());
    }
    let Some(vault) = vault else {
        tracing::error!("redaction check vault unavailable; refusing fact (fail-closed)");
        return Err(Box::new(storage_failed()));
    };
    let Some(blob) = credential_blob else {
        return Err(Box::new(storage_failed()));
    };
    match vault.decrypt(blob) {
        Ok(value) => {
            if !value.is_empty() && detail.unwrap_or_default().contains(&value) {
                return Err(Box::new(data_error(
                    StatusCode::BAD_REQUEST,
                    rinst::install_error_codes::COMMAND_INVALID,
                    "payload.detail must not contain credential values",
                )));
            }
            Ok(())
        }
        Err(err) => {
            tracing::error!(error = %err, "redaction check decrypt failed");
            Err(Box::new(storage_failed()))
        }
    }
}

fn status_str(status: rinst::InstallProgressStatus) -> &'static str {
    match status {
        rinst::InstallProgressStatus::Started => "started",
        rinst::InstallProgressStatus::Done => "done",
        rinst::InstallProgressStatus::Skipped => "skipped",
    }
}

fn transport_str(transport: rinst::McpTransport) -> &'static str {
    match transport {
        rinst::McpTransport::Http => "http",
        rinst::McpTransport::Sse => "sse",
    }
}

fn payload_sha256<T: serde::Serialize>(payload: &T) -> [u8; 32] {
    let bytes = serde_json::to_vec(payload).unwrap_or_default();
    Sha256::digest(bytes).into()
}

/// 安装通道信封错误（§7）：message_type 不属于本通道词表或 schema_version
/// ≠ 1 → VERSION_UNSUPPORTED；其余封套/字段违例 → COMMAND_INVALID。
fn install_envelope_error(body: &Bytes) -> Response {
    const KNOWN_MTS: [&str; 4] = [
        rinst::MT_INSTALL_POLL,
        rinst::MT_INSTALL_RECEIPT,
        rinst::MT_INSTALL_PROGRESS,
        rinst::MT_INSTALL_RESULT,
    ];
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
        let message_type = value.get("message_type").and_then(|v| v.as_str());
        let schema_version = value.get("schema_version").and_then(|v| v.as_i64());
        let mt_known = message_type
            .map(|mt| KNOWN_MTS.contains(&mt))
            .unwrap_or(false);
        let version_ok = schema_version == Some(1);
        if !mt_known || !version_ok {
            return data_error(
                StatusCode::BAD_REQUEST,
                "VERSION_UNSUPPORTED",
                "message_type or schema_version is not supported by this channel",
            );
        }
    }
    data_error(
        StatusCode::BAD_REQUEST,
        rinst::install_error_codes::COMMAND_INVALID,
        "request body is not a valid install-channel envelope",
    )
}
