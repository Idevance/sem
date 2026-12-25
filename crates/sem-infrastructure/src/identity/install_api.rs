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
use chrono::{Duration as ChronoDuration, Utc};
use sem_protocol::runner_install::{
    self as rinst, InstallCommand, InstallCredential, InstallCredentialKind,
    InstallFactDisposition, InstallOffer, InstallOutcome,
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
/// setup_ticket 兑换面前缀（承载形态呈报 TBD-S1，O-138-5 归 Owner 裁定）。
pub const HARNESS_SETUP_API_PREFIX: &str = "/internal/harness/v1";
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
    // 五端点全部受 data-channel 会话头保护（协议 §4；discovery 为 0.2.0 新增）；
    // 外层传输 gate 由 `runner_api::router` 统一施加。无 PoP 签发端点（会话
    // 复用 data 通道）。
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
        .route(
            &format!("{INSTALL_API_PREFIX}/discovery"),
            post(discovery_endpoint),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_data_session,
        ))
}

/// setup_ticket 兑换端点（0.2.0；承载形态随 TBD-S1 呈报，O-138-5 归 Owner
/// 裁定——本实现落 SEM `/internal/harness/v1` 面）。Ticket 即持有证明：
/// **无会话头**（harness 不是 Runner，不持有 enrollment 身份）；外层传输
/// gate 同样适用。由 `runner_api::router` 在会话层之外 merge。
pub(crate) fn harness_setup_routes() -> axum::Router<Arc<RunnerChannelState>> {
    Router::new().route(
        &format!("{HARNESS_SETUP_API_PREFIX}/setup-tickets/redeem"),
        post(setup_ticket_redeem_endpoint),
    )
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
            Ok(Some(command)) => {
                return (
                    StatusCode::OK,
                    Json(rinst::InstallPollResult {
                        commands: vec![command],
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
/// `queued`/`offered` 命令（跨 kind 单槽，0.2.0）→ queued 迁移 offered
/// （同事务审计）→ 装载 offer。机密装载（install 凭据 / guidance ticket）
/// 解密失败 → 回滚不迁移状态（fail-closed，不确定绝不自动转事实），拍
/// 返回空闲。
async fn offer_once(
    state: &RunnerChannelState,
    session: &VerifiedDataSession,
) -> Result<Option<InstallCommand>, sqlx::Error> {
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

    // 单槽投递（poll 侧校验）：只取当前 Runner 槽内 queued/offered 最旧一条
    // （跨 kind 共用单槽，协议 §5.7）。唯一索引保证非终态至多一条；
    // receipt_accepted 不重投（§5.6.3）。
    let row: Option<InstallCommandRow> = sqlx::query_as(
        "SELECT command_id, command_kind, artifact_id, artifact_version, download_url, \
         size_bytes, signature, sha256, harness_profile, install_dir, config_path, \
         mcp_server_name, mcp_url, mcp_header_name, mcp_transport, credential_blob, \
         credential_kind, credential_key_id, credential_fingerprint, validate_args, \
         validate_expect_exit_code, retries_command_id, created_at, credential_value_length, \
         template_id, template_version, template_sha256, template_body, \
         platform_base_url, guidance_server_name, ticket_blob, ticket_sha256 \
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

    // kind 分派装载：机密字段解密失败一律 fail-closed（不迁移状态）。
    let command = match row.kind() {
        rinst::InstallCommandKind::HarnessInstall => {
            // 凭据装载：kind=cpk_api_key 必须有 vault 且解密成功；kind=none 值为空串。
            let credential_value = match row.credential_kind.as_deref() {
                Some("none") | None => String::new(),
                _ => {
                    let Some(vault) = state.install.vault.as_ref() else {
                        tracing::error!(
                            command_id = %row.command_id,
                            "install credential vault unavailable; offer withheld (fail-closed)"
                        );
                        tx.rollback().await.ok();
                        return Ok(None);
                    };
                    match row.credential_blob.as_ref().map(|blob| vault.decrypt(blob)) {
                        Some(Ok(value)) => value,
                        Some(Err(err)) => {
                            tracing::error!(
                                command_id = %row.command_id,
                                error = %err,
                                "install credential decrypt failed; offer withheld (fail-closed)"
                            );
                            tx.rollback().await.ok();
                            return Ok(None);
                        }
                        None => {
                            tracing::error!(
                                command_id = %row.command_id,
                                "install credential blob missing; offer withheld (fail-closed)"
                            );
                            tx.rollback().await.ok();
                            return Ok(None);
                        }
                    }
                }
            };
            let args: Vec<String> = row
                .validate_args
                .clone()
                .map(|v| serde_json::from_value(v).unwrap_or_default())
                .unwrap_or_default();
            InstallCommand::HarnessInstall(InstallOffer {
                command_id: row.command_id,
                command_kind: rinst::InstallCommandKind::HarnessInstall,
                artifact: rinst::InstallArtifact {
                    artifact_id: row.artifact_id.clone().unwrap_or_default(),
                    version: row.artifact_version.clone().unwrap_or_default(),
                    download_url: row.download_url.clone().unwrap_or_default(),
                    sha256: row.sha256.clone().unwrap_or_default(),
                    size_bytes: row.size_bytes.unwrap_or(0),
                    signature: row.signature.clone(),
                },
                target: rinst::InstallTarget {
                    harness_profile: row.harness_profile.clone(),
                    install_dir: row.install_dir.clone().unwrap_or_default(),
                    config_path: row.config_path.clone().unwrap_or_default(),
                },
                mcp_registration: rinst::McpRegistration {
                    server_name: row.mcp_server_name.clone().unwrap_or_default(),
                    url: row.mcp_url.clone().unwrap_or_default(),
                    header_name: row.mcp_header_name.clone().unwrap_or_default(),
                    transport: row
                        .mcp_transport
                        .as_deref()
                        .and_then(|t| {
                            serde_json::from_value::<rinst::McpTransport>(serde_json::json!(t)).ok()
                        })
                        .unwrap_or(rinst::McpTransport::Http),
                },
                credential: InstallCredential {
                    kind: row
                        .credential_kind
                        .as_deref()
                        .and_then(|k| {
                            serde_json::from_value::<InstallCredentialKind>(serde_json::json!(k))
                                .ok()
                        })
                        .unwrap_or(InstallCredentialKind::None),
                    value: credential_value,
                    key_id: row.credential_key_id.clone().unwrap_or_default(),
                    fingerprint: row.credential_fingerprint.clone().unwrap_or_default(),
                },
                validate: rinst::InstallValidate {
                    version_command_args: args,
                    expect_exit_code: i64::from(row.validate_expect_exit_code.unwrap_or(0)),
                },
                created_at: row.created_at,
                retries_command_id: row.retries_command_id,
            })
        }
        rinst::InstallCommandKind::HarnessGuidance => {
            // setup_ticket 交付装载：vault 缺席/解密失败 → fail-closed。
            let Some(vault) = state.install.vault.as_ref() else {
                tracing::error!(
                    command_id = %row.command_id,
                    "guidance ticket vault unavailable; offer withheld (fail-closed)"
                );
                tx.rollback().await.ok();
                return Ok(None);
            };
            let Some(blob) = row.ticket_blob.as_deref() else {
                tracing::error!(
                    command_id = %row.command_id,
                    "guidance ticket blob missing; offer withheld (fail-closed)"
                );
                tx.rollback().await.ok();
                return Ok(None);
            };
            let ticket = match vault.decrypt(blob) {
                Ok(value) => value,
                Err(err) => {
                    tracing::error!(
                        command_id = %row.command_id,
                        error = %err,
                        "guidance ticket decrypt failed; offer withheld (fail-closed)"
                    );
                    tx.rollback().await.ok();
                    return Ok(None);
                }
            };
            InstallCommand::HarnessGuidance(rinst::GuidanceOffer {
                command_id: row.command_id,
                command_kind: rinst::InstallCommandKind::HarnessGuidance,
                target: rinst::GuidanceTarget {
                    harness_profile: row.harness_profile.clone(),
                },
                guidance: rinst::GuidanceFields {
                    template_id: row.template_id.clone().unwrap_or_default(),
                    template_version: row.template_version.clone().unwrap_or_default(),
                    template_sha256: row.template_sha256.clone().unwrap_or_default(),
                    template_body: row.template_body.clone().unwrap_or_default(),
                    platform_base_url: row.platform_base_url.clone().unwrap_or_default(),
                    server_name: row.guidance_server_name.clone().unwrap_or_default(),
                    setup_ticket: ticket,
                },
                created_at: row.created_at,
                retries_command_id: row.retries_command_id,
            })
        }
        rinst::InstallCommandKind::HarnessDiscovery => {
            InstallCommand::HarnessDiscovery(rinst::DiscoveryOffer {
                command_id: row.command_id,
                command_kind: rinst::InstallCommandKind::HarnessDiscovery,
                target: rinst::DiscoveryTarget {
                    harness_profile: row.harness_profile.clone(),
                },
                created_at: row.created_at,
                retries_command_id: row.retries_command_id,
            })
        }
    };

    let was_queued = sqlx::query_scalar::<_, String>(
        "SELECT state FROM runner_install_command WHERE command_id = $1",
    )
    .bind(row.command_id)
    .fetch_one(&mut *tx)
    .await?
        == "queued";
    if was_queued {
        let updated = sqlx::query(
            "UPDATE runner_install_command SET state = 'offered', offered_at = now() \
             WHERE command_id = $1 AND state = 'queued'",
        )
        .bind(row.command_id)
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
        .bind(row.command_id)
        .bind(session.runner_id)
        .bind(serde_json::json!({
            "command_id": row.command_id,
            "command_kind": row.kind().as_str(),
            // guidance：审计只记 ticket 指纹（sha256 前 16 位），永不记值。
            "ticket_fingerprint": row.ticket_sha256.as_deref().map(|h| &h[..16.min(h.len())]),
        }))
        .execute(&mut *tx)
        .await
        {
            tracing::error!(error = %error, "install offer audit insert failed");
            tx.rollback().await.ok();
            return Err(error);
        }
        // 凭据下发事件：只记 key_id + fingerprint + 长度（TB-013）。
        if row.kind() == rinst::InstallCommandKind::HarnessInstall
            && row.credential_kind.as_deref() == Some("cpk_api_key")
        {
            if let Err(error) = sqlx::query(
                "INSERT INTO runner_install_audit \
                 (audit_id, command_id, runner_id, action, operator, detail) \
                 VALUES ($1, $2, $3, 'credential.delivered', NULL, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(row.command_id)
            .bind(session.runner_id)
            .bind(serde_json::json!({
                "credential": {
                    "kind": "cpk_api_key",
                    "key_id": row.credential_key_id,
                    "fingerprint": row.credential_fingerprint,
                    "value_length": row.credential_value_length.unwrap_or(0),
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

    Ok(Some(command))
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
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            Option<String>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        ),
    >(
        "SELECT runner_id, state, command_kind, credential_kind, credential_blob, ticket_blob \
         FROM runner_install_command WHERE command_id = $1 FOR UPDATE",
    )
    .bind(payload.command_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((
        owner_runner,
        state_str,
        command_kind,
        credential_kind,
        credential_blob,
        ticket_blob,
    ))) = row
    else {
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
    let kind = match command_kind.as_str() {
        "harness_guidance" => rinst::InstallCommandKind::HarnessGuidance,
        "harness_discovery" => rinst::InstallCommandKind::HarnessDiscovery,
        _ => rinst::InstallCommandKind::HarnessInstall,
    };
    // kind × phase 词表细分（§5.4 0.2.0）：harness_install 五相位；guidance 四相位。
    if !payload.phase.allowed_for_kind(kind) {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::BAD_REQUEST,
            rinst::install_error_codes::COMMAND_INVALID,
            "payload.phase is outside the phase vocabulary for this command kind",
        );
    }
    // redaction 扫描（服务端锚点）：detail 不得含凭据值/ticket 值（§5.3/§5.7 纪律）。
    if let Err(response) = check_detail_redaction(
        state.install.vault.as_deref(),
        credential_kind.as_deref().unwrap_or(""),
        credential_blob.as_deref(),
        payload.detail.as_deref(),
    ) {
        tx.rollback().await.ok();
        return *response;
    }
    // ticket 扫描仅在命令携带 ticket（guidance）时进行：blob 缺席 =
    // 无 ticket 可扫（不是 fail-closed 条件）。
    if ticket_blob.is_some() {
        if let Err(response) = check_detail_redaction(
            state.install.vault.as_deref(),
            "cpk_api_key", // ticket 与凭据同级纪律（§5.7）：解密比对占位 kind
            ticket_blob.as_deref(),
            payload.detail.as_deref(),
        ) {
            tx.rollback().await.ok();
            return *response;
        }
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
    // 形状与注册表校验（§5.4 + §5.8）：failed 必带 phase+reason_code 且
    // (reason_code, phase, kind) 三元配对合法；succeeded 必省 reason_code；
    // harness_discovery 不可 failed。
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
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            Option<String>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        ),
    >(
        "SELECT runner_id, state, command_kind, credential_kind, credential_blob, ticket_blob \
         FROM runner_install_command WHERE command_id = $1 FOR UPDATE",
    )
    .bind(payload.command_id)
    .fetch_optional(&mut *tx)
    .await;
    let Ok(Some((
        owner_runner,
        state_str,
        command_kind,
        credential_kind,
        credential_blob,
        ticket_blob,
    ))) = row
    else {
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
    let kind = match command_kind.as_str() {
        "harness_guidance" => rinst::InstallCommandKind::HarnessGuidance,
        "harness_discovery" => rinst::InstallCommandKind::HarnessDiscovery,
        _ => rinst::InstallCommandKind::HarnessInstall,
    };
    if let Err(detail) = rinst::validate_result_shape_for_kind(kind, &payload) {
        tx.rollback().await.ok();
        return data_error(
            StatusCode::BAD_REQUEST,
            rinst::install_error_codes::COMMAND_INVALID,
            &detail,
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
        credential_kind.as_deref().unwrap_or(""),
        credential_blob.as_deref(),
        payload.detail.as_deref(),
    ) {
        tx.rollback().await.ok();
        return *response;
    }
    // ticket 扫描仅在命令携带 ticket（guidance）时进行。
    if ticket_blob.is_some() {
        if let Err(response) = check_detail_redaction(
            state.install.vault.as_deref(),
            "cpk_api_key", // ticket 与凭据同级纪律（§5.7）：解密比对占位 kind
            ticket_blob.as_deref(),
            payload.detail.as_deref(),
        ) {
            tx.rollback().await.ok();
            return *response;
        }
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

/// poll 单拍取出的命令行（sqlx FromRow；列名与迁移 0012/0013 一一对应）。
#[derive(Debug, sqlx::FromRow)]
struct InstallCommandRow {
    command_id: Uuid,
    command_kind: String,
    artifact_id: Option<String>,
    artifact_version: Option<String>,
    download_url: Option<String>,
    size_bytes: Option<i64>,
    signature: Option<String>,
    sha256: Option<String>,
    harness_profile: String,
    install_dir: Option<String>,
    config_path: Option<String>,
    mcp_server_name: Option<String>,
    mcp_url: Option<String>,
    mcp_header_name: Option<String>,
    mcp_transport: Option<String>,
    credential_blob: Option<Vec<u8>>,
    credential_kind: Option<String>,
    credential_key_id: Option<String>,
    credential_fingerprint: Option<String>,
    validate_args: Option<serde_json::Value>,
    validate_expect_exit_code: Option<i32>,
    retries_command_id: Option<Uuid>,
    created_at: chrono::DateTime<chrono::Utc>,
    credential_value_length: Option<i32>,
    // 0.2.0 guidance 字段（迁移 0013）。
    template_id: Option<String>,
    template_version: Option<String>,
    template_sha256: Option<String>,
    template_body: Option<String>,
    platform_base_url: Option<String>,
    guidance_server_name: Option<String>,
    ticket_blob: Option<Vec<u8>>,
    ticket_sha256: Option<String>,
}

impl InstallCommandRow {
    fn kind(&self) -> rinst::InstallCommandKind {
        match self.command_kind.as_str() {
            "harness_guidance" => rinst::InstallCommandKind::HarnessGuidance,
            "harness_discovery" => rinst::InstallCommandKind::HarnessDiscovery,
            _ => rinst::InstallCommandKind::HarnessInstall,
        }
    }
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
// discovery 端点（0.2.0，协议 §5.9）：自主上报 + 命令回报双用途
// ---------------------------------------------------------------------------

async fn discovery_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    Extension(session): Extension<VerifiedDataSession>,
    body: Bytes,
) -> Response {
    let Ok(envelope) =
        parse_envelope::<rinst::DiscoveryReportPayload>(&body, rinst::MT_INSTALL_DISCOVERY)
    else {
        return install_envelope_error(&body);
    };
    let payload = envelope.payload;
    if rinst::validate_discovery_report_shape(&payload).is_err() {
        return data_error(
            StatusCode::BAD_REQUEST,
            rinst::install_error_codes::COMMAND_INVALID,
            "payload violates the discovery report shape (protocol §5.9)",
        );
    }
    let payload_hash = payload_sha256(&payload);
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(_) => return storage_failed(),
    };
    // 幂等锚：同 discovery_id 同 payload → 200 duplicate；异 payload → 409
    // DISCOVERY_CONFLICT（§5.9）。
    let existing = sqlx::query_as::<_, ([u8; 32],)>(
        "SELECT payload_hash FROM runner_discovery_report WHERE discovery_id = $1",
    )
    .bind(payload.discovery_id)
    .fetch_optional(&mut *tx)
    .await;
    match existing {
        Ok(Some((hash,))) => {
            if hash.as_slice() != payload_hash.as_slice() {
                tx.rollback().await.ok();
                return data_error(
                    StatusCode::CONFLICT,
                    rinst::install_error_codes::DISCOVERY_CONFLICT,
                    "same discovery id carries a different payload",
                );
            }
            // 重放幂等：终态不变；回显命令映射状态（如属命令回报）。
            let mapped: Option<Option<String>> =
                if payload.trigger == rinst::DiscoveryTrigger::Command {
                    sqlx::query_scalar::<_, String>(
                        "SELECT state FROM runner_install_command \
                         WHERE command_id = $1 AND runner_id = $2",
                    )
                    .bind(payload.command_id)
                    .bind(session.runner_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .ok()
                } else {
                    None
                };
            tx.commit().await.ok();
            return (
                StatusCode::OK,
                Json(rinst::DiscoveryReportResult {
                    discovery_id: payload.discovery_id,
                    disposition: rinst::InstallFactDisposition::Duplicate,
                    command_state: mapped.flatten(),
                }),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(error = %error, "discovery lookup failed");
            tx.rollback().await.ok();
            return storage_failed();
        }
    };
    // trigger=command：归属校验同 §6（他 Runner 的命令 → 404 无存在性 oracle）。
    let mut command_terminal: Option<String> = None;
    if payload.trigger == rinst::DiscoveryTrigger::Command {
        let Some(command_id) = payload.command_id else {
            tx.rollback().await.ok();
            return data_error(
                StatusCode::BAD_REQUEST,
                rinst::install_error_codes::COMMAND_INVALID,
                "payload.command_id is required when trigger=command",
            );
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
            tx.rollback().await.ok();
            return data_error(
                StatusCode::NOT_FOUND,
                rinst::install_error_codes::COMMAND_UNKNOWN,
                "install command unknown to this runner",
            );
        }
        // 终态映射（§5.8）：归属校验通过的首报 → 命令落 succeeded 终态
        // （复用 §5.5，无新增状态）；终态后的新上报按事实追加，不回改命令。
        if state_str != "retracted" && state_str != "succeeded" && state_str != "failed" {
            let updated = sqlx::query(
                "UPDATE runner_install_command SET state = 'succeeded', terminal_at = now(), \
                 outcome = 'succeeded' \
                 WHERE command_id = $1 AND state NOT IN ('retracted', 'succeeded', 'failed')",
            )
            .bind(command_id)
            .execute(&mut *tx)
            .await;
            match updated {
                Ok(r) if r.rows_affected() == 1 => {
                    command_terminal = Some("succeeded".into());
                    if let Err(error) = sqlx::query(
                        "INSERT INTO runner_install_audit \
                         (audit_id, command_id, runner_id, action, operator, detail) \
                         VALUES ($1, $2, $3, 'discovery.command.mapped', NULL, $4)",
                    )
                    .bind(Uuid::new_v4())
                    .bind(command_id)
                    .bind(session.runner_id)
                    .bind(serde_json::json!({
                        "command_id": command_id,
                        "discovery_id": payload.discovery_id,
                        "tool_count": payload.tools.len(),
                    }))
                    .execute(&mut *tx)
                    .await
                    {
                        tracing::error!(error = %error, "discovery mapping audit failed");
                        tx.rollback().await.ok();
                        return storage_failed();
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::error!(error = %error, "discovery command mapping failed");
                    tx.rollback().await.ok();
                    return storage_failed();
                }
            }
        } else {
            command_terminal = Some(state_str);
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO runner_discovery_report \
         (discovery_id, runner_id, trigger_kind, command_id, sampled_at, tools, detail, \
          payload_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(payload.discovery_id)
    .bind(session.runner_id)
    .bind(match payload.trigger {
        rinst::DiscoveryTrigger::EnrollFirstCheck => "enroll_first_check",
        rinst::DiscoveryTrigger::StartupFirstCheck => "startup_first_check",
        rinst::DiscoveryTrigger::Command => "command",
        rinst::DiscoveryTrigger::ManualRetry => "manual_retry",
    })
    .bind(payload.command_id)
    .bind(payload.sampled_at)
    .bind(serde_json::to_value(&payload.tools).unwrap_or_default())
    .bind(payload.detail.clone())
    .bind(payload_hash.as_slice())
    .execute(&mut *tx)
    .await;
    if let Err(error) = inserted {
        tracing::error!(error = %error, "discovery report insert failed");
        tx.rollback().await.ok();
        return storage_failed();
    }
    if tx.commit().await.is_err() {
        return storage_failed();
    }
    (
        StatusCode::CREATED,
        Json(rinst::DiscoveryReportResult {
            discovery_id: payload.discovery_id,
            disposition: rinst::InstallFactDisposition::Accepted,
            command_state: command_terminal,
        }),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// 模板库（0.2.0：template_body 权威单源 = SEM；版本化不可变 + sha256）
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum TemplateError {
    /// 形状/占位符词表/凭据词违例（detail 为静态约束描述）。
    Invalid(String),
    /// (template_id, version) 已存在且内容不同——版本不可变，改文 = 新版本。
    VersionConflict,
    Storage(sqlx::Error),
}

impl std::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TemplateError::Invalid(d) => write!(f, "template invalid: {d}"),
            TemplateError::VersionConflict => {
                write!(f, "template version already exists with different content")
            }
            TemplateError::Storage(e) => write!(f, "storage: {e}"),
        }
    }
}

/// 模板库登记（单源入口）：占位符词表封闭自检（{{...}} 全部属于封闭词表，
/// 不允许未闭合/词表外占位符）+ TB-013 纪律（body 不得含 `cpk_`）+ sha256
/// 落库。版本不可变：同 (template_id, version) 重登记同内容 = 幂等；异内容
/// = VersionConflict（改文必须开新版本）。
pub async fn register_guidance_template(
    pool: &PgPool,
    template_id: &str,
    version: &str,
    body: &str,
) -> Result<String, TemplateError> {
    if template_id.is_empty() || template_id.chars().count() > 128 {
        return Err(TemplateError::Invalid(
            "template_id must be 1..128 characters".into(),
        ));
    }
    if version.is_empty() || version.chars().count() > 32 {
        return Err(TemplateError::Invalid(
            "version must be 1..32 characters".into(),
        ));
    }
    if body.is_empty() || body.len() > rinst::TEMPLATE_BODY_MAX_BYTES {
        return Err(TemplateError::Invalid("body must be 1..32768 bytes".into()));
    }
    // 占位符词表封闭自检（铸造前第一次：模板原文层）。
    let mut rest = body;
    while let Some(start) = rest.find("{{") {
        let Some(end) = rest[start..].find("}}") else {
            return Err(TemplateError::Invalid(
                "body contains an unterminated placeholder".into(),
            ));
        };
        let token = &rest[start..start + end + 2];
        if !rinst::GUIDANCE_PLACEHOLDERS.contains(&token) {
            return Err(TemplateError::Invalid(
                "body contains a placeholder outside the closed vocabulary".into(),
            ));
        }
        rest = &rest[start + end + 2..];
    }
    // TB-013：模板不经手 cpk_ 凭据。
    if body.contains("cpk_") {
        return Err(TemplateError::Invalid(
            "body must not carry credential values (TB-013)".into(),
        ));
    }
    let sha256 = template_sha256_hex(body);
    let mut tx = pool.begin().await.map_err(TemplateError::Storage)?;
    let existing = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT body FROM runner_guidance_template \
         WHERE template_id = $1 AND version = $2",
    )
    .bind(template_id)
    .bind(version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(TemplateError::Storage)?;
    if let Some((existing_body,)) = existing {
        return if existing_body.as_deref() == Some(body) {
            tx.commit().await.map_err(TemplateError::Storage)?;
            Ok(sha256)
        } else {
            Err(TemplateError::VersionConflict)
        };
    }
    sqlx::query(
        "INSERT INTO runner_guidance_template (template_id, version, body, sha256) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(template_id)
    .bind(version)
    .bind(body)
    .bind(&sha256)
    .execute(&mut *tx)
    .await
    .map_err(TemplateError::Storage)?;
    tx.commit().await.map_err(TemplateError::Storage)?;
    Ok(sha256)
}

/// 模板原文 sha256（64 位小写十六进制）。
pub fn template_sha256_hex(body: &str) -> String {
    hex_encode(&Sha256::digest(body.as_bytes()))
}

/// 小写十六进制编码（不引 hex crate；sha256 摘要 → 64 字符）。
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// guidance / discovery 命令铸造（0.2.0；ops 端点归 OPS-001 0.4.0，未批准不实现）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct MintGuidanceSpec {
    pub runner_id: Uuid,
    pub harness_profile: String,
    /// 模板库引用（body 权威单源 = SEM 模板库；调用方不携带 body）。
    pub template_id: String,
    pub template_version: String,
    pub platform_base_url: String,
    pub server_name: String,
    /// 兑换载荷（redeem 时返回给 harness）：MCP 注册信息 + cpk_ 凭据
    /// （明文仅经手一次，加密后即弃；调用方不得记录——TB-013）。
    pub redeem_registration: rinst::McpRegistration,
    pub redeem_credential_value: String,
    pub redeem_credential_key_id: String,
    pub operator: String,
    pub retries_command_id: Option<Uuid>,
}

#[derive(Debug)]
pub enum GuidanceMintError {
    RunnerUnknown,
    SlotOccupied,
    /// 形状/模板/占位符违例（detail 为静态约束描述，不含 ticket/凭据内容）。
    Invalid(String),
    Template(TemplateError),
    Vault(super::credential_vault::VaultError),
    Storage(sqlx::Error),
}

impl std::fmt::Display for GuidanceMintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GuidanceMintError::RunnerUnknown => write!(f, "runner unknown or not active"),
            GuidanceMintError::SlotOccupied => write!(f, "install slot occupied"),
            GuidanceMintError::Invalid(d) => write!(f, "guidance command invalid: {d}"),
            GuidanceMintError::Template(e) => write!(f, "template: {e}"),
            GuidanceMintError::Vault(e) => write!(f, "credential vault: {e}"),
            GuidanceMintError::Storage(e) => write!(f, "storage: {e}"),
        }
    }
}

impl From<TemplateError> for GuidanceMintError {
    fn from(e: TemplateError) -> Self {
        GuidanceMintError::Template(e)
    }
}

/// setup_ticket TTL 默认（15 分钟，env `SEM_SETUP_TICKET_TTL` 可调；
/// DEV-TASK-138 设计候选 §7.2 认证面 ③）。
pub const SETUP_TICKET_TTL_SECS: i64 = 15 * 60;

/// 铸造 guidance 命令：模板库装载 → 占位符封闭替换 + 自检 → setup_ticket
/// 签发（一次性/短 TTL/绑定/兑换即吊销；值加密落 ticket 交付 blob + sha256
/// 落库）→ 单槽双侧校验之铸造侧 → 同事务铸造审计链五字段（§5.7 规范：
/// {template_id, template_version, 模板原文 sha256, 替换后产物 sha256,
/// 占位符替换自检结果}）。
pub async fn mint_guidance_command(
    pool: &PgPool,
    vault: Option<&CredentialVault>,
    spec: MintGuidanceSpec,
    ticket_ttl_seconds: i64,
) -> Result<Uuid, GuidanceMintError> {
    if spec.operator.trim().is_empty() {
        return Err(GuidanceMintError::Invalid(
            "operator must be non-empty".into(),
        ));
    }
    if spec.harness_profile.is_empty() || spec.harness_profile.chars().count() > 128 {
        return Err(GuidanceMintError::Invalid(
            "harness_profile must be 1..128 characters".into(),
        ));
    }
    if !rinst::is_plain_http_url(&spec.platform_base_url) {
        return Err(GuidanceMintError::Invalid(
            "platform_base_url must be an http/https URI without query or fragment".into(),
        ));
    }
    if spec.server_name.is_empty() || spec.server_name.chars().count() > 128 {
        return Err(GuidanceMintError::Invalid(
            "server_name must be 1..128 characters".into(),
        ));
    }
    // 兑换凭据纪律：kind 恒 cpk_api_key（无凭据场景不应走 guidance 路径）。
    if spec.redeem_credential_value.is_empty() {
        return Err(GuidanceMintError::Invalid(
            "redeem credential value must be non-empty".into(),
        ));
    }
    // 模板库装载（权威单源）：不存在 → Invalid（模板库治理 O-138-6 前置）。
    let template = sqlx::query_as::<_, (String, String)>(
        "SELECT body, sha256 FROM runner_guidance_template \
         WHERE template_id = $1 AND version = $2",
    )
    .bind(&spec.template_id)
    .bind(&spec.template_version)
    .fetch_optional(pool)
    .await
    .map_err(GuidanceMintError::Storage)?;
    let Some((template_body, template_source_sha256)) = template else {
        return Err(GuidanceMintError::Invalid(format!(
            "template {} version {} is not registered in the template library",
            spec.template_id, spec.template_version
        )));
    };
    // 落库 sha256 与重算一致性自检（模板库不可变假设的双保险）。
    let recomputed = template_sha256_hex(&template_body);
    if recomputed != template_source_sha256 {
        return Err(GuidanceMintError::Invalid(
            "template library sha256 mismatch (library integrity failure)".into(),
        ));
    }
    // ticket 签发：不透明随机串 ≥128bit 熵（32B → base64url 43 字符）。
    let mut ticket_bytes = [0u8; 32];
    fill_random(&mut ticket_bytes)
        .map_err(|_| GuidanceMintError::Invalid("random source unavailable for ticket".into()))?;
    let ticket_value = base64_url_encode(&ticket_bytes);
    // 占位符封闭替换 + 自检：词表内占位符全部替换；替换后产物按封闭集逐名
    // 扫描残留并报出具体占位符（INSTALL-001 0.2.1「无残留占位符」；T-3 收窄
    // ——不再拒绝一切双括号，含 JSON 示例（相邻闭括号）的模板不再误拒，
    // 135 真机 v2 形态）。ticket 已在上方签发——三占位符一次性直接替换为
    // 终值；替换值内嵌的占位符形态由本自检兜底（str::replace 不重扫替换文本）。
    let product_body = template_body
        .replace("{{platform_base_url}}", &spec.platform_base_url)
        .replace("{{setup_ticket}}", &ticket_value)
        .replace("{{server_name}}", &spec.server_name);
    let leftover = rinst::leftover_registered_placeholders(&product_body);
    if !leftover.is_empty() {
        return Err(GuidanceMintError::Invalid(format!(
            "placeholder replacement self-check failed: unreplaced registered \
             placeholder(s): {}",
            leftover.join(", ")
        )));
    }
    let ticket_sha256 = template_sha256_hex(&ticket_value);
    let credential_fingerprint =
        super::credential_vault::credential_fingerprint(&spec.redeem_credential_value);

    // offer 形状自检（铸造时同检；ticket 占位回填后逐字段校验）。
    let Some(vault) = vault else {
        return Err(GuidanceMintError::Vault(
            super::credential_vault::VaultError::KeyMissing,
        ));
    };
    let ticket_blob = vault
        .encrypt(&ticket_value)
        .map_err(GuidanceMintError::Vault)?;
    let redeem_blob = vault
        .encrypt(&spec.redeem_credential_value)
        .map_err(GuidanceMintError::Vault)?;

    let command_id = Uuid::new_v4();
    let ticket_id = Uuid::new_v4();
    let mut tx = pool.begin().await.map_err(GuidanceMintError::Storage)?;
    let runner_row = sqlx::query_as::<_, (Uuid, bool)>(
        "SELECT computer_id, status = 'active' FROM runner WHERE runner_id = $1",
    )
    .bind(spec.runner_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(GuidanceMintError::Storage)?;
    let Some((computer_id, active)) = runner_row else {
        return Err(GuidanceMintError::RunnerUnknown);
    };
    if !active {
        return Err(GuidanceMintError::RunnerUnknown);
    }
    // 单槽预检（O-8：拒绝，跨 kind 共用）。
    let slot = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM runner_install_command \
         WHERE runner_id = $1 AND state IN ('queued', 'offered', 'receipt_accepted')",
    )
    .bind(spec.runner_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(GuidanceMintError::Storage)?;
    if slot > 0 {
        return Err(GuidanceMintError::SlotOccupied);
    }
    // 先落 ticket 行（绑定 + 兑换载荷），再落命令行（FK 语义同事务）。
    sqlx::query(
        "INSERT INTO runner_setup_ticket \
         (ticket_id, ticket_sha256, value_length, runner_id, computer_id, harness_profile, \
          command_id, server_name, url, header_name, transport, credential_blob, \
          credential_key_id, credential_fingerprint, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, \
          now() + make_interval(secs => $15))",
    )
    .bind(ticket_id)
    .bind(&ticket_sha256)
    .bind(i32::try_from(ticket_value.len()).unwrap_or(i32::MAX))
    .bind(spec.runner_id)
    .bind(computer_id)
    .bind(&spec.harness_profile)
    .bind(command_id)
    .bind(&spec.redeem_registration.server_name)
    .bind(&spec.redeem_registration.url)
    .bind(&spec.redeem_registration.header_name)
    .bind(transport_str(spec.redeem_registration.transport))
    .bind(redeem_blob)
    .bind(&spec.redeem_credential_key_id)
    .bind(&credential_fingerprint)
    .bind(ticket_ttl_seconds)
    .execute(&mut *tx)
    .await
    .map_err(GuidanceMintError::Storage)?;
    let command_shape = rinst::GuidanceOffer {
        command_id,
        command_kind: rinst::InstallCommandKind::HarnessGuidance,
        target: rinst::GuidanceTarget {
            harness_profile: spec.harness_profile.clone(),
        },
        guidance: rinst::GuidanceFields {
            template_id: spec.template_id.clone(),
            template_version: spec.template_version.clone(),
            // 命令内 template_sha256 = 替换后产物 sha256（Runner 注入前校验锚；
            // 模板原文 sha256 只进铸造审计链——协议 §5.7）。
            template_sha256: template_sha256_hex(&product_body),
            template_body: product_body.clone(),
            platform_base_url: spec.platform_base_url.clone(),
            server_name: spec.server_name.clone(),
            setup_ticket: ticket_value.clone(),
        },
        created_at: Utc::now(),
        retries_command_id: spec.retries_command_id,
    };
    rinst::validate_guidance_shape(&command_shape).map_err(GuidanceMintError::Invalid)?;
    sqlx::query(
        "INSERT INTO runner_install_command \
         (command_id, runner_id, computer_id, command_kind, state, harness_profile, \
          template_id, template_version, template_sha256, template_body, \
          platform_base_url, guidance_server_name, ticket_id, ticket_blob, ticket_sha256, \
          retries_command_id, operator) \
         VALUES ($1, $2, $3, 'harness_guidance', 'queued', $4, \
          $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(command_id)
    .bind(spec.runner_id)
    .bind(computer_id)
    .bind(&spec.harness_profile)
    .bind(&spec.template_id)
    .bind(&spec.template_version)
    .bind(&command_shape.guidance.template_sha256)
    .bind(&command_shape.guidance.template_body)
    .bind(&spec.platform_base_url)
    .bind(&spec.server_name)
    .bind(ticket_id)
    .bind(&ticket_blob)
    .bind(&ticket_sha256)
    .bind(spec.retries_command_id)
    .bind(spec.operator.trim())
    .execute(&mut *tx)
    .await
    .map_err(|error| {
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
            GuidanceMintError::SlotOccupied
        } else {
            GuidanceMintError::Storage(error)
        }
    })?;
    // 铸造审计链五字段（§5.7 规范）+ ticket 生命周期审计（只记指纹）。
    let product_sha256 = template_sha256_hex(&command_shape.guidance.template_body);
    if let Err(error) = sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, $2, $3, 'guidance.minted', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(spec.runner_id)
    .bind(spec.operator.trim())
    .bind(serde_json::json!({
        "command_id": command_id,
        "command_kind": "harness_guidance",
        "template_id": spec.template_id,
        "template_version": spec.template_version,
        "template_source_sha256": template_source_sha256,
        "template_product_sha256": product_sha256,
        "placeholder_replacement_check": "passed",
        "retries_command_id": spec.retries_command_id,
    }))
    .execute(&mut *tx)
    .await
    {
        return Err(GuidanceMintError::Storage(error));
    }
    if let Err(error) = sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, $2, $3, 'ticket.minted', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(command_id)
    .bind(spec.runner_id)
    .bind(spec.operator.trim())
    .bind(serde_json::json!({
        "ticket_id": ticket_id,
        "ticket_fingerprint": &ticket_sha256[..16],
        "ttl_seconds": ticket_ttl_seconds,
        "bound_to": {
            "runner_id": spec.runner_id,
            "harness_profile": spec.harness_profile,
        },
        "credential": {
            "kind": "cpk_api_key",
            "key_id": spec.redeem_credential_key_id,
            "fingerprint": credential_fingerprint,
        }
    }))
    .execute(&mut *tx)
    .await
    {
        return Err(GuidanceMintError::Storage(error));
    }
    tx.commit().await.map_err(GuidanceMintError::Storage)?;
    Ok(command_id)
}

/// 铸造 discovery 盘点命令（ops 手动触发；harness_profile 或 `"*"` 全量）。
pub async fn mint_discovery_command(
    pool: &PgPool,
    runner_id: Uuid,
    harness_profile: &str,
    operator: &str,
    retries_command_id: Option<Uuid>,
) -> Result<Uuid, InstallMintError> {
    if operator.trim().is_empty() {
        return Err(InstallMintError::Invalid(
            "operator must be non-empty".into(),
        ));
    }
    let offer = rinst::DiscoveryOffer {
        command_id: Uuid::new_v4(),
        command_kind: rinst::InstallCommandKind::HarnessDiscovery,
        target: rinst::DiscoveryTarget {
            harness_profile: harness_profile.to_owned(),
        },
        created_at: Utc::now(),
        retries_command_id,
    };
    rinst::validate_discovery_shape(&offer).map_err(InstallMintError::Invalid)?;
    let mut tx = pool.begin().await.map_err(InstallMintError::Storage)?;
    let runner_row = sqlx::query_as::<_, (Uuid, bool)>(
        "SELECT computer_id, status = 'active' FROM runner WHERE runner_id = $1",
    )
    .bind(runner_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(InstallMintError::Storage)?;
    let Some((computer_id, active)) = runner_row else {
        return Err(InstallMintError::RunnerUnknown);
    };
    if !active {
        return Err(InstallMintError::RunnerUnknown);
    }
    let slot = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM runner_install_command \
         WHERE runner_id = $1 AND state IN ('queued', 'offered', 'receipt_accepted')",
    )
    .bind(runner_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(InstallMintError::Storage)?;
    if slot > 0 {
        return Err(InstallMintError::SlotOccupied);
    }
    sqlx::query(
        "INSERT INTO runner_install_command \
         (command_id, runner_id, computer_id, command_kind, state, harness_profile, \
          retries_command_id, operator) \
         VALUES ($1, $2, $3, 'harness_discovery', 'queued', $4, $5, $6)",
    )
    .bind(offer.command_id)
    .bind(runner_id)
    .bind(computer_id)
    .bind(&offer.target.harness_profile)
    .bind(retries_command_id)
    .bind(operator.trim())
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .map(|db| {
                db.constraint()
                    .unwrap_or("")
                    .contains("uq_install_active_per_runner")
            })
            .unwrap_or(false)
        {
            InstallMintError::SlotOccupied
        } else {
            InstallMintError::Storage(error)
        }
    })?;
    sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, $2, $3, 'discovery.command.minted', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(offer.command_id)
    .bind(runner_id)
    .bind(operator.trim())
    .bind(serde_json::json!({
        "command_id": offer.command_id,
        "command_kind": "harness_discovery",
        "harness_profile": offer.target.harness_profile,
    }))
    .execute(&mut *tx)
    .await
    .map_err(InstallMintError::Storage)?;
    tx.commit().await.map_err(InstallMintError::Storage)?;
    Ok(offer.command_id)
}

// ---------------------------------------------------------------------------
// 执行路径 setup_ticket 铸造（D27-10；DEV-TASK-154 WP-B）
// ---------------------------------------------------------------------------

/// 执行路径票铸造产物：票值只在此处经手一次（进 claim 响应），库内只落
/// sha256 指纹（TB-013）。
#[derive(Debug)]
pub struct ExecutionTicketMint {
    pub ticket_id: Uuid,
    pub ticket_value: String,
    pub expires_at: chrono::DateTime<Utc>,
}

#[derive(Debug)]
pub enum ExecutionTicketMintError {
    /// 兑换载荷字段缺失/形态非法（受理面已校验，此处为防御性 fail-closed）。
    Invalid(&'static str),
    Storage(sqlx::Error),
}

impl std::fmt::Display for ExecutionTicketMintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecutionTicketMintError::Invalid(detail) => {
                write!(f, "execution ticket mint invalid: {detail}")
            }
            ExecutionTicketMintError::Storage(error) => {
                write!(f, "execution ticket mint storage failure: {error}")
            }
        }
    }
}

/// 执行路径 setup_ticket 铸造（D27-10）——必须在 claim 事务内调用：
/// - 签发时机 = 执行 claim 绑定（与绑定同生共死：claim 回滚则票不存在）；
/// - 绑定维度 = `(runner, execution)`（行级：runner_id + execution_id +
///   harness_profile = execution 的 profile；command_id 为 NULL）；
/// - 凭据密文自 execution 行原样复制（提交时已 vault 加密，claim 全程不经手
///   明文——TB-013）；audit 只记指纹；
/// - 一次性/TTL 900s 惯例（`SETUP_TICKET_TTL_SECS`）/兑换即吊销语义由
///   既有 `redeem_setup_ticket` 提供（端点复用零改动）。
#[allow(clippy::too_many_arguments)]
pub async fn mint_execution_setup_ticket_tx(
    tx: &mut sqlx::PgConnection,
    runner_id: Uuid,
    computer_id: Uuid,
    execution_id: Uuid,
    harness_profile: &str,
    mcp_registration: &serde_json::Value,
    credential_blob: &[u8],
    credential_key_id: &str,
    credential_fingerprint: &str,
    ticket_ttl_seconds: i64,
) -> Result<ExecutionTicketMint, ExecutionTicketMintError> {
    let registration: rinst::McpRegistration = serde_json::from_value(mcp_registration.clone())
        .map_err(|_| ExecutionTicketMintError::Invalid("mcp_registration payload malformed"))?;
    // 票值：不透明随机串 ≥128bit 熵（32B → base64url 43 字符；135 同构）。
    let mut ticket_bytes = [0u8; 32];
    fill_random(&mut ticket_bytes)
        .map_err(|_| ExecutionTicketMintError::Invalid("random source unavailable for ticket"))?;
    let ticket_value = base64_url_encode(&ticket_bytes);
    let ticket_sha256 = template_sha256_hex(&ticket_value);
    let ticket_id = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::seconds(ticket_ttl_seconds);
    sqlx::query(
        "INSERT INTO runner_setup_ticket \
         (ticket_id, ticket_sha256, value_length, runner_id, computer_id, harness_profile, \
          command_id, execution_id, server_name, url, header_name, transport, \
          credential_blob, credential_key_id, credential_fingerprint, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(ticket_id)
    .bind(&ticket_sha256)
    .bind(i32::try_from(ticket_value.len()).unwrap_or(i32::MAX))
    .bind(runner_id)
    .bind(computer_id)
    .bind(harness_profile)
    .bind(execution_id)
    .bind(&registration.server_name)
    .bind(&registration.url)
    .bind(&registration.header_name)
    .bind(transport_str(registration.transport))
    .bind(credential_blob)
    .bind(credential_key_id)
    .bind(credential_fingerprint)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(ExecutionTicketMintError::Storage)?;
    // 生命周期审计（复用 0013 闭集动作；执行路径以 scope + execution_id 区分；
    // 永不记票值/凭据值——TB-013）。
    sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, NULL, $2, 'ticket.minted', NULL, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(runner_id)
    .bind(serde_json::json!({
        "scope": "execution",
        "ticket_id": ticket_id,
        "ticket_fingerprint": &ticket_sha256[..16],
        "execution_id": execution_id,
        "ttl_seconds": ticket_ttl_seconds,
        "bound_to": {
            "runner_id": runner_id,
            "execution_id": execution_id,
            "harness_profile": harness_profile,
        },
        "credential": {
            "kind": "cpk_api_key",
            "key_id": credential_key_id,
            "fingerprint": credential_fingerprint,
        }
    }))
    .execute(&mut *tx)
    .await
    .map_err(ExecutionTicketMintError::Storage)?;
    Ok(ExecutionTicketMint {
        ticket_id,
        ticket_value,
        expires_at,
    })
}

// ---------------------------------------------------------------------------
// setup_ticket 兑换（0.2.0；承载形态随 TBD-S1 呈报，O-138-5 归 Owner 裁定）
// ---------------------------------------------------------------------------

/// 兑换语义（DEV-TASK-138 设计候选 §7.2 认证面）：一次性 / TTL 校验 /
/// 兑换即吊销；未知/过期/已兑换统一 TICKET_UNKNOWN（404，无存在性 oracle）。
/// 响应体含 cpk_ 值（OC-138-4 批准偏差①）——响应体不落日志/审计；审计只记
/// ticket 指纹。错误 detail 一律不含 ticket 值（redaction 纪律）。
pub async fn redeem_setup_ticket(
    pool: &PgPool,
    vault: &CredentialVault,
    ticket_value: &str,
) -> Result<rinst::SetupTicketRedeemResult, RedeemError> {
    if ticket_value.is_empty() || ticket_value.len() > rinst::SETUP_TICKET_MAX_CHARS {
        return Err(RedeemError::TicketUnknown);
    }
    let ticket_sha256 = template_sha256_hex(ticket_value);
    let mut tx = pool.begin().await.map_err(|_| RedeemError::Storage)?;
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            String,
            Vec<u8>,
            String,
            String,
            chrono::DateTime<chrono::Utc>,
            Option<chrono::DateTime<chrono::Utc>>,
        ),
    >(
        "SELECT ticket_id, server_name, url, header_name, transport, credential_blob, \
         credential_key_id, credential_fingerprint, expires_at, redeemed_at \
         FROM runner_setup_ticket WHERE ticket_sha256 = $1 FOR UPDATE",
    )
    .bind(&ticket_sha256)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| RedeemError::Storage)?;
    let Some((
        ticket_id,
        server_name,
        url,
        header_name,
        transport,
        credential_blob,
        credential_key_id,
        credential_fingerprint,
        expires_at,
        redeemed_at,
    )) = row
    else {
        tx.rollback().await.ok();
        return Err(RedeemError::TicketUnknown);
    };
    if redeemed_at.is_some() || expires_at <= Utc::now() {
        // 兑换即吊销 / TTL 过期：同码无 oracle（不区分已用与过期）。
        tx.rollback().await.ok();
        return Err(RedeemError::TicketUnknown);
    }
    let credential_value = vault.decrypt(&credential_blob).map_err(|err| {
        tracing::error!(error = %err, "setup ticket credential decrypt failed");
        RedeemError::Storage
    })?;
    // 兑换即吊销（同事务）+ 审计（只记 ticket 指纹，永不记值）。
    let updated = sqlx::query(
        "UPDATE runner_setup_ticket SET redeemed_at = now() \
         WHERE ticket_id = $1 AND redeemed_at IS NULL",
    )
    .bind(ticket_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| RedeemError::Storage)?;
    if updated.rows_affected() != 1 {
        tx.rollback().await.ok();
        return Err(RedeemError::TicketUnknown);
    }
    if let Err(error) = sqlx::query(
        "INSERT INTO runner_install_audit \
         (audit_id, command_id, runner_id, action, operator, detail) \
         VALUES ($1, \
          (SELECT command_id FROM runner_setup_ticket WHERE ticket_id = $2), \
          (SELECT runner_id FROM runner_setup_ticket WHERE ticket_id = $2), \
          'ticket.redeemed', NULL, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(ticket_id)
    .bind(serde_json::json!({
        "ticket_id": ticket_id,
        "ticket_fingerprint": &ticket_sha256[..16],
    }))
    .execute(&mut *tx)
    .await
    {
        tracing::error!(error = %error, "setup ticket redeem audit failed");
        return Err(RedeemError::Storage);
    }
    tx.commit().await.map_err(|_| RedeemError::Storage)?;
    let transport = match transport {
        t if t == "sse" => rinst::McpTransport::Sse,
        _ => rinst::McpTransport::Http,
    };
    Ok(rinst::SetupTicketRedeemResult {
        server_name,
        url,
        header_name,
        transport,
        credential: InstallCredential {
            kind: InstallCredentialKind::CpkApiKey,
            value: credential_value,
            key_id: credential_key_id,
            fingerprint: credential_fingerprint,
        },
    })
}

#[derive(Debug)]
pub enum RedeemError {
    /// 未知 / 过期 / 已兑换——统一无存在性 oracle。
    TicketUnknown,
    Storage,
}

async fn setup_ticket_redeem_endpoint(
    State(state): State<Arc<RunnerChannelState>>,
    body: Bytes,
) -> Response {
    let Ok(envelope) =
        parse_envelope::<rinst::SetupTicketRedeemPayload>(&body, "runner.harness.setup_redeem")
    else {
        return install_envelope_error(&body);
    };
    let Some(vault) = state.install.vault.as_ref() else {
        // 凭据面未启用 → 兑换 fail-closed（协议 §7 家族 503）。
        return data_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "RUNNER_CHANNEL_DISABLED",
            "setup ticket redemption is not configured",
        );
    };
    match redeem_setup_ticket(&state.pool, vault, &envelope.payload.ticket).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(RedeemError::TicketUnknown) => data_error(
            StatusCode::NOT_FOUND,
            rinst::harness_setup_error_codes::TICKET_UNKNOWN,
            "setup ticket unknown, expired, or already redeemed",
        ),
        Err(RedeemError::Storage) => storage_failed(),
    }
}

// ---------------------------------------------------------------------------
// 小件（0.2.0 补充）
// ---------------------------------------------------------------------------

/// 加密随机填充（OsRng 直连，避免依赖 identity 模块内部端口）。
fn fill_random(buf: &mut [u8]) -> Result<(), ()> {
    use rand::RngCore;
    rand::rngs::OsRng.try_fill_bytes(buf).map_err(|_| ())
}

/// 32B → base64url（无 padding，43 字符）。
fn base64_url_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

// ---------------------------------------------------------------------------
// 小件
// ---------------------------------------------------------------------------

/// detail redaction 扫描（服务端锚点，TB-013）：detail 含凭据明文 → 400。
/// vault 缺席且凭据为 cpk_api_key 时 fail-closed（无法证明 redaction 即拒绝）。
/// （setup_ticket 用同函数：凭据级 redaction 纪律同强度，§5.7。）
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
    const KNOWN_MTS: [&str; 6] = [
        rinst::MT_INSTALL_POLL,
        rinst::MT_INSTALL_RECEIPT,
        rinst::MT_INSTALL_PROGRESS,
        rinst::MT_INSTALL_RESULT,
        rinst::MT_INSTALL_DISCOVERY,
        // 0.2.0 setup_ticket 兑换面（承载形态随 TBD-S1 呈报；共用封套词表
        // 校验的 VERSION_UNSUPPORTED 分支）。
        "runner.harness.setup_redeem",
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
