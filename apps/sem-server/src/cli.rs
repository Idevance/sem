//! sem-server 子命令：`serve`（默认）与 `admin`（SEM 主机本地受信操作员）。
//!
//! 安全纪律：
//! - 注册码只在 `create-enrollment` 的 stdout 输出一次，带一次性展示警告；
//!   永不进 tracing/日志/错误信息；
//! - admin 命令不做远程认证——同机执行即受信操作员，操作者身份以
//!   `--operator` 显式记录进审计；
//! - 丢钥恢复走本 CLI，不提供任何匿名 HTTP 恢复端点；
//! - `identity service-key show|generate` 是信任锚的本地管理面：只输出公钥
//!   材料（key_id / 公钥 / SHA-256 指纹），私钥永不离开密钥文件；`show`
//!   只加载、绝不生成；`generate` 只写全新路径、绝不覆盖既有身份。

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sem_application::identity::{
    issue_enrollment, recover_key, revoke_enrollment, IssueEnrollmentCommand, RecoverKeyCommand,
    RevokeEnrollmentCommand,
};
use sem_application::identity_ports::{IdentityPorts, RunnerKeyVerifier, ServiceKeySigner};
use sem_domain::IdentityError;
use sem_infrastructure::identity::service_key::{ServiceIdentityKey, ServiceKeyError};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

use sem_infrastructure::identity::crypto::{
    OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::store::PgIdentityTx;

/// admin 路径不需要签名的占位 signer（调用即错，防止误用）。
struct AdminUnusedSigner;

impl ServiceKeySigner for AdminUnusedSigner {
    fn key_id(&self) -> &str {
        "admin-unused"
    }

    fn sign(&self, _message: &[u8]) -> Result<[u8; 64], IdentityError> {
        Err(IdentityError::SignatureInvalid)
    }
}

struct AdminVerifier;

impl RunnerKeyVerifier for AdminVerifier {
    fn verify(
        &self,
        _public_key: &[u8; 32],
        _message: &[u8],
        _signature: &[u8; 64],
    ) -> Result<(), IdentityError> {
        Err(IdentityError::SignatureInvalid)
    }
}

fn admin_ports() -> IdentityPorts {
    IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(AdminVerifier),
        signer: Arc::new(AdminUnusedSigner),
    }
}

/// 极简 flag 解析：`--name value`。缺失/重复 → Err(message)。
struct Flags {
    values: std::collections::HashMap<String, String>,
}

impl Flags {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut values = std::collections::HashMap::new();
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            let Some(name) = arg.strip_prefix("--") else {
                return Err(format!(
                    "unexpected argument {arg:?} (expected --flag value)"
                ));
            };
            let Some(value) = args.get(index + 1) else {
                return Err(format!("flag --{name} requires a value"));
            };
            if values.insert(name.to_string(), value.clone()).is_some() {
                return Err(format!("flag --{name} given twice"));
            }
            index += 2;
        }
        Ok(Self { values })
    }

    fn required(&self, name: &str) -> Result<String, String> {
        self.values
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing required flag --{name}"))
    }

    fn optional(&self, name: &str) -> Option<String> {
        self.values.get(name).cloned()
    }

    fn parsed<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, String> {
        match self.optional(name) {
            None => Ok(None),
            Some(raw) => raw
                .parse()
                .map(Some)
                .map_err(|_| format!("flag --{name} is not a valid {name} value")),
        }
    }
}

async fn require_pool() -> Result<PgPool, String> {
    let database_url = std::env::var("SEM_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:15432/sem".to_owned());
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&database_url)
        .await
        .map_err(|e| format!("connect SEM database: {e}"))
}

/// 事务边界样板：begin → op → commit / rollback。
macro_rules! in_tx {
    ($pool:expr, $tx:ident, $body:expr) => {{
        let mut $tx = PgIdentityTx::begin($pool)
            .await
            .map_err(|e| e.to_string())?;
        let result = $body.await;
        match result {
            Ok(value) => {
                $tx.commit().await.map_err(|e| e.to_string())?;
                Ok(value)
            }
            Err(err) => {
                $tx.rollback().await;
                Err(err.to_string())
            }
        }
    }};
}

/// SEM Service Identity Key 的路径：`SEM_SERVICE_KEY_PATH`，默认
/// `data/sem-service-key.json`。`serve` 与 `identity service-key show` 共用
/// 同一解析，保证管理员看到的就是服务加载的那一把。
pub(crate) fn service_key_path_from_env() -> String {
    std::env::var("SEM_SERVICE_KEY_PATH").unwrap_or_else(|_| "data/sem-service-key.json".to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    Text,
    Json,
}

impl OutputFormat {
    fn parse(value: Option<&str>) -> Result<Self, String> {
        match value {
            None | Some("text") => Ok(Self::Text),
            Some("json") => Ok(Self::Json),
            Some(other) => Err(format!(
                "invalid --format {other:?} (expected text or json)"
            )),
        }
    }
}

/// 信任锚的公钥材料。**只含公钥**：私钥 seed 不在本结构可触及的范围内
/// （`ServiceIdentityKey` 不暴露 seed），因此任何格式化路径都输出不了它。
pub(crate) fn render_service_key_public(
    key: &ServiceIdentityKey,
    heading: &str,
    format: OutputFormat,
) -> String {
    match format {
        OutputFormat::Text => format!(
            "{heading}\n\
             key_id:            {}\n\
             public_key:        {}\n\
             public_key_sha256: {}\n\
             created_at:        {}\n",
            key.key_id(),
            key.public_key_base64(),
            key.public_key_sha256(),
            key.created_at(),
        ),
        OutputFormat::Json => serde_json::json!({
            "key_id": key.key_id(),
            "public_key": key.public_key_base64(),
            "public_key_sha256": key.public_key_sha256(),
            "created_at": key.created_at(),
        })
        .to_string(),
    }
}

/// `main` 以 Debug 形式打印 `Err`，枚举会显示成 `Missing { path }` 而不是
/// 面向运维的说明；转成字符串让 Display 文案原样到达 stderr（文案里只有
/// 路径，没有密钥材料）。
fn service_key_error(error: ServiceKeyError) -> Box<dyn std::error::Error> {
    error.to_string().into()
}

/// `sem-server admin identity service-key show|generate`。
///
/// - `show [--service-key-path <path>] [--format text|json]`：读取既有信任锚，
///   输出 key_id / 公钥 / SHA-256 指纹。文件不存在时**失败**，绝不生成。
/// - `generate --out <path> [--format ...]`：在全新路径生成一把新钥（轮换
///   第一步）。目标已存在时**失败**且不改动既有文件。
///
/// 这两个命令不需要数据库，因此在连接数据库之前处理。
fn run_service_key_command(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let Some(action) = args.first().map(String::as_str) else {
        return Err("identity service-key requires an action: show | generate".into());
    };
    let flags = Flags::parse(&args[1..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let format = OutputFormat::parse(flags.optional("format").as_deref())?;
    match action {
        "show" => {
            let path = flags
                .optional("service-key-path")
                .unwrap_or_else(service_key_path_from_env);
            // 只加载：公钥导出绝不能成为"顺手生成一把新身份"的副作用。
            let key = ServiceIdentityKey::load(Path::new(&path)).map_err(service_key_error)?;
            print!(
                "{}",
                render_service_key_public(
                    &key,
                    "SEM service identity key (existing trust anchor)",
                    format,
                )
            );
            eprintln!(
                "Distribute ONLY the public key and fingerprint above, through an independent \
                 authenticated channel. Never trust a key learned from a Runner HTTP response \
                 (no TOFU). The private key never leaves this file."
            );
            Ok(())
        }
        "generate" => {
            let out: PathBuf = flags.required("out")?.into();
            let key = ServiceIdentityKey::generate_at(&out).map_err(service_key_error)?;
            print!(
                "{}",
                render_service_key_public(
                    &key,
                    "NEW SEM service identity key (staged; NOT active yet)",
                    format,
                )
            );
            eprintln!(
                "Staged key written to {}. It is NOT active until the server is pointed at it. \
                 Distribute its public key and fingerprint and have every Runner add it to its \
                 trust set BEFORE switching. Generation never overwrites an existing key file.",
                out.display()
            );
            Ok(())
        }
        other => Err(format!(
            "unknown identity service-key action {other:?}; expected: show | generate"
        )
        .into()),
    }
}

/// `sem-server admin identity service-key-rotation announce|status|close`。
///
/// SEM Service Key 轮换的操作员流程（V1，pull 投递，无推送通道）：
/// 1. `service-key generate --out <staged>`（既有命令）产出新钥文件；
/// 2. `service-key-rotation announce --staged-key <staged> --operator <name>`
///    登记轮换通知。此后服务进程把通知实例（旧钥签名、按 Runner 绑定）
///    随每个 Runner 的 auth verify 响应投递；
/// 3. Runner 验签后暂存新公钥并签名 ack；`status` 观察 per-Runner 状态；
/// 4. 全部 active Runner 已 ack 后，用 staged 密钥文件重启服务（
///    `SEM_SERVICE_KEY_PATH=<staged>` + `SEM_SERVICE_KEY_MUST_EXIST=true`），
///    再 `close` 归档本次轮换。**旧密钥文件在切换完成前不得删除/改名。**
#[allow(clippy::too_many_lines)]
async fn run_service_key_rotation_command(
    args: &[String],
    pool: &PgPool,
    ports: &Arc<IdentityPorts>,
) -> Result<(), Box<dyn std::error::Error>> {
    use sem_application::identity::{
        announce_sem_key_rotation, close_sem_key_rotation, sem_key_rotation_status,
        AnnounceSemKeyRotationCommand, CloseSemKeyRotationCommand,
    };

    let Some(action) = args.first().map(String::as_str) else {
        return Err("service-key-rotation requires an action: announce | status | close".into());
    };
    let flags = Flags::parse(&args[1..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    match action {
        "announce" => {
            let staged_path = flags.required("staged-key")?;
            // 旧钥：只加载（announce 绝不能生成/覆盖身份）；新钥：从 staged
            // 文件读公钥材料（该文件由 `service-key generate` 产出）。
            let old_key = ServiceIdentityKey::load(Path::new(&service_key_path_from_env()))
                .map_err(service_key_error)?;
            let staged =
                ServiceIdentityKey::load(Path::new(&staged_path)).map_err(service_key_error)?;
            if staged.key_id() == old_key.key_id() {
                return Err(format!(
                    "staged key {staged_path} is the currently active identity; rotation \
                     requires a distinct staged key (service-key generate --out <new path>)"
                )
                .into());
            }
            let cmd = AnnounceSemKeyRotationCommand {
                old_key_id: old_key.key_id().to_string(),
                new_key_id: staged.key_id().to_string(),
                new_public_key: *staged.public_key_bytes(),
                operator: flags.required("operator")?,
                ttl_seconds: flags.parsed::<i64>("ttl-seconds")?,
            };
            let outcome = in_tx!(&pool, tx, announce_sem_key_rotation(&mut tx, ports, cmd))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            println!("notice_id:             {}", outcome.notice_id);
            println!("service_key_version:   {}", outcome.service_key_version);
            println!("old_key_id:            {}", old_key.key_id());
            println!("new_key_id:            {}", staged.key_id());
            println!("new_public_key:        {}", staged.public_key_base64());
            println!("new_public_key_sha256: {}", staged.public_key_sha256());
            println!("expires_at:            {}", outcome.expires_at.to_rfc3339());
            println!();
            println!("The notice is delivered to each Runner inside its auth verify response");
            println!("(pull; there is no push channel in V1). Runners verify the old-key");
            println!("signature, stage the new key locally and send a signed ack.");
            println!("Track per-Runner state with: identity service-key-rotation status");
            println!("Switch the server to the staged key ONLY after every active Runner has");
            println!("acked (restart with SEM_SERVICE_KEY_PATH pointed at the staged file),");
            println!("then close this rotation. Keep the old key file until the switch is done.");
            Ok(())
        }
        "status" => {
            let notice_id: Uuid = flags.required("notice-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--notice-id: {e}").into() },
            )?;
            let (notice, runners) = in_tx!(&pool, tx, sem_key_rotation_status(&mut tx, notice_id))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            println!(
                "notice {}  {} -> {}  service_key_version={}  expires_at={}  closed={}",
                notice.notice_id,
                notice.old_key_id,
                notice.new_key_id,
                notice.service_key_version,
                notice.expires_at.to_rfc3339(),
                notice
                    .closed_at
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_else(|| "open".into()),
            );
            println!(
                "computer_id                          runner_id                             state"
            );
            for row in &runners {
                let state = match &row.notice {
                    None => {
                        "NOT_DELIVERED (runner has not authenticated since announce)".to_string()
                    }
                    Some(instance) => match instance.acked_at {
                        Some(acked_at) => format!(
                            "ACKED at {} (runner key_version {})",
                            acked_at.to_rfc3339(),
                            instance
                                .ack_key_version
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "?".into())
                        ),
                        None => format!(
                            "DELIVERED at {} awaiting signed ack",
                            instance.issued_at.to_rfc3339()
                        ),
                    },
                };
                println!("{}  {}  {}", row.computer_id, row.runner_id, state);
            }
            let acked = runners
                .iter()
                .filter(|r| r.notice.as_ref().is_some_and(|n| n.acked_at.is_some()))
                .count();
            println!();
            println!("{acked}/{} active runners acked", runners.len());
            println!(
                "Switch condition: {acked}/{} acked AND every active runner shows ACKED. \
                 NOT_DELIVERED / DELIVERED runners are NOT done and must not be assumed updated.",
                runners.len()
            );
            Ok(())
        }
        "close" => {
            let notice_id: Uuid = flags.required("notice-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--notice-id: {e}").into() },
            )?;
            let cmd = CloseSemKeyRotationCommand {
                notice_id,
                operator: flags.required("operator")?,
                reason: flags.optional("reason"),
            };
            in_tx!(&pool, tx, close_sem_key_rotation(&mut tx, ports, cmd))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            println!("notice {notice_id} closed (audited). Delivery and acks stop; the notice");
            println!("row is kept as the audit record for this rotation.");
            Ok(())
        }
        other => Err(format!(
            "unknown service-key-rotation action {other:?}; expected: announce | status | close"
        )
        .into()),
    }
}

pub async fn run_admin(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let Some(command) = args.first() else {
        return Err("admin requires a subcommand (computer|enrollment|runner|identity)".into());
    };
    // 信任锚管理不需要数据库：在 require_pool() 之前处理。
    if command == "identity" && args.get(1).map(String::as_str) == Some("service-key") {
        return run_service_key_command(&args[2..]);
    }
    let pool = require_pool()
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let ports = Arc::new(admin_ports());

    match (command.as_str(), args.get(1).map(String::as_str)) {
        ("identity", Some("service-key-rotation")) => {
            run_service_key_rotation_command(&args[2..], &pool, &ports).await
        }
        ("computer", Some("create-enrollment")) => {
            let flags =
                Flags::parse(&args[2..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let cmd = IssueEnrollmentCommand {
                display_name: flags.required("display-name")?,
                operator: flags.required("operator")?,
                ttl_seconds: flags.parsed::<i64>("ttl-seconds")?,
            };
            let issued = in_tx!(&pool, tx, issue_enrollment(&mut tx, &ports, cmd))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            println!("computer_id:       {}", issued.computer_id);
            println!("enrollment_code_id: {}", issued.enrollment_code_id);
            println!("expires_at:         {}", issued.expires_at.to_rfc3339());
            println!();
            println!("================ REGISTRATION CODE (display once, store securely) ================");
            println!("{}", issued.code);
            println!("===================================================================================");
            println!("WARNING: this code is shown ONCE and grants one-time Runner enrollment for");
            println!(
                "the ComputerId above. SEM stores only a hash. Never paste it into logs, tickets,"
            );
            println!(
                "shell history or chat. Deliver it over a trusted channel to the Runner host."
            );
            Ok(())
        }
        ("computer", Some("list")) => list_computers(&pool)
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() }),
        ("enrollment", Some("revoke")) => {
            let flags =
                Flags::parse(&args[2..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let code_id: Uuid = flags.required("enrollment-code-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--enrollment-code-id: {e}").into() },
            )?;
            let cmd = RevokeEnrollmentCommand {
                enrollment_code_id: code_id,
                operator: flags.required("operator")?,
                reason: flags.optional("reason"),
            };
            in_tx!(&pool, tx, revoke_enrollment(&mut tx, &ports, cmd))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            println!("enrollment {code_id} revoked (audited)");
            Ok(())
        }
        ("runner", Some("recover-key")) => {
            let flags =
                Flags::parse(&args[2..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let computer_id: Uuid = flags.required("computer-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--computer-id: {e}").into() },
            )?;
            let public_key = read_public_key_file(&flags.required("public-key-file")?)?;
            let cmd = RecoverKeyCommand {
                computer_id,
                new_public_key: public_key,
                operator: flags.required("operator")?,
                reason: flags.required("reason")?,
                process_isolation_evidence_ref: flags.required("process-isolation-evidence-ref")?,
                execution_ledger_reconciliation_ref: flags.required("ledger-reconciliation-ref")?,
            };
            let outcome = in_tx!(&pool, tx, recover_key(&mut tx, &ports, cmd))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            // 输出如实区分：这是身份密钥恢复，不是执行恢复。SEM 没有验证
            // 操作员提供的证据引用，也没有建立任何进程隔离。
            println!(
                "runner {} identity key replaced: new key_version {} (ComputerId and RunnerId unchanged)",
                outcome.runner_id, outcome.new_key_version
            );
            println!("the OLD key is revoked immediately and can no longer authenticate;");
            println!(
                "  install the new private key on the host and authenticate with key_version {}.",
                outcome.new_key_version
            );
            println!();
            println!("THIS IS IDENTITY RECOVERY ONLY. It does NOT:");
            println!("  - release, reassign or authorize any execution slot (no execution state changed);");
            println!("  - prove the old Runner process exited, the old host was isolated,");
            println!("    or a partitioned old Runner lost its execution capability;");
            println!("  - perform or replace execution-ledger reconciliation.");
            println!("The 900s quiescence gate only shows no successful authentication within the");
            println!("window; it is an activity observation, not process-isolation evidence.");
            println!("The evidence references were recorded as UNVERIFIED operator references:");
            println!("SEM cannot validate them. Execution release stays quarantined until the");
            println!(
                "execution-control layer independently confirms isolation and reconciliation."
            );
            Ok(())
        }
        ("identity", Some("audit")) => {
            let flags =
                Flags::parse(&args[2..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let computer_id: Uuid = flags.required("computer-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--computer-id: {e}").into() },
            )?;
            print_identity_audit(&pool, computer_id)
                .await
                .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })
        }
        ("identity", Some("runtime-role")) => run_runtime_role_command(&args[2..], &pool).await,
        (other, _) => Err(format!(
            "unknown admin subcommand {other:?}; expected: computer create-enrollment | \
             computer list | enrollment revoke | runner recover-key | identity audit | \
             identity service-key show | identity service-key generate | \
             identity runtime-role verify"
        )
        .into()),
    }
}

fn read_public_key_file(path: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let raw =
        std::fs::read_to_string(path).map_err(|e| format!("read public key file {path}: {e}"))?;
    let bytes = STANDARD
        .decode(raw.trim())
        .map_err(|e| format!("public key file {path} is not base64: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "public key file {path} must hold a 32-byte Ed25519 public key (got {} bytes)",
            bytes.len()
        )
        .into());
    }
    Ok(bytes)
}

async fn list_computers(pool: &PgPool) -> Result<(), sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            Option<Uuid>,
            Option<i64>,
            Option<chrono::DateTime<chrono::Utc>>,
        ),
    >(
        "SELECT c.computer_id, c.status, c.display_name, r.runner_id, r.current_key_version, \
         r.last_authenticated_at \
         FROM computer c \
         LEFT JOIN runner r ON r.computer_id = c.computer_id AND r.status = 'active' \
         ORDER BY c.created_at",
    )
    .fetch_all(pool)
    .await?;
    println!("computer_id                           status  display_name      runner_id                              key_version  last_authenticated_at");
    for (computer_id, status, display_name, runner_id, key_version, last_auth) in rows {
        println!(
            "{computer_id}  {status:<6}  {display_name:<16}  {:<36}  {:<11}  {}",
            runner_id
                .map(|r| r.to_string())
                .unwrap_or_else(|| "-".into()),
            key_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            last_auth
                .map(|t| t.to_rfc3339())
                .unwrap_or_else(|| "-".into()),
        );
    }
    Ok(())
}

async fn print_identity_audit(pool: &PgPool, computer_id: Uuid) -> Result<(), sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (
            chrono::DateTime<chrono::Utc>,
            String,
            Option<Uuid>,
            Option<i64>,
            Option<String>,
            serde_json::Value,
        ),
    >(
        "SELECT occurred_at, action, runner_id, key_version, operator, detail \
         FROM identity_audit_event WHERE computer_id = $1 ORDER BY occurred_at, event_id",
    )
    .bind(computer_id)
    .fetch_all(pool)
    .await?;
    for (occurred_at, action, runner_id, key_version, operator, detail) in rows {
        println!(
            "{}  {:<24}  runner={}  key_version={}  operator={}  detail={}",
            occurred_at.to_rfc3339(),
            action,
            runner_id
                .map(|r| r.to_string())
                .unwrap_or_else(|| "-".into()),
            key_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into()),
            operator.as_deref().unwrap_or("-"),
            detail
        );
    }
    Ok(())
}

/// `admin identity runtime-role verify [--role <name>]`：
/// 用迁移 0005 的库内断言校验运行时角色边界（IR-01）。默认校验当前连接
/// 角色；`--role` 允许操作员在连接配置切换前预先核对目标角色。
async fn run_runtime_role_command(
    args: &[String],
    pool: &PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(action) = args.first() else {
        return Err("identity runtime-role requires an action (verify)".into());
    };
    if action != "verify" {
        return Err(
            format!("unknown identity runtime-role action {action:?}; expected: verify").into(),
        );
    }
    let flags = Flags::parse(&args[1..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let role = match flags.optional("role") {
        Some(role) => role,
        None => sqlx::query_scalar::<_, String>("SELECT current_user")
            .fetch_one(pool)
            .await
            .map_err(|e| -> Box<dyn std::error::Error> {
                format!("resolve current user: {e}").into()
            })?,
    };
    sem_infrastructure::schema::verify_runtime_role_boundary(pool, &role)
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    println!("runtime role boundary OK: {role}");
    println!("  checked by sem_verify_runtime_role_boundary (migration 0005), all must hold:");
    println!("  - LOGIN; no SUPERUSER / CREATEDB / CREATEROLE / REPLICATION / BYPASSRLS;");
    println!("  - member of no role; owns no object in any user schema;");
    println!("  - no CREATE privilege on any user schema (direct or via PUBLIC);");
    println!("  - identity_audit_event: exactly SELECT+INSERT for the role and PUBLIC combined,");
    println!("    no grant option, no column-level grants;");
    println!("  - business tables: exactly SELECT/INSERT/UPDATE/DELETE for the role;");
    println!("  - no default ACLs granting future objects to the role or PUBLIC;");
    println!("  - session_replication_role not pinned (role / database / parameter ACL);");
    println!("  - protective audit triggers present and ALWAYS-enabled;");
    println!("  - _sqlx_migrations readable (SELECT).");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sem-cli-key-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn private_seed_of(key_file: &Path) -> String {
        let raw = std::fs::read_to_string(key_file).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        value["private_key"].as_str().unwrap().to_string()
    }

    #[test]
    fn service_key_text_render_carries_public_material_only() {
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        let key = ServiceIdentityKey::load_or_create(&path).expect("create");
        let rendered = render_service_key_public(&key, "HEADING", OutputFormat::Text);

        assert!(rendered.starts_with("HEADING\n"));
        assert!(rendered.contains(&format!("key_id:            {}\n", key.key_id())));
        assert!(rendered.contains(&format!("public_key:        {}\n", key.public_key_base64())));
        assert!(rendered.contains(&format!("public_key_sha256: {}\n", key.public_key_sha256())));
        // 私钥 seed 的 base64 绝不出现在输出里。
        let seed = private_seed_of(&path);
        assert!(!seed.is_empty());
        assert!(!rendered.contains(&seed), "私钥不得进入 show 输出");
        assert!(!format!("{key:?}").contains(&seed), "Debug 同样不得带私钥");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn service_key_json_render_has_a_stable_public_only_shape() {
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        let key = ServiceIdentityKey::load_or_create(&path).expect("create");
        let rendered = render_service_key_public(&key, "ignored", OutputFormat::Json);
        let value: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
        assert_eq!(
            value,
            serde_json::json!({
                "key_id": key.key_id(),
                "public_key": key.public_key_base64(),
                "public_key_sha256": key.public_key_sha256(),
                "created_at": key.created_at(),
            })
        );
        assert_eq!(
            value.as_object().unwrap().len(),
            4,
            "JSON 输出不得携带多余字段"
        );
        assert!(!rendered.contains(&private_seed_of(&path)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn output_format_is_strict() {
        assert_eq!(OutputFormat::parse(None), Ok(OutputFormat::Text));
        assert_eq!(OutputFormat::parse(Some("text")), Ok(OutputFormat::Text));
        assert_eq!(OutputFormat::parse(Some("json")), Ok(OutputFormat::Json));
        for bad in ["JSON", "", "yaml"] {
            assert!(
                OutputFormat::parse(Some(bad)).is_err(),
                "{bad:?} 必须被拒绝"
            );
        }
    }

    #[test]
    fn flags_reject_values_without_a_flag_and_duplicate_flags() {
        let args = ["--format".to_string()];
        assert!(Flags::parse(&args).is_err());
        let args = [
            "--out".to_string(),
            "a".to_string(),
            "--out".to_string(),
            "b".to_string(),
        ];
        assert!(Flags::parse(&args).is_err());
    }
}
