//! sem-server 子命令：`serve`（默认）与 `admin`（SEM 主机本地受信操作员）。
//!
//! 安全纪律：
//! - 注册码只在 `create-enrollment` 的 stdout 输出一次，带一次性展示警告；
//!   永不进 tracing/日志/错误信息；
//! - admin 命令不做远程认证——同机执行即受信操作员，操作者身份以
//!   `--operator` 显式记录进审计；
//! - 身份丢失统一走 Runner revoke + 新注册码重新注册；不提供旧密钥原位恢复入口；
//! - `identity service-key show|generate` 是信任锚的本地管理面：只输出公钥
//!   材料（key_id / 公钥 / SHA-256 指纹），私钥永不离开密钥文件；`show`
//!   只加载、绝不生成；`generate` 只写全新路径、绝不覆盖既有身份；
//! - `guidance mint` 铸造 harness_guidance 命令（DEV-TASK-145 T-1，复用
//!   `mint_guidance_command` 服务函数）：凭据/setup_ticket/产物内容零明文，
//!   只输出指纹（TB-013）；凭据建议经 `--credential-stdin` 传入以避开
//!   shell history；
//! - `computer delete` 删除 orphan computer（DEV-TASK-145 T-2）：默认
//!   dry-run 只打印计划，`--force` 才实删；守卫 = 无 active runner 且无
//!   未消费注册码（缺一拒绝）；删除动作写 identity audit
//!   （actor = operator）。

use sem_application::identity::{
    issue_enrollment, revoke_data_session, revoke_enrollment, revoke_runner,
    IssueEnrollmentCommand, RevokeDataSessionCommand, RevokeEnrollmentCommand, RevokeRunnerCommand,
};
use sem_application::identity_ports::{IdentityPorts, RunnerKeyVerifier, ServiceKeySigner};
use sem_domain::IdentityError;
use sem_infrastructure::identity::computer_admin::{
    plan_computer_delete, ComputerDeleteError, ComputerDeletePlan,
};
use sem_infrastructure::identity::install_api::{
    mint_guidance_command, GuidanceMintError, MintGuidanceSpec, SETUP_TICKET_TTL_SECS,
};
use sem_infrastructure::identity::service_key::{ServiceIdentityKey, ServiceKeyError};
use sem_protocol::runner_install::{McpRegistration, McpTransport};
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

/// 极简 flag 解析：`--name value`；布尔旗标（出现即为 true，不取值）。
/// 缺失/重复 → Err(message)。
struct Flags {
    values: std::collections::HashMap<String, String>,
}

/// 布尔旗标名（不带值；重复出现报错）。
const BOOL_FLAGS: [&str; 2] = ["force", "credential-stdin"];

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
            if BOOL_FLAGS.contains(&name) {
                if values
                    .insert(name.to_string(), "true".to_string())
                    .is_some()
                {
                    return Err(format!("flag --{name} given twice"));
                }
                index += 1;
                continue;
            }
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
        ("runner", Some("revoke")) => {
            let flags =
                Flags::parse(&args[2..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let computer_id: Uuid = flags.required("computer-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--computer-id: {e}").into() },
            )?;
            let expected_runner_id: Uuid = flags.required("expected-runner-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--expected-runner-id: {e}").into() },
            )?;
            let cmd = RevokeRunnerCommand {
                computer_id,
                expected_runner_id,
                operator: flags.required("operator")?,
                reason: flags.required("reason")?,
            };
            let outcome = in_tx!(&pool, tx, revoke_runner(&mut tx, &ports, cmd))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            println!(
                "runner {} revoked for computer {} (receipt {})",
                outcome.runner_id, outcome.computer_id, outcome.revocation_event_id
            );
            println!(
                "invalidated enrollment codes: {}{}",
                outcome.invalidated_enrollment_codes,
                if outcome.replay {
                    " (replayed receipt)"
                } else {
                    ""
                }
            );
            println!("This revokes identity only; it does not stop processes or release execution slots.");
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
        ("runner", Some("revoke-session")) => {
            let flags =
                Flags::parse(&args[2..]).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            let session_id: Uuid = flags.required("session-id")?.parse().map_err(
                |e| -> Box<dyn std::error::Error> { format!("--session-id: {e}").into() },
            )?;
            let cmd = RevokeDataSessionCommand {
                session_id,
                operator: flags.required("operator")?,
                reason: flags.required("reason")?,
            };
            let outcome = in_tx!(&pool, tx, revoke_data_session(&mut tx, &ports, cmd))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            if outcome.already_revoked {
                println!(
                    "session {} was already revoked (idempotent replay; no new audit event)",
                    outcome.session_id
                );
            } else {
                println!(
                    "data session {} revoked (runner {}); audited as data_session.revoked",
                    outcome.session_id, outcome.runner_id
                );
            }
            println!("the session is rejected fail-closed at every subsequent data-channel use;");
            println!("revocation does NOT release, reassign or mutate any execution state.");
            Ok(())
        }
        ("identity", Some("runtime-role")) => run_runtime_role_command(&args[2..], &pool).await,
        ("guidance", Some("mint")) => run_guidance_mint(&args[2..], &pool)
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e }),
        ("computer", Some("delete")) => run_computer_delete(&args[2..], &pool)
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e }),
        (other, _) => Err(format!(
            "unknown admin subcommand {other:?}; expected: computer create-enrollment | \
             computer list | computer delete | enrollment revoke | runner revoke | \
             runner revoke-session | identity audit | identity service-key show | \
             identity service-key generate | identity runtime-role verify | guidance mint"
        )
        .into()),
    }
}

/// `admin guidance mint` 的用法说明（无参数时整体报出）。
const GUIDANCE_MINT_USAGE: &str = "admin guidance mint — mint one harness_guidance command \
     for an active runner (DEV-TASK-145 T-1; reuses mint_guidance_command)\n\
     required flags:\n\
     \x20 --runner-id <uuid>          target runner (must exist and be active)\n\
     \x20 --template-id <id>          guidance template id (registered in the template library)\n\
     \x20 --template-version <ver>    template version (explicit; there is no \"latest\" default)\n\
     \x20 --harness-profile <name>    target harness profile (e.g. opencode)\n\
     \x20 --platform-base-url <url>   platform base URL substituted into {{platform_base_url}}\n\
     \x20 --server-name <name>        guidance server name substituted into {{server_name}}\n\
     \x20 --mcp-server-name <name>    redeem registration server_name\n\
     \x20 --mcp-url <url>             redeem registration MCP url\n\
     \x20 --mcp-header-name <name>    redeem registration header name\n\
     \x20 --credential-key-id <id>    credential key id recorded with the redeem payload\n\
     \x20 --operator <id>             audit actor\n\
     \x20 --credential-value <value> | --credential-stdin\n\
     \x20                             cpk_ API key delivered through setup-ticket redeem;\n\
     \x20                             never echoed — prefer --credential-stdin to keep it\n\
     \x20                             out of shell history\n\
     optional flags:\n\
     \x20 --mcp-transport <http|sse>  default http\n\
     \x20 --ticket-ttl-seconds <n>    default 900 (SETUP_TICKET_TTL_SECS); must be > 0\n\
     \x20 --retries-command-id <uuid> retry-chain provenance\n\
     output: command_id + sanitized summary (ticket/credential fingerprints only, TB-013)";

/// `admin computer delete` 的用法说明（无参数时整体报出）。
const COMPUTER_DELETE_USAGE: &str = "admin computer delete — delete an orphan computer \
     (DEV-TASK-145 T-2)\n\
     required flags:\n\
     \x20 --computer-id <uuid>   computer to delete\n\
     \x20 --operator <id>        audit actor (recorded as computer.deleted)\n\
     optional flags:\n\
     \x20 --force                execute the deletion (default is dry-run: prints the\n\
     \x20                        plan only and writes nothing)\n\
     \x20 --reason <text>        free-form reason recorded in the audit detail\n\
     guards (deletion is refused unless both hold):\n\
     \x20 - no active runner on the computer;\n\
     \x20 - no unconsumed enrollment code (consumed_at/revoked_at both NULL =\n\
     \x20   unconsumed; expired-but-unrevoked codes count as unconsumed — revoke\n\
     \x20   them via `admin enrollment revoke` first).";

/// `admin guidance mint`（T-1）：复用 `mint_guidance_command` 服务函数铸造
/// harness_guidance 命令。输出 command_id + 脱敏摘要（ticket/凭据/产物零
/// 明文，指纹 only——TB-013）。凭据经 `--credential-value` 或 `--credential-stdin`
/// 二选一传入，绝不回显。
async fn run_guidance_mint(
    args: &[String],
    pool: &PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        // main 以 Debug 打印 Err：多行用法说明直接走 stderr，错误消息保持单行。
        eprintln!("{GUIDANCE_MINT_USAGE}");
        return Err("usage: sem-server admin guidance mint <flags> (see usage above)".into());
    }
    let flags = Flags::parse(args)?;
    let runner_id: Uuid = flags.required("runner-id")?.parse().map_err(|e| {
        let message = format!("--runner-id: {e}");
        Box::<dyn std::error::Error>::from(message)
    })?;
    let template_id = flags.required("template-id")?;
    let template_version = flags.required("template-version")?;
    let harness_profile = flags.required("harness-profile")?;
    let platform_base_url = flags.required("platform-base-url")?;
    let server_name = flags.required("server-name")?;
    let mcp_server_name = flags.required("mcp-server-name")?;
    let mcp_url = flags.required("mcp-url")?;
    let mcp_header_name = flags.required("mcp-header-name")?;
    let mcp_transport = match flags.optional("mcp-transport").as_deref() {
        None | Some("http") => McpTransport::Http,
        Some("sse") => McpTransport::Sse,
        Some(other) => {
            return Err(format!("invalid --mcp-transport {other:?} (expected http or sse)").into())
        }
    };
    let credential_key_id = flags.required("credential-key-id")?;
    let operator = flags.required("operator")?;
    let ticket_ttl_seconds = flags
        .parsed::<i64>("ticket-ttl-seconds")?
        .unwrap_or(SETUP_TICKET_TTL_SECS);
    if ticket_ttl_seconds <= 0 {
        return Err("--ticket-ttl-seconds must be positive".into());
    }
    let retries_command_id: Option<Uuid> = flags.parsed("retries-command-id")?;

    // 凭据输入通道二选一：stdin（避开 shell history）或显式值。
    let credential = match (
        flags.optional("credential-value"),
        flags.optional("credential-stdin"),
    ) {
        (Some(value), None) => value,
        (None, Some(_)) => {
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| format!("read credential from stdin: {e}"))?;
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err("credential read from stdin is empty".into());
            }
            trimmed.to_string()
        }
        (None, None) => {
            return Err(
                "provide exactly one of --credential-value <value> or --credential-stdin".into(),
            )
        }
        (Some(_), Some(_)) => {
            return Err(
                "provide exactly one of --credential-value <value> or --credential-stdin".into(),
            )
        }
    };

    // 凭据静态加密保险库：与 serve 同一 env（SEM_INSTALL_CREDENTIAL_KEY）；
    // 未配置 = 铸造 fail-closed（Vault KeyMissing 由服务函数返回）。
    let vault = sem_infrastructure::identity::credential_vault::CredentialVault::from_env()
        .map_err(|e| format!("credential encryption key misconfigured: {e}"))?;

    let spec = MintGuidanceSpec {
        runner_id,
        harness_profile,
        template_id,
        template_version,
        platform_base_url,
        server_name,
        redeem_registration: McpRegistration {
            server_name: mcp_server_name,
            url: mcp_url,
            header_name: mcp_header_name,
            transport: mcp_transport,
        },
        redeem_credential_value: credential,
        redeem_credential_key_id: credential_key_id,
        operator,
        retries_command_id,
    };
    // 脱敏摘要先定格（spec 即将被 move；摘要只含非机密回显 + 指纹）。
    let summary = (
        spec.template_id.clone(),
        spec.template_version.clone(),
        spec.platform_base_url.clone(),
        spec.server_name.clone(),
        spec.redeem_registration.server_name.clone(),
        spec.redeem_registration.url.clone(),
        spec.redeem_registration.header_name.clone(),
        match spec.redeem_registration.transport {
            McpTransport::Http => "http",
            McpTransport::Sse => "sse",
        },
        spec.redeem_credential_key_id.clone(),
        spec.operator.clone(),
    );
    let command_id = mint_guidance_command(pool, vault.as_ref(), spec, ticket_ttl_seconds)
        .await
        .map_err(|e: GuidanceMintError| -> Box<dyn std::error::Error> { e.to_string().into() })?;

    // 脱敏摘要（TB-013）：ticket/凭据只出现 sha256 指纹前 16 位。
    let (ticket_fingerprint, credential_fingerprint) = match sqlx::query_as::<_, (String, String)>(
        "SELECT ticket_sha256, credential_fingerprint \
             FROM runner_setup_ticket WHERE command_id = $1",
    )
    .bind(command_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?
    {
        Some((ticket_sha256, credential_fp)) => (ticket_sha256[..16].to_string(), credential_fp),
        None => ("-".to_string(), "-".to_string()),
    };

    println!("command_id:             {command_id}");
    println!("command_kind:           harness_guidance");
    println!("runner_id:              {runner_id}");
    println!("template_id:            {}", summary.0);
    println!("template_version:       {}", summary.1);
    println!("platform_base_url:      {}", summary.2);
    println!("server_name:            {}", summary.3);
    println!(
        "mcp_registration:       {} @ {} (header {}, transport {})",
        summary.4, summary.5, summary.6, summary.7,
    );
    println!("credential_key_id:      {}", summary.8);
    println!("credential_fingerprint: {credential_fingerprint}");
    println!("ticket_fingerprint:     {ticket_fingerprint}");
    println!("ticket_ttl_seconds:     {ticket_ttl_seconds}");
    println!("operator:               {}", summary.9);
    println!("audited:                guidance.minted + ticket.minted (runner_install_audit)");
    println!();
    println!("NOTE: the setup ticket value is never displayed (TB-013). It is delivered");
    println!("only through the install poll channel and is redeemable exactly once;");
    println!("the credential value is encrypted at rest and never echoed.");
    Ok(())
}

/// 渲染删除计划（dry-run 与 force 前置打印共用；无任何机密值——id/状态/计数）。
fn render_computer_delete_plan(plan: &ComputerDeletePlan) {
    println!("computer_id:   {}", plan.computer_id);
    println!(
        "status:        {}  display_name: {}  created_at: {}  retired_at: {}",
        plan.status,
        plan.display_name,
        plan.created_at.to_rfc3339(),
        plan.retired_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "-".into()),
    );
    println!("runners: {}", plan.runners.len());
    for runner in &plan.runners {
        println!(
            "  - {} status={} key_version={} created_at={}",
            runner.runner_id,
            runner.status,
            runner.current_key_version,
            runner.created_at.to_rfc3339(),
        );
    }
    println!(
        "enrollment_codes: {} (unconsumed: {})",
        plan.enrollment_codes.len(),
        plan.unconsumed_code_ids().len(),
    );
    for code in &plan.enrollment_codes {
        println!(
            "  - {} created={} expires={} consumed={} revoked={}",
            code.enrollment_code_id,
            code.created_at.to_rfc3339(),
            code.expires_at.to_rfc3339(),
            code.consumed_at
                .map(|t| t.to_rfc3339())
                .unwrap_or_else(|| "-".into()),
            code.revoked_at
                .map(|t| t.to_rfc3339())
                .unwrap_or_else(|| "-".into()),
        );
    }
    let d = &plan.child_rows;
    println!("rows to delete (FK child-first; counts mirror the --force DELETEs):");
    println!("  runner_discovery_report:   {}", d.runner_discovery_report);
    println!("  runner_setup_ticket:       {}", d.runner_setup_ticket);
    println!("  runner_install_progress:   {}", d.runner_install_progress);
    println!("  runner_install_result:     {}", d.runner_install_result);
    println!("  runner_install_command:    {}", d.runner_install_command);
    println!("  execution_observation:     {}", d.execution_observation);
    println!("  execution_delivery:        {}", d.execution_delivery);
    println!("  runner_data_session:       {}", d.runner_data_session);
    println!("  runner_heartbeat_state:    {}", d.runner_heartbeat_state);
    println!("  runner_resource_report:    {}", d.runner_resource_report);
    println!("  runner_public_key:         {}", d.runner_public_key);
    println!("  runner_auth_challenge:     {}", d.runner_auth_challenge);
    println!("  runner_key_rotation:       {}", d.runner_key_rotation);
    println!("  runner:                    {}", d.runner);
    println!(
        "  runner_enrollment_request: {}",
        d.runner_enrollment_request
    );
    println!(
        "  computer_enrollment_code:  {}",
        d.computer_enrollment_code
    );
    println!("  computer:                  {}", d.computer);
    println!("  total:                     {}", d.total());
    let r = &plan.retained;
    println!("retained references (not deleted; no FK / append-only ledger):");
    println!("  identity_audit_event rows: {}", r.identity_audit_events);
    println!(
        "  runner_install_audit rows: {}",
        r.runner_install_audit_events
    );
    println!(
        "  execution rows bound to runner: {}",
        r.executions_bound_to_runner
    );
}

/// `admin computer delete`（T-2）：删除 orphan computer。默认 dry-run（只打印
/// 计划，零写入）；`--force` 实删。守卫（无 active runner、无未消费注册码）
/// 缺一拒绝——拒绝时事务回滚零行变更。
async fn run_computer_delete(
    args: &[String],
    pool: &PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        // main 以 Debug 打印 Err：多行用法说明直接走 stderr，错误消息保持单行。
        eprintln!("{COMPUTER_DELETE_USAGE}");
        return Err("usage: sem-server admin computer delete <flags> (see usage above)".into());
    }
    let flags = Flags::parse(args)?;
    let force = flags.optional("force").is_some();
    let computer_id: Uuid = flags.required("computer-id")?.parse().map_err(|e| {
        let message = format!("--computer-id: {e}");
        Box::<dyn std::error::Error>::from(message)
    })?;
    let operator = flags.required("operator")?;
    let reason = flags.optional("reason");

    let Some(plan) = plan_computer_delete(pool, computer_id)
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?
    else {
        return Err(format!("computer {computer_id} unknown").into());
    };

    render_computer_delete_plan(&plan);

    let active = plan.active_runner_ids();
    let unconsumed = plan.unconsumed_code_ids();
    if !active.is_empty() || !unconsumed.is_empty() {
        return Err(format!(
            "refusing to delete computer {computer_id}: {}{}{}{}",
            if active.is_empty() {
                String::new()
            } else {
                format!("active runner(s) {}", DisplayIds(&active))
            },
            if !active.is_empty() && !unconsumed.is_empty() {
                "; "
            } else {
                ""
            },
            if unconsumed.is_empty() {
                String::new()
            } else {
                format!("unconsumed enrollment code(s) {}", DisplayIds(&unconsumed))
            },
            " — revoke outstanding codes (`admin enrollment revoke`) and/or the runner \
             (`admin runner revoke`) first. Nothing was deleted."
        )
        .into());
    }
    println!("guard: PASS (no active runner, no unconsumed enrollment code)");

    if !force {
        println!("DRY-RUN: nothing deleted. Re-run with --force to execute.");
        return Ok(());
    }

    let receipt = sem_infrastructure::identity::computer_admin::delete_computer(
        pool,
        computer_id,
        &operator,
        reason.as_deref(),
    )
    .await
    .map_err(|e: ComputerDeleteError| -> Box<dyn std::error::Error> { e.to_string().into() })?;
    println!(
        "computer {} deleted: {} row(s) removed; audited as computer.deleted \
         (operator={operator}, audit_event={})",
        receipt.computer_id,
        receipt.deleted.total(),
        receipt.audit_event_id,
    );
    Ok(())
}

/// id 列表展示助手（守卫拒绝消息用）。
struct DisplayIds<'a>(&'a [Uuid]);

impl std::fmt::Display for DisplayIds<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}]",
            self.0
                .iter()
                .map(Uuid::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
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
