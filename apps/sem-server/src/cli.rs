//! sem-server 子命令：`serve`（默认）与 `admin`（SEM 主机本地受信操作员）。
//!
//! 安全纪律：
//! - 注册码只在 `create-enrollment` 的 stdout 输出一次，带一次性展示警告；
//!   永不进 tracing/日志/错误信息；
//! - admin 命令不做远程认证——同机执行即受信操作员，操作者身份以
//!   `--operator` 显式记录进审计；
//! - 丢钥恢复走本 CLI，不提供任何匿名 HTTP 恢复端点。

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sem_application::identity::{
    issue_enrollment, recover_key, revoke_enrollment, IssueEnrollmentCommand, RecoverKeyCommand,
    RevokeEnrollmentCommand,
};
use sem_application::identity_ports::{IdentityPorts, RunnerKeyVerifier, ServiceKeySigner};
use sem_domain::IdentityError;
use sqlx::PgPool;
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

pub async fn run_admin(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let Some(command) = args.first() else {
        return Err("admin requires a subcommand (computer|enrollment|runner|identity)".into());
    };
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
        (other, _) => Err(format!(
            "unknown admin subcommand {other:?}; expected: computer create-enrollment | \
             computer list | enrollment revoke | runner recover-key | identity audit"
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
