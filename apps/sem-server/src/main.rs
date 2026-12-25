//! sem-server：`serve`（默认，HTTP 服务）与 `admin`（本地受信操作员 CLI）。

mod cli;

use std::{env, net::SocketAddr, sync::Arc};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => serve().await,
        Some("admin") => cli::run_admin(&args[1..]).await,
        Some(other) => Err(format!(
            "unknown subcommand {other:?}; expected: serve (default) | admin <subcommand>"
        )
        .into()),
    }
}

/// 解析布尔型安全开关：未设置 → 默认值；只接受 `true` / `false`（ASCII 不分
/// 大小写）。其他取值一律报错——安全开关不做"宽松回退到默认值"。
fn parse_bool_env(name: &str, default: bool) -> Result<bool, String> {
    match env::var(name) {
        Err(_) => Ok(default),
        Ok(raw) if raw.trim().eq_ignore_ascii_case("true") => Ok(true),
        Ok(raw) if raw.trim().eq_ignore_ascii_case("false") => Ok(false),
        Ok(raw) => Err(format!("{name} must be true or false (got {raw:?})")),
    }
}

/// 运行时角色策略：`any`（默认，不校验连接角色）/ `restricted`（启动时用迁移
/// 0005 的库内断言校验连接角色）。只接受小写原值。
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum RuntimeRolePolicy {
    Any,
    Restricted,
}

fn resolve_runtime_role_policy(raw: Option<String>) -> Result<RuntimeRolePolicy, String> {
    match raw.as_deref() {
        None => Ok(RuntimeRolePolicy::Any),
        Some("any") => Ok(RuntimeRolePolicy::Any),
        Some("restricted") => Ok(RuntimeRolePolicy::Restricted),
        Some(other) => Err(format!(
            "SEM_RUNTIME_ROLE_POLICY must be \"any\" or \"restricted\" (got {other:?})"
        )),
    }
}

/// 策略与迁移开关的组合检查：restricted 与自动迁移互斥——执行迁移需要表属主
/// / DDL 特权，而运行时边界恰恰禁止这些特权；同一连接角色只能取其一。
fn check_policy_migrate_conflict(
    policy: RuntimeRolePolicy,
    migrate_on_start: bool,
) -> Result<(), String> {
    if policy == RuntimeRolePolicy::Restricted && migrate_on_start {
        return Err(
            "SEM_RUNTIME_ROLE_POLICY=restricted conflicts with SEM_MIGRATE_ON_START=true: \
             a connection role that runs migrations must hold owner privileges that the \
             V1 runtime boundary forbids. Apply migrations separately as the migration \
             owner, then start with SEM_MIGRATE_ON_START=false and DATABASE_URL pointing \
             at the dedicated runtime role (sem_app)."
                .to_owned(),
        );
    }
    Ok(())
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind_addr: SocketAddr = env::var("SEM_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8080".to_owned())
        .parse()?;

    // 启动策略开关在连接数据库之前解析：配置错误立即失败，不碰外部资源。
    let migrate_on_start = parse_bool_env("SEM_MIGRATE_ON_START", true)?;
    let runtime_role_policy =
        resolve_runtime_role_policy(env::var("SEM_RUNTIME_ROLE_POLICY").ok())?;
    check_policy_migrate_conflict(runtime_role_policy, migrate_on_start)?;

    // SEM 私有持久化（不连 Platform PostgreSQL）。
    let database_url = env::var("SEM_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:15432/sem".to_owned());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;
    if migrate_on_start {
        sqlx::migrate!("../../migrations").run(&pool).await?;
    } else {
        // 只读校验：库必须与该二进制的迁移源完全一致（版本 + 校验和），
        // 否则拒绝启动。迁移由部署侧以 Migration Owner 身份单独执行。
        sem_infrastructure::schema::verify_applied_migrations(&pool).await?;
    }
    if runtime_role_policy == RuntimeRolePolicy::Restricted {
        // 迁移 0005 的库内断言：连接角色必须满足 V1 运行时边界
        //（无危险属性/成员关系/属主对象/超额授权，保护触发器 ALWAYS 生效）。
        let current_role: String = sqlx::query_scalar("SELECT current_user")
            .fetch_one(&pool)
            .await?;
        sem_infrastructure::schema::verify_runtime_role_boundary(&pool, &current_role).await?;
        tracing::info!(role = %current_role, "runtime role boundary verified");
    }

    // D-04 签名对：平台公钥（验请求）+ SEM 私钥（签响应）。缺一 fail-closed。
    // 这两把 env 密钥只服务 Platform↔SEM HTTP 通道，与 Runner 信任域无关。
    let platform_peer_key_b64 = env::var("SEM_PLATFORM_PEER_KEY_B64")
        .map_err(|_| "SEM_PLATFORM_PEER_KEY_B64 is required (fail-closed)")?;
    let sem_signing_key_b64 = env::var("SEM_SIGNING_KEY_B64")
        .map_err(|_| "SEM_SIGNING_KEY_B64 is required (fail-closed)")?;
    let sem_key_id = env::var("SEM_SIGNING_KEY_ID").unwrap_or_else(|_| "sem-key-v1".to_owned());
    // 凭据保险库（O-3 / D27-10）：与安装通道同一把 `SEM_INSTALL_CREDENTIAL_KEY`。
    // 未配置 = 执行路径 bootstrap 提交面 fail-closed（503），无 bootstrap 的
    // 提交不受影响；配置了但形态非法 = 启动即失败（与安装通道装配同纪律）。
    let platform_vault =
        sem_infrastructure::identity::credential_vault::CredentialVault::from_env()
            .map_err(|e| format!("install credential key misconfigured: {e}"))?
            .map(Arc::new);
    let state = sem_infrastructure::state::SemState::with_keys_and_vault(
        pool.clone(),
        &platform_peer_key_b64,
        &sem_signing_key_b64,
        &sem_key_id,
        platform_vault,
    )
    .map_err(|e| format!("signature material rejected: {e}"))?;

    // SEM Service Identity Key（Runner 信任域）。
    // - 默认（首次部署）：文件不存在时生成并持久化，之后同一身份；
    // - `SEM_SERVICE_KEY_MUST_EXIST=true`（重新部署 / 生产）：文件不存在即
    //   fail-closed——路径配错、卷没挂上、文件被删都不会静默换一个新身份；
    // - 已存在的文件损坏 / 权限错误：两种模式下都 fail-closed，绝不重写。
    let must_exist = parse_bool_env("SEM_SERVICE_KEY_MUST_EXIST", false)?;
    let service_key_path = cli::service_key_path_from_env();
    let service_key = if must_exist {
        sem_infrastructure::identity::ServiceIdentityKey::load(std::path::Path::new(
            &service_key_path,
        ))
    } else {
        sem_infrastructure::identity::ServiceIdentityKey::load_or_create(std::path::Path::new(
            &service_key_path,
        ))
    }
    .map_err(|e| format!("service identity key rejected (fail-closed): {e}"))?;
    tracing::info!(
        key_id = service_key.key_id(),
        path = %service_key_path,
        must_exist,
        public_key_sha256 = %service_key.public_key_sha256(),
        "SEM service identity key ready"
    );
    if !must_exist {
        tracing::warn!(
            "SEM_SERVICE_KEY_MUST_EXIST is not enabled: a missing key file would silently \
             create a NEW SEM identity that every pinned Runner rejects. Set \
             SEM_SERVICE_KEY_MUST_EXIST=true for any redeployment or production start."
        );
    }

    // Runner 通道传输门禁：默认 disabled（fail-closed）。
    let mode: sem_infrastructure::identity::ChannelMode = env::var("SEM_RUNNER_CHANNEL_MODE")
        .unwrap_or_else(|_| "disabled".to_owned())
        .parse()
        .map_err(|e: String| e)?;
    if mode == sem_infrastructure::identity::ChannelMode::InternalHttp {
        tracing::warn!(
            "SEM_RUNNER_CHANNEL_MODE=internal-http: enrollment codes and proofs travel as \
             plaintext on this listener. NEVER use this mode in production; front the runner \
             channel with TLS termination and start with mode=https."
        );
    }

    let trusted_ingress_token =
        resolve_trusted_ingress_token(mode, env::var("SEM_RUNNER_TRUSTED_INGRESS_TOKEN").ok())?;

    // Runner 通道 canonical authority：transcript 的 authority 只来自这里，
    // 请求 Host 必须逐字节相同（见 sem_protocol::authority）。
    let authority = resolve_public_authority(mode, env::var("SEM_RUNNER_PUBLIC_AUTHORITY").ok())?;
    if let Some(authority) = &authority {
        tracing::info!(
            authority = %authority,
            "runner channel canonical authority configured (Host must be byte-identical)"
        );
    }

    let ports = Arc::new(sem_application::identity_ports::IdentityPorts {
        clock: Arc::new(sem_infrastructure::identity::crypto::SystemClock),
        ids: Arc::new(sem_infrastructure::identity::crypto::OsIdGenerator),
        random: Arc::new(sem_infrastructure::identity::crypto::OsRandomSource),
        hasher: Arc::new(sem_infrastructure::identity::crypto::Sha256CodeHasher),
        verifier: Arc::new(sem_infrastructure::identity::crypto::Ed25519RunnerKeyVerifier),
        signer: Arc::new(
            sem_infrastructure::identity::crypto::ServiceKeySignerAdapter::new(service_key),
        ),
    });
    // 数据通道派发资格谓词参数（§12；45s/120s/120s 为 §14.2 待 owner 确认的
    // 建议默认值）。非法配置一律拒绝启动。
    let dispatch = sem_infrastructure::identity::DataDispatchPolicy::from_env()
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    // 浏览器运维面（IVP-SEM-OPS-001）：SEM_OPS_JWKS_URL 未设置时不挂载。
    let ops_router = sem_infrastructure::ops::ops_state_from_env(pool.clone(), ports.clone())
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?
        .map(|ops_state| Arc::new(ops_state).router());
    // 安装命令通道（IVP-SEM-RUNNER-INSTALL-001）：凭据保险库
    // （SEM_INSTALL_CREDENTIAL_KEY，O-3）+ stale 超时窗（SEM_INSTALL_RESULT_TIMEOUT）。
    let install = sem_infrastructure::identity::InstallChannelConfig::from_env();
    let runner_state = sem_infrastructure::identity::RunnerChannelState {
        mode,
        trusted_ingress_token,
        authority,
        ports,
        pool,
        dispatch,
        install,
    };

    sem_infrastructure::http::serve(
        bind_addr,
        Arc::new(state),
        Arc::new(runner_state),
        ops_router,
    )
    .await?;
    Ok(())
}

/// Runner 通道启用时必须配置 canonical authority，且配置值必须已经是
/// canonical form（服务端不做归一化）。`disabled` 模式下可省略，但只要
/// 提供了就必须合法——避免启用时才暴露配置错误。
fn resolve_public_authority(
    mode: sem_infrastructure::identity::ChannelMode,
    value: Option<String>,
) -> Result<Option<sem_infrastructure::identity::CanonicalAuthority>, String> {
    use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode};
    let Some(raw) = value else {
        return if mode == ChannelMode::Disabled {
            Ok(None)
        } else {
            Err(
                "SEM_RUNNER_PUBLIC_AUTHORITY is required when SEM_RUNNER_CHANNEL_MODE is not \
                 disabled (the canonical public host[:port] bound into signed transcripts)"
                    .to_owned(),
            )
        };
    };
    let parsed = CanonicalAuthority::parse(&raw)
        .map_err(|err| format!("SEM_RUNNER_PUBLIC_AUTHORITY rejected (fail-closed): {err}"))?;
    Ok(Some(parsed))
}

/// HTTPS 模式下解析并校验可信 ingress 令牌：必须存在且 ≥32 字节；
/// 其他模式（disabled/internal-http）不读取该令牌。
fn resolve_trusted_ingress_token(
    mode: sem_infrastructure::identity::ChannelMode,
    value: Option<String>,
) -> Result<Option<String>, String> {
    use sem_infrastructure::identity::ChannelMode;
    if mode != ChannelMode::Https {
        return Ok(None);
    }
    let Some(token) = value else {
        return Err(
            "SEM_RUNNER_TRUSTED_INGRESS_TOKEN is required when SEM_RUNNER_CHANNEL_MODE=https"
                .to_owned(),
        );
    };
    if token.len() < 32 {
        return Err("SEM_RUNNER_TRUSTED_INGRESS_TOKEN must contain at least 32 bytes".to_owned());
    }
    Ok(Some(token))
}

#[cfg(test)]
mod tests {
    use super::{resolve_public_authority, resolve_trusted_ingress_token};
    use sem_infrastructure::identity::{CanonicalAuthority, ChannelMode};

    #[test]
    fn https_requires_token() {
        let err = resolve_trusted_ingress_token(ChannelMode::Https, None).unwrap_err();
        assert!(err.contains("required"), "{err}");
    }

    // 环境变量读取：串行测试，避免与其他修改环境的用例互相干扰。
    fn with_env_lock<R>(body: impl FnOnce() -> R) -> R {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        body()
    }

    #[test]
    fn bool_env_switch_is_strict() {
        with_env_lock(|| {
            let name = "SEM_TEST_BOOL_SWITCH_FOR_PARSE_BOOL_ENV";
            std::env::remove_var(name);
            assert_eq!(super::parse_bool_env(name, true), Ok(true));
            for (raw, expected) in [
                ("true", true),
                ("TRUE", true),
                (" true ", true),
                ("false", false),
                ("False", false),
            ] {
                std::env::set_var(name, raw);
                assert_eq!(
                    super::parse_bool_env(name, !expected),
                    Ok(expected),
                    "{raw:?}"
                );
            }
            for bad in ["", "yes", "1", "on", "enabled"] {
                std::env::set_var(name, bad);
                assert!(
                    super::parse_bool_env(name, false).is_err(),
                    "{bad:?} 必须被拒绝"
                );
            }
            std::env::remove_var(name);
        });
    }

    #[test]
    fn https_rejects_short_token() {
        let short = "x".repeat(31);
        let err = resolve_trusted_ingress_token(ChannelMode::Https, Some(short)).unwrap_err();
        assert!(err.contains("at least 32 bytes"), "{err}");
    }

    #[test]
    fn https_accepts_32_byte_token() {
        let token = "x".repeat(32);
        let resolved = resolve_trusted_ingress_token(ChannelMode::Https, Some(token.clone()))
            .expect("32 字节令牌必须通过");
        assert_eq!(resolved.as_deref(), Some(token.as_str()));
    }

    #[test]
    fn non_https_modes_do_not_require_token() {
        for mode in [ChannelMode::Disabled, ChannelMode::InternalHttp] {
            let resolved = resolve_trusted_ingress_token(mode, None).expect("非 https 不读取令牌");
            assert_eq!(resolved, None);
        }
    }

    #[test]
    fn enabled_channel_requires_canonical_authority() {
        for mode in [ChannelMode::InternalHttp, ChannelMode::Https] {
            let err = resolve_public_authority(mode, None).unwrap_err();
            assert!(err.contains("SEM_RUNNER_PUBLIC_AUTHORITY"), "{err}");
            assert!(err.contains("required"), "{err}");
        }
    }

    #[test]
    fn disabled_channel_tolerates_missing_authority() {
        assert_eq!(
            resolve_public_authority(ChannelMode::Disabled, None).unwrap(),
            None
        );
    }

    #[test]
    fn non_canonical_authority_is_rejected_at_startup_even_when_disabled() {
        fn expect_rejected(mode: ChannelMode, value: &str) -> String {
            match resolve_public_authority(mode, Some(value.to_string())) {
                Ok(unexpected) => panic!(
                    "{value:?} must be rejected, got {:?}",
                    unexpected.map(|authority| authority.as_str().to_string())
                ),
                Err(err) => err,
            }
        }
        for mode in [
            ChannelMode::Disabled,
            ChannelMode::InternalHttp,
            ChannelMode::Https,
        ] {
            for bad in [
                "SEM.Example.NET",
                "sem.example.net:443",
                "https://sem.example.net",
                "sem.example.net.",
                "",
            ] {
                let err = expect_rejected(mode, bad);
                assert!(err.contains("fail-closed"), "{bad:?}: {err}");
            }
        }
    }

    #[test]
    fn canonical_authority_is_accepted_without_rewriting() {
        for mode in [
            ChannelMode::Disabled,
            ChannelMode::InternalHttp,
            ChannelMode::Https,
        ] {
            let resolved =
                resolve_public_authority(mode, Some("sem.example.net:8443".to_string())).unwrap();
            assert_eq!(
                resolved.as_ref().map(CanonicalAuthority::as_str),
                Some("sem.example.net:8443")
            );
        }
    }

    #[test]
    fn runtime_role_policy_accepts_only_canonical_values() {
        assert_eq!(
            super::resolve_runtime_role_policy(None),
            Ok(super::RuntimeRolePolicy::Any)
        );
        assert_eq!(
            super::resolve_runtime_role_policy(Some("any".into())),
            Ok(super::RuntimeRolePolicy::Any)
        );
        assert_eq!(
            super::resolve_runtime_role_policy(Some("restricted".into())),
            Ok(super::RuntimeRolePolicy::Restricted)
        );
        for bad in ["ANY", "Restricted", "", "strict", "none"] {
            let err = super::resolve_runtime_role_policy(Some(bad.into())).unwrap_err();
            assert!(err.contains("must be"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn restricted_policy_conflicts_with_migrate_on_start() {
        assert!(
            super::check_policy_migrate_conflict(super::RuntimeRolePolicy::Restricted, true)
                .is_err(),
            "restricted + 自动迁移必须被拒绝（迁移特权与运行时边界互斥）"
        );
        super::check_policy_migrate_conflict(super::RuntimeRolePolicy::Restricted, false)
            .expect("restricted + 独立迁移是合法组合");
        super::check_policy_migrate_conflict(super::RuntimeRolePolicy::Any, true)
            .expect("any + 自动迁移是合法组合");
        super::check_policy_migrate_conflict(super::RuntimeRolePolicy::Any, false)
            .expect("any + 独立迁移是合法组合");
    }
}
