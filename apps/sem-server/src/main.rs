use std::{env, net::SocketAddr};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind_addr: SocketAddr = env::var("SEM_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8080".to_owned())
        .parse()?;

    // SEM 私有持久化（不连 Platform PostgreSQL）。
    let database_url = env::var("SEM_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:15432/sem".to_owned());
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;

    // D-04 签名对：平台公钥（验请求）+ SEM 私钥（签响应）。缺一 fail-closed。
    let platform_peer_key_b64 = env::var("SEM_PLATFORM_PEER_KEY_B64")
        .map_err(|_| "SEM_PLATFORM_PEER_KEY_B64 is required (fail-closed)")?;
    let sem_signing_key_b64 = env::var("SEM_SIGNING_KEY_B64")
        .map_err(|_| "SEM_SIGNING_KEY_B64 is required (fail-closed)")?;
    let sem_key_id =
        env::var("SEM_SIGNING_KEY_ID").unwrap_or_else(|_| "sem-key-v1".to_owned());
    let state = sem_infrastructure::state::SemState::with_keys(
        pool,
        &platform_peer_key_b64,
        &sem_signing_key_b64,
        &sem_key_id,
    )
    .map_err(|e| format!("signature material rejected: {e}"))?;

    sem_infrastructure::http::serve(bind_addr, std::sync::Arc::new(state)).await?;
    Ok(())
}
