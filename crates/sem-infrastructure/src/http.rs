use std::net::SocketAddr;

use axum::{routing::get, Json, Router};
use serde::Serialize;
use tokio::net::TcpListener;

use crate::allocator;
use crate::execution_api;
use crate::identity::{self, ChannelMode, RunnerChannelState};
use crate::state::SemState;

#[derive(Serialize)]
struct Liveness {
    status: &'static str,
}

async fn live() -> Json<Liveness> {
    Json(Liveness { status: "alive" })
}

/// Starts the SEM HTTP process: liveness + the signed Platform↔SEM execution
/// channel under `/internal/sem/v1` + the Runner identity channel under
/// `/internal/runner/v1`（受 `SEM_RUNNER_CHANNEL_MODE` 门禁）+ 浏览器运维面
/// `/ops/sem/v1`（`Some(router)` 时挂载，认证见 ops::auth）。
pub async fn serve(
    bind_addr: SocketAddr,
    state: std::sync::Arc<SemState>,
    runner_state: std::sync::Arc<RunnerChannelState>,
    ops_router: Option<Router>,
) -> Result<(), std::io::Error> {
    let mut app = Router::new()
        .route("/health/live", get(live))
        .merge(execution_api::router(state))
        .merge(identity::router(runner_state.clone()));
    if let Some(ops) = ops_router {
        app = app.merge(ops);
    }
    let listener = TcpListener::bind(bind_addr).await?;
    let allocator_worker = if runner_state.mode != ChannelMode::Disabled {
        Some(allocator::spawn_allocator_worker(
            runner_state.pool.clone(),
            runner_state.dispatch,
        ))
    } else {
        None
    };
    tracing::info!(%bind_addr, "SEM server listening");
    let result = axum::serve(listener, app).await;
    if let Some(worker) = allocator_worker {
        worker.abort();
    }
    result
}
