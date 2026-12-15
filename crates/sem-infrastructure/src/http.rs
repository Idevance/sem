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
/// `/internal/runner/v1`（受 `SEM_RUNNER_CHANNEL_MODE` 门禁）。
pub async fn serve(
    bind_addr: SocketAddr,
    state: std::sync::Arc<SemState>,
    runner_state: std::sync::Arc<RunnerChannelState>,
) -> Result<(), std::io::Error> {
    let allocator_worker = if runner_state.mode != ChannelMode::Disabled {\n        Some(allocator::spawn_allocator_worker(\n            runner_state.pool.clone(),\n            runner_state.dispatch,\n        ))\n    } else {\n        None\n    };\n    let app = Router::new()
        .route("/health/live", get(live))
        .merge(execution_api::router(state))
        .merge(identity::router(runner_state));
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(%bind_addr, "SEM server listening");
    let result = axum::serve(listener, app).await;\n    if let Some(worker) = allocator_worker {\n        worker.abort();\n    }\n    result
}
