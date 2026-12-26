//! PLATFORM-001 §3.3/§8 wire 词表契约（DEV-TASK-162）。
//!
//! 两个锚点：
//! 1. wire 词表稳定快照——`InfrastructureState` 全部变体的 serde
//!    snake_case 串；扩列 = additive 增量修订（ai-pm 快照读回按字符串
//!    透传，未知值不会破坏解析）。
//! 2. 与 ai-pm `classify_sem_state` 消费谓词的联合语义——ai-pm 以
//!    trim + lowercase + 去下划线归一后匹配（ai-pm
//!    `crates/pm-application/src/run_dispatch/sem_dispatch.rs`）。本测试
//!    固定 SEM v1 实际写入状态 → ai-pm 同步动作的映射；SEM 词表或拼写
//!    改动若破坏映射，在此先红。此处的谓词是 test-only 契约镜像，不构成
//!    ai-pm 行为的第二权威。

use idevance_sem_protocol::InfrastructureState;

fn wire(state: InfrastructureState) -> String {
    let value = serde_json::to_value(state).expect("enum serializes");
    value
        .as_str()
        .expect("unit variant serializes to a string")
        .to_owned()
}

#[test]
fn wire_snake_case_vocabulary_is_stable() {
    let all = [
        (InfrastructureState::Accepted, "accepted"),
        (InfrastructureState::Queued, "queued"),
        (InfrastructureState::Reserved, "reserved"),
        (InfrastructureState::Bound, "bound"),
        (InfrastructureState::Delivering, "delivering"),
        (InfrastructureState::DeliveryReceived, "delivery_received"),
        (InfrastructureState::Starting, "starting"),
        (InfrastructureState::Running, "running"),
        (InfrastructureState::Exited, "exited"),
        (InfrastructureState::ReleaseRequested, "release_requested"),
        (InfrastructureState::Stopping, "stopping"),
        (InfrastructureState::Released, "released"),
        (InfrastructureState::ReleasedUnbound, "released_unbound"),
        (InfrastructureState::DeliveryFailed, "delivery_failed"),
        (InfrastructureState::StartFailed, "start_failed"),
        (
            InfrastructureState::InfrastructureUncertain,
            "infrastructure_uncertain",
        ),
        (InfrastructureState::CleanupFailed, "cleanup_failed"),
    ];
    for (state, expected) in all {
        assert_eq!(wire(state), expected, "wire spelling drifted");
    }
}

#[test]
fn sem_written_states_normalize_to_ai_pm_sync_actions() {
    // ai-pm classify_sem_state 归一规则：trim + to_ascii_lowercase + 去 '_'。
    fn classify(raw: &str) -> &'static str {
        let normalized = raw.trim().to_ascii_lowercase().replace('_', "");
        match normalized.as_str() {
            "bound" | "delivering" | "deliveryreceived" | "starting" => "MarkClaimed",
            "running" => "MarkRunning",
            "deliveryfailed" => "MarkFailed(sem_delivery_failed)",
            "startfailed" => "MarkFailed(sem_start_failed)",
            "released" | "releasedunbound" => "MarkFailed(sem_released_externally)",
            _ => "NoOp",
        }
    }

    // SEM v1 写入的全集 → ai-pm 期望动作（消费面零改动的联合语义锚定）：
    // - exited 不映射失败：成功/失败由 ai-pm 账面 own（submit_result 是唯一
    //   完成事实）；run 保持 running 等 submit_result，release 扫描仍由
    //   ai-pm 终态驱动——NoOp 即正确。
    // - accepted/release_requested 不产生动作（存量/遗留词）。
    for (state, action) in [
        (InfrastructureState::Accepted, "NoOp"),
        (InfrastructureState::Bound, "MarkClaimed"),
        (InfrastructureState::Starting, "MarkClaimed"),
        (InfrastructureState::Running, "MarkRunning"),
        (InfrastructureState::Exited, "NoOp"),
        (
            InfrastructureState::Released,
            "MarkFailed(sem_released_externally)",
        ),
        (
            InfrastructureState::ReleasedUnbound,
            "MarkFailed(sem_released_externally)",
        ),
        (InfrastructureState::ReleaseRequested, "NoOp"),
    ] {
        let raw = wire(state);
        assert_eq!(classify(&raw), action, "wire state {raw}");
    }
}
