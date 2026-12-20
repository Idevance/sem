//! Application orchestration and ports.
//!
//! Adapters are intentionally not implemented until the protocol and SEM
//! persistence schema are reviewed. Platform authority is accessed only
//! through an HTTP port; this crate must never depend on sqlx or Platform
//! persistence crates.
//!
//! `identity` / `identity_ports`：Computer 身份、一次性注册码、Runner
//! proof-of-possession、密钥轮换、Runner 撤销与重新注册的 use cases 与 ports（事务边界
//! 由 adapter 持有）。

pub mod identity;
pub mod identity_ports;
pub mod ports;
