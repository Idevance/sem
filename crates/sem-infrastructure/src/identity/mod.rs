//! Identity 基础设施：PostgreSQL `IdentityTx`、crypto 适配、Service
//! Identity Key 文件存储、Runner HTTP 通道。

pub mod computer_admin;
pub mod credential_vault;
pub mod crypto;
pub mod data_api;
pub mod install_api;
pub mod runner_api;
pub mod service_key;
pub mod store;

pub use credential_vault::{CredentialVault, VaultError};
pub use install_api::{InstallChannelConfig, InstallMintError, MintInstallSpec};
pub use runner_api::{
    router, ChannelMode, DataDispatchPolicy, RunnerChannelState, VerifiedAuthority,
    RUNNER_API_PREFIX,
};
pub use sem_protocol::{AuthorityError, CanonicalAuthority};
pub use service_key::{ServiceIdentityKey, ServiceKeyError};
