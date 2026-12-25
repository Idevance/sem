//! 应用装配状态：DB 连接 + D-04 签名对（平台请求验签 / SEM 响应签名）。

use std::sync::Arc;

use sqlx::PgPool;

use idevance_sem_sdk::{
    Ed25519RequestVerifier, Ed25519ResponseSigner, PeerKeyResolver, StaticPeerKeys,
};

use crate::identity::credential_vault::CredentialVault;

/// SEM 服务共享状态。
pub struct SemState {
    pub pool: PgPool,
    /// 平台请求验签器（对拍 `Ed25519RequestSigner`；密钥来自分发）。
    pub verifier: Ed25519RequestVerifier,
    /// SEM 响应签名器（客户端 `Ed25519ResponseVerifier` 的对端）。
    pub responder: Ed25519ResponseSigner,
    /// 凭据静态加密保险库（AES-256-GCM；与安装通道同一把 env 密钥）。
    /// `None` = 凭据面未启用：带 `bootstrap`/`credential` 的 execution 提交
    /// fail-closed（503，无法证明加密落库即拒绝）；无 bootstrap 的提交
    /// 不受影响（additive 兼容）。
    pub vault: Option<Arc<CredentialVault>>,
}

impl SemState {
    /// 显式密钥装配：`platform_peer_key_b64` = Platform 侧请求签名公钥；
    /// `sem_signing_key_b64` = SEM 响应签名私钥。密钥轮换后续接入
    /// `PeerKeyResolver` 动态解析。
    pub fn with_keys(
        pool: PgPool,
        platform_peer_key_b64: &str,
        sem_signing_key_b64: &str,
        sem_key_id: &str,
    ) -> Result<Self, String> {
        Self::with_keys_and_vault(
            pool,
            platform_peer_key_b64,
            sem_signing_key_b64,
            sem_key_id,
            None,
        )
    }

    /// 同 `with_keys`，附加凭据保险库（D27-10 执行路径 setup_ticket 的
    /// 凭据落库面；测试/装配代码用）。
    pub fn with_keys_and_vault(
        pool: PgPool,
        platform_peer_key_b64: &str,
        sem_signing_key_b64: &str,
        sem_key_id: &str,
        vault: Option<Arc<CredentialVault>>,
    ) -> Result<Self, String> {
        let mut peer_keys = StaticPeerKeys::new();
        peer_keys
            .insert_base64("ai-pm-key-v1", platform_peer_key_b64)
            .map_err(|e| format!("bad platform peer key: {e}"))?;
        let verifier = Ed25519RequestVerifier::new(Arc::new(peer_keys) as Arc<dyn PeerKeyResolver>);
        let responder = Ed25519ResponseSigner::new(sem_signing_key_b64, sem_key_id)
            .map_err(|e| format!("bad sem signing key: {e}"))?;
        Ok(Self {
            pool,
            verifier,
            responder,
            vault,
        })
    }
}
