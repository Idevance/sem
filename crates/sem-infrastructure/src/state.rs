//! 应用装配状态：DB 连接 + D-04 签名对（平台请求验签 / SEM 响应签名）。

use std::sync::Arc;

use sqlx::PgPool;

use cognivance_sem_sdk::{
    Ed25519RequestVerifier, Ed25519ResponseSigner, PeerKeyResolver, StaticPeerKeys,
};

/// SEM 服务共享状态。
pub struct SemState {
    pub pool: PgPool,
    /// 平台请求验签器（对拍 `Ed25519RequestSigner`；密钥来自分发）。
    pub verifier: Ed25519RequestVerifier,
    /// SEM 响应签名器（客户端 `Ed25519ResponseVerifier` 的对端）。
    pub responder: Ed25519ResponseSigner,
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
        })
    }
}
