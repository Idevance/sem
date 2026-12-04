//! Identity 域密码学/随机/时钟/ID 的基础设施适配器。
//!
//! 与 SDK signing 同源算法族（Ed25519 / SHA-256 / CSPRNG）；
//! `cognivance_sem_sdk::signing` 的 D-04 HTTP 签名原语保持独立，不复用。

use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sem_application::identity_ports::{
    Clock, CodeHasher, IdGenerator, RandomSource, RunnerKeyVerifier, ServiceKeySigner,
};
use sem_domain::IdentityError;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

use super::service_key::ServiceIdentityKey;

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        Utc::now()
    }
}

pub struct OsIdGenerator;

impl IdGenerator for OsIdGenerator {
    fn new_id(&self) -> Uuid {
        Uuid::new_v4()
    }
}

/// CSPRNG（`OsRng`）：注册码 random 分量与 challenge nonce。
pub struct OsRandomSource;

impl RandomSource for OsRandomSource {
    fn random_32(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        bytes
    }
}

pub struct Sha256CodeHasher;

impl CodeHasher for Sha256CodeHasher {
    fn hash(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}

/// Runner Ed25519 公钥验签（任何格式/长度/签名问题都 fail-closed）。
#[derive(Default)]
pub struct Ed25519RunnerKeyVerifier;

impl RunnerKeyVerifier for Ed25519RunnerKeyVerifier {
    fn verify(
        &self,
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), IdentityError> {
        let key =
            VerifyingKey::from_bytes(public_key).map_err(|_| IdentityError::PublicKeyInvalid)?;
        let signature =
            Signature::from_slice(signature).map_err(|_| IdentityError::SignatureInvalid)?;
        key.verify(message, &signature)
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// SEM Service Identity Key 的签名面。私钥只在 `ServiceIdentityKey` 内部；
/// `Debug` 与错误信息都不携带密钥材料。
pub struct ServiceKeySignerAdapter {
    key: Arc<ServiceIdentityKey>,
}

impl ServiceKeySignerAdapter {
    pub fn new(key: Arc<ServiceIdentityKey>) -> Self {
        Self { key }
    }
}

impl ServiceKeySigner for ServiceKeySignerAdapter {
    fn key_id(&self) -> &str {
        self.key.key_id()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], IdentityError> {
        Ok(self.key.signing().sign(message).to_bytes())
    }
}

/// 生成 Ed25519 keypair（仅 Service Identity Key 初始化用）。
pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn verifier_accepts_real_signature_and_rejects_tamper() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let public = signing.verifying_key().to_bytes();
        let message = b"canonical transcript bytes";
        let signature = signing.sign(message).to_bytes();
        Ed25519RunnerKeyVerifier
            .verify(&public, message, &signature)
            .expect("valid signature verifies");

        let mut tampered = signature;
        tampered[0] ^= 0x01;
        assert_eq!(
            Ed25519RunnerKeyVerifier.verify(&public, message, &tampered),
            Err(IdentityError::SignatureInvalid)
        );
        // 错误公钥（未持有对应私钥的第三方）。
        assert_eq!(
            Ed25519RunnerKeyVerifier.verify(&[0xEE; 32], message, &signature),
            Err(IdentityError::SignatureInvalid)
        );
    }

    #[test]
    fn random_source_is_not_constant() {
        let a = OsRandomSource.random_32();
        let b = OsRandomSource.random_32();
        assert_ne!(a, b, "CSPRNG 两次输出不应相同");
    }

    #[test]
    fn sha256_hasher_is_deterministic() {
        let h = Sha256CodeHasher;
        assert_eq!(h.hash(b"x"), h.hash(b"x"));
        assert_ne!(h.hash(b"x"), h.hash(b"y"));
    }
}
