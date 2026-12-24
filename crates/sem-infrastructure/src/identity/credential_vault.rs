//! 安装命令凭据静态加密（O-3 实现级定案，IVP-SEM-RUNNER-INSTALL-001 §6）。
//!
//! **O-3 选型定案（实现级）**：SEM 以 **AES-256-GCM** 静态加密存储
//! `credential.value`；密钥来自部署配置 env `SEM_INSTALL_CREDENTIAL_KEY`
//! （base64，32 字节）。选型理由（呈 Owner 备案）：
//! - 威胁模型收口「静态落库」单点：数据库备份/快照/SQL 注入读面拿不到明文；
//! - 不引入外部 KMS 依赖（部署形态仍是无外部服务的单二进制 + PostgreSQL）；
//! - 密钥管理（生成/轮换/托管）仍归平台 IAM 侧运维纪律，O-3 的平台级
//!   轮换流程随 ops 0.4.0 一起另行提案——本实现只锁定「密文落库 + env 密钥
//!   fail-closed」这一最小实现面。
//!
//! fail-closed 纪律：
//! - 未配置密钥 → 铸造（含凭据的命令）失败，poll 遇到无法解密的存量命令
//!   **不迁移状态**（保持 queued）、返回空闲——不确定绝不自动转事实；
//! - blob 形态：12 字节随机 GCM nonce ‖ ciphertext‖tag，单列存储；
//! - 每次加密独立随机 nonce（GCM nonce 重用即破密，绝不复用）。
//!
//! TB-013：本模块只在「密文 ↔ 命令 offer payload / redaction 比对」两个点
//! 经手明文；任何日志/审计/错误消息只允许 key_id + fingerprint + 长度。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};

/// 环境变量名：32 字节 base64 密钥。
pub const CREDENTIAL_KEY_ENV: &str = "SEM_INSTALL_CREDENTIAL_KEY";
const GCM_NONCE_BYTES: usize = 12;

#[derive(Debug)]
pub enum VaultError {
    /// env 未配置（铸造含凭据命令时 fail-closed）。
    KeyMissing,
    /// env 配置了但不是合法的 32 字节 base64（启动即失败，fail-closed）。
    KeyMalformed,
    /// 密文形态非法/认证失败（不区分「被篡改」与「密钥不符」——错误消息
    /// 不含任何 payload 内容）。
    DecryptFailed,
    Crypto,
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::KeyMissing => write!(f, "credential encryption key is not configured"),
            VaultError::KeyMalformed => write!(f, "credential encryption key is malformed"),
            VaultError::DecryptFailed => write!(f, "credential decryption failed"),
            VaultError::Crypto => write!(f, "credential encryption failed"),
        }
    }
}

/// 凭据静态加密保险库（AES-256-GCM）。
pub struct CredentialVault {
    cipher: Aes256Gcm,
}

impl CredentialVault {
    /// 从 env 装配；未配置返回 `Ok(None)`（部署可选择不启用凭据面——
    /// 此时含凭据的安装命令铸造与投递全部 fail-closed）。
    pub fn from_env() -> Result<Option<Self>, VaultError> {
        match std::env::var(CREDENTIAL_KEY_ENV) {
            Err(_) => Ok(None),
            Ok(raw) => Self::from_base64(raw.trim().to_string()).map(Some),
        }
    }

    /// 显式装配（测试/装配代码用）。
    pub fn from_base64(raw: String) -> Result<Self, VaultError> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw.as_bytes())
            .map_err(|_| VaultError::KeyMalformed)?;
        Self::from_key_bytes(&bytes)
    }

    pub fn from_key_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != 32 {
            return Err(VaultError::KeyMalformed);
        }
        let cipher = Aes256Gcm::new_from_slice(bytes).map_err(|_| VaultError::KeyMalformed)?;
        Ok(Self { cipher })
    }

    /// 加密：返回 `nonce(12B) ‖ ciphertext‖tag`。明文仅经手一次。
    pub fn encrypt(&self, plaintext: &str) -> Result<Vec<u8>, VaultError> {
        let mut nonce_bytes = [0u8; GCM_NONCE_BYTES];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: b"sem-install-credential-v1",
                },
            )
            .map_err(|_| VaultError::Crypto)?;
        let mut blob = Vec::with_capacity(GCM_NONCE_BYTES + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }

    /// 解密（仅 poll 装载 offer 与 redaction 比对两个调用点允许）。
    pub fn decrypt(&self, blob: &[u8]) -> Result<String, VaultError> {
        if blob.len() <= GCM_NONCE_BYTES {
            return Err(VaultError::DecryptFailed);
        }
        let (nonce_bytes, ciphertext) = blob.split_at(GCM_NONCE_BYTES);
        let plaintext = self
            .cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: b"sem-install-credential-v1",
                },
            )
            .map_err(|_| VaultError::DecryptFailed)?;
        String::from_utf8(plaintext).map_err(|_| VaultError::DecryptFailed)
    }
}

/// 凭据指纹：sha256 前 16 位小写十六进制（协议 §5.1；审计/日志/ops 读面
/// 只出现指纹与 key_id，永不出现值）。
pub fn credential_fingerprint(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    let hex: String = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("");
    hex[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> CredentialVault {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        CredentialVault::from_key_bytes(&key).unwrap()
    }

    #[test]
    fn roundtrip_preserves_value() {
        let v = vault();
        let blob = v.encrypt("cpk_secret_value").unwrap();
        assert_eq!(v.decrypt(&blob).unwrap(), "cpk_secret_value");
    }

    #[test]
    fn blob_has_fresh_nonce_per_call() {
        let v = vault();
        let a = v.encrypt("same").unwrap();
        let b = v.encrypt("same").unwrap();
        assert_ne!(a[..GCM_NONCE_BYTES], b[..GCM_NONCE_BYTES]);
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_key_and_tamper_fail_closed() {
        let v = vault();
        let blob = v.encrypt("cpk_secret_value").unwrap();
        let other = vault();
        assert!(matches!(
            other.decrypt(&blob),
            Err(VaultError::DecryptFailed)
        ));
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(
            v.decrypt(&tampered),
            Err(VaultError::DecryptFailed)
        ));
        assert!(matches!(
            v.decrypt(&blob[..blob.len() - 4]),
            Err(VaultError::DecryptFailed)
        ));
    }

    #[test]
    fn key_length_is_enforced() {
        assert!(matches!(
            CredentialVault::from_key_bytes(&[0u8; 31]),
            Err(VaultError::KeyMalformed)
        ));
        assert!(CredentialVault::from_key_bytes(&[0u8; 32]).is_ok());
    }

    #[test]
    fn fingerprint_is_stable_16_hex() {
        let fp = credential_fingerprint("cpk_secret_value");
        assert_eq!(fp.len(), 16);
        assert!(fp
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(fp, credential_fingerprint("cpk_secret_value"));
        assert_ne!(fp, credential_fingerprint("cpk_other_value"));
    }
}
