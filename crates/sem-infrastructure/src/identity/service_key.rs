//! SEM Service Identity Key：首次启动自动生成、文件持久化、fail-closed。
//!
//! 写入协议（crash consistency + 并发首次启动）：
//! 1. 同目录写唯一临时文件（`create_new`）+ 完整内容 + `sync_all`；
//! 2. `hard_link(temp → final)`：目标已存在则失败——并发第二个实例输家
//!    删除自己的临时文件后**加载既有文件**（两实例同身份）；
//! 3. 删除临时文件。
//!
//! 已存在的密钥文件损坏/权限错误 → fail-closed，绝不静默再生成。
//! 平台限制：目录 fsync 无可移植 API（掉电级 durability 不承诺）；
//! Windows ACL 继承用户 profile（Unix 显式 0600）。

use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Runner 信任域使用的 SEM 服务身份密钥。与 D-04 `SEM_SIGNING_KEY_B64`
/// 响应签名密钥**互不复用**（独立配置源：文件 vs env）。
pub struct ServiceIdentityKey {
    key_id: String,
    signing: ed25519_dalek::SigningKey,
    public_key: [u8; 32],
    created_at: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ServiceKeyError {
    #[error("service identity key path {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("service identity key file {path} is corrupt: {detail}")]
    Corrupt { path: PathBuf, detail: String },
    #[error("service identity key file {path} key pair mismatch (fail-closed; restore from backup, never regenerate)")]
    KeyMismatch { path: PathBuf },
    #[error(
        "service identity key file {path} does not exist and generating a replacement is disabled: \
         restore the original key file from backup. A new key would be a NEW SEM identity that \
         every pinned Runner must reject"
    )]
    Missing { path: PathBuf },
    #[error(
        "refusing to generate a service identity key at {path}: the file already exists. \
         Generation never overwrites an existing identity; choose a new path"
    )]
    Exists { path: PathBuf },
}

#[derive(Serialize, Deserialize)]
struct ServiceKeyFile {
    version: u32,
    key_id: String,
    created_at: String,
    /// base64（std padded）32 字节 Ed25519 seed。仅存在于密钥文件，永不进日志。
    private_key: String,
    /// base64（std padded）32 字节公钥。
    public_key: String,
}

impl fmt::Debug for ServiceIdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 私钥材料永不进 Debug。
        f.debug_struct("ServiceIdentityKey")
            .field("key_id", &self.key_id)
            .field("public_key_sha256_prefix", &sha256_prefix(&self.public_key))
            .finish_non_exhaustive()
    }
}

fn sha256_prefix(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn base64_decode(value: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(value).ok()
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

impl ServiceIdentityKey {
    /// 首次启动生成 / 后续启动加载（fail-closed）。
    pub fn load_or_create(path: &Path) -> Result<Arc<Self>, ServiceKeyError> {
        if path.exists() {
            Self::load(path)
        } else {
            Self::create(path)
        }
    }

    /// 加载并校验配对；任何损坏都 fail-closed（调用方终止启动）。
    /// 文件不存在时**绝不**生成：返回 [`ServiceKeyError::Missing`]。
    pub fn load(path: &Path) -> Result<Arc<Self>, ServiceKeyError> {
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(ServiceKeyError::Missing {
                    path: path.to_path_buf(),
                });
            }
            Err(source) => {
                return Err(ServiceKeyError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
        validate_key_file_permissions(path)?;
        let raw = fs::read_to_string(path).map_err(|source| ServiceKeyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let file: ServiceKeyFile =
            serde_json::from_str(&raw).map_err(|e| ServiceKeyError::Corrupt {
                path: path.to_path_buf(),
                detail: e.to_string(),
            })?;
        if file.version != 1 {
            return Err(ServiceKeyError::Corrupt {
                path: path.to_path_buf(),
                detail: format!("unsupported file version {}", file.version),
            });
        }
        let seed = base64_decode(&file.private_key).ok_or_else(|| ServiceKeyError::Corrupt {
            path: path.to_path_buf(),
            detail: "private_key is not base64".into(),
        })?;
        let public_stored =
            base64_decode(&file.public_key).ok_or_else(|| ServiceKeyError::Corrupt {
                path: path.to_path_buf(),
                detail: "public_key is not base64".into(),
            })?;
        let seed: [u8; 32] = seed.try_into().map_err(|_| ServiceKeyError::Corrupt {
            path: path.to_path_buf(),
            detail: "private_key is not 32 bytes".into(),
        })?;
        let public_stored: [u8; 32] =
            public_stored
                .try_into()
                .map_err(|_| ServiceKeyError::Corrupt {
                    path: path.to_path_buf(),
                    detail: "public_key is not 32 bytes".into(),
                })?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        if signing.verifying_key().to_bytes() != public_stored {
            return Err(ServiceKeyError::KeyMismatch {
                path: path.to_path_buf(),
            });
        }
        if file.key_id.is_empty() {
            return Err(ServiceKeyError::Corrupt {
                path: path.to_path_buf(),
                detail: "key_id is empty".into(),
            });
        }
        Ok(Arc::new(Self {
            key_id: file.key_id,
            signing,
            public_key: public_stored,
            created_at: file.created_at,
        }))
    }

    /// 生成新密钥并原子落盘；并发首次启动时输家加载既有文件（同身份）。
    pub fn create(path: &Path) -> Result<Arc<Self>, ServiceKeyError> {
        let (key, _loaded_existing) = Self::create_inner(path)?;
        Ok(key)
    }

    /// 为信任锚轮换生成一把**新的**服务身份密钥，写入一个尚不存在的路径。
    /// 与 [`Self::create`] 的区别：这里绝不允许"目标已存在就加载既有文件"
    /// ——轮换的第一步必须产出一把与当前身份不同的新钥；目标已存在
    /// （含并发竞态下由他人创建）一律 fail-closed，且不改动既有文件。
    pub fn generate_at(path: &Path) -> Result<Arc<Self>, ServiceKeyError> {
        if path.exists() {
            return Err(ServiceKeyError::Exists {
                path: path.to_path_buf(),
            });
        }
        let (key, loaded_existing) = Self::create_inner(path)?;
        if loaded_existing {
            return Err(ServiceKeyError::Exists {
                path: path.to_path_buf(),
            });
        }
        Ok(key)
    }

    fn create_inner(path: &Path) -> Result<(Arc<Self>, bool), ServiceKeyError> {
        let signing = super::crypto::generate_signing_key();
        let public_key = signing.verifying_key().to_bytes();
        let key_id = format!(
            "sem-identity-{}",
            public_key[..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let created_at = humantime_now();
        let file = ServiceKeyFile {
            version: 1,
            key_id: key_id.clone(),
            created_at: created_at.clone(),
            private_key: base64_encode(signing.to_bytes().as_slice()),
            public_key: base64_encode(public_key.as_slice()),
        };
        let body = serde_json::to_vec_pretty(&file).map_err(|e| ServiceKeyError::Corrupt {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| ServiceKeyError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        // 1. 唯一临时文件。
        let temp = temp_path(path);
        validate_parent_directory_permissions(path)?;
        {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // Set mode atomically at file creation; never create a briefly
                // world-readable private-key file and chmod it afterwards.
                options.mode(0o600);
            }
            let mut handle = options.open(&temp).map_err(|source| ServiceKeyError::Io {
                path: temp.clone(),
                source,
            })?;
            handle
                .write_all(&body)
                .map_err(|source| ServiceKeyError::Io {
                    path: temp.clone(),
                    source,
                })?;
            handle.sync_all().map_err(|source| ServiceKeyError::Io {
                path: temp.clone(),
                source,
            })?;
        }

        // 2. hard_link：目标已存在 → 输家加载既有文件（同身份）。
        let linked = fs::hard_link(&temp, path);
        // 3. 清理临时文件（成功/失败都要）。
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => {}
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                return Self::load(path).map(|key| (key, true));
            }
            Err(source) => {
                return Err(ServiceKeyError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
        // Verify the effective mode after creation (umask may only make it
        // more restrictive); unsafe or unusable modes fail closed.
        validate_key_file_permissions(path)?;

        Ok((
            Arc::new(Self {
                key_id,
                signing,
                public_key,
                created_at,
            }),
            false,
        ))
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn created_at(&self) -> &str {
        &self.created_at
    }

    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn public_key_base64(&self) -> String {
        base64_encode(&self.public_key)
    }

    /// 公钥的 SHA-256 指纹（对 32 字节原始公钥字节求哈希，小写 hex）。
    /// 这是给管理员经独立渠道核对信任锚用的标识；`key_id` 只是公钥前
    /// 4 字节的便于阅读的标签（32 bit，不是安全标识符），pin 必须核对
    /// 完整公钥或本指纹。
    pub fn public_key_sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.public_key)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn signing(&self) -> &ed25519_dalek::SigningKey {
        &self.signing
    }
}

fn temp_path(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    // 时钟粒度在部分平台（含 CI 容器）远粗于线程调度：同进程内多个并发
    // 首次初始化可能取到同一 nanos，产生同名临时文件，使 create_new 的
    // 输家拿到 AlreadyExists 而非"目标已存在走加载"的预期路径。进程内
    // 单调序号保证每个调用的临时名互不相同。
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let pid = std::process::id();
    let file_name = format!(
        "{}.tmp-{}-{}-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sem-service-key"),
        pid,
        nanos,
        seq
    );
    match path.parent() {
        Some(parent) => parent.join(file_name),
        None => PathBuf::from(file_name),
    }
}

fn humantime_now() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[cfg(unix)]
fn validate_parent_directory_permissions(path: &Path) -> Result<(), ServiceKeyError> {
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let metadata = fs::metadata(parent).map_err(|source| ServiceKeyError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(ServiceKeyError::Corrupt {
            path: parent.to_path_buf(),
            detail: format!("parent directory permissions {mode:o} allow group/other writes"),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_parent_directory_permissions(_path: &Path) -> Result<(), ServiceKeyError> {
    // Windows ACL validation is deployment-managed in this release; do not
    // claim this Unix permission check applies to Windows.
    Ok(())
}

#[cfg(unix)]
fn validate_key_file_permissions(path: &Path) -> Result<(), ServiceKeyError> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::symlink_metadata(path).map_err(|source| ServiceKeyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.file_type().is_file() {
        return Err(ServiceKeyError::Corrupt {
            path: path.to_path_buf(),
            detail: "service identity key path must be a regular file, not a symlink".into(),
        });
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(ServiceKeyError::Corrupt {
            path: path.to_path_buf(),
            detail: format!("service identity key permissions must be 600 (found {mode:o})"),
        });
    }
    validate_parent_directory_permissions(path)
}

#[cfg(not(unix))]
fn validate_key_file_permissions(_path: &Path) -> Result<(), ServiceKeyError> {
    // Windows ACL validation remains a deployment prerequisite and is not
    // represented as enforced by this platform-neutral implementation.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sem-svc-key-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn first_run_creates_second_run_loads_same_identity() {
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");

        let first = ServiceIdentityKey::load_or_create(&path).expect("create");
        let public_first = first.public_key_bytes().to_vec();
        let key_id_first = first.key_id().to_string();

        // 第二次启动：同身份，不重新生成。
        let second = ServiceIdentityKey::load_or_create(&path).expect("load");
        assert_eq!(second.public_key_bytes(), public_first.as_slice());
        assert_eq!(second.key_id(), key_id_first);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_first_init_yields_one_identity() {
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        let path = Arc::new(path);

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let path = Arc::clone(&path);
                std::thread::spawn(move || ServiceIdentityKey::load_or_create(&path).expect("init"))
            })
            .collect();
        let mut expected: Option<(String, Vec<u8>)> = None;
        for handle in handles {
            let key = handle.join().expect("thread");
            let fingerprint = (key.key_id().to_string(), key.public_key_bytes().to_vec());
            match &expected {
                None => expected = Some(fingerprint),
                Some(prev) => assert_eq!(&fingerprint, prev, "并发首次启动必须同一身份"),
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_file_fails_closed_without_regeneration() {
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        let original = ServiceIdentityKey::load_or_create(&path).expect("create");
        fs::write(&path, "{ not json at all").unwrap();

        assert!(
            ServiceIdentityKey::load_or_create(&path).is_err(),
            "损坏必须 fail-closed"
        );
        // 文件未被静默重写。
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json at all");
        assert!(
            ServiceIdentityKey::load_or_create(&path).is_err(),
            "重试依旧 fail-closed（不重新生成）"
        );
        let _ = original;
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn key_pair_mismatch_fails_closed() {
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        ServiceIdentityKey::load_or_create(&path).expect("create");

        // 篡改 public_key 字段（与私钥不再配对）。
        let mut file: ServiceKeyFile =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        file.public_key = base64_encode(&[0u8; 32]);
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();

        match ServiceIdentityKey::load_or_create(&path) {
            Err(ServiceKeyError::KeyMismatch { .. }) => {}
            other => panic!("expected KeyMismatch, got {other:?}"),
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn debug_output_never_contains_private_material() {
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        let key = ServiceIdentityKey::load_or_create(&path).expect("create");
        let raw = fs::read_to_string(&path).unwrap();
        let debug = format!("{key:?}");
        // Debug 不含私钥 seed/base64，也不含原始文件内容。
        for line in raw.lines() {
            if line.contains("private_key") {
                let seed_b64 = line
                    .split(':')
                    .nth(1)
                    .unwrap()
                    .trim()
                    .trim_matches(',')
                    .trim_matches('"');
                assert!(!debug.contains(seed_b64), "Debug 泄漏私钥");
            }
        }
        assert!(debug.contains("key_id"));
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions_are_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        ServiceIdentityKey::load_or_create(&path).expect("create");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "密钥文件权限必须 0600");
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn overly_permissive_existing_key_file_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        ServiceIdentityKey::load_or_create(&path).expect("create");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let result = ServiceIdentityKey::load_or_create(&path);
        assert!(
            result.is_err(),
            "group/world-readable key file must fail closed"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644,
            "loader must not silently chmod or rewrite an unsafe existing key"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_file_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        ServiceIdentityKey::load_or_create(&path).expect("create");
        // 并行测试可能以相同 uid 运行——权限位对同 uid 仍有效（0o000）。
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let result = ServiceIdentityKey::load_or_create(&path);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(result.is_err(), "不可读必须 fail-closed");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn service_key_is_structurally_independent_from_d04_env_key() {
        use base64::Engine;
        // Runner 信任域密钥只来自密钥文件；D-04 响应签名密钥只来自 env。
        // 两者没有共享配置路径——用固定不同材料断言不混用。
        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        let service = ServiceIdentityKey::load_or_create(&path).expect("create");
        // D-04 vectors 的测试 seed（仅测试）。
        let d04_seed_b64 = "n4Ni-Hh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSk";
        let d04_seed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(d04_seed_b64)
            .unwrap();
        let d04_signing =
            ed25519_dalek::SigningKey::from_bytes(d04_seed.as_slice().try_into().unwrap());
        assert_ne!(
            service.public_key_bytes(),
            &d04_signing.verifying_key().to_bytes(),
            "service identity key 与 D-04 签名密钥是不同密钥"
        );
        assert!(service.key_id().starts_with("sem-identity-"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_never_generates_a_missing_key() {
        let dir = tempdir();
        let path = dir.join("missing.json");
        match ServiceIdentityKey::load(&path) {
            Err(ServiceKeyError::Missing { path: reported }) => assert_eq!(reported, path),
            other => panic!("expected Missing, got {other:?}"),
        }
        assert!(!path.exists(), "load must not create the file");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn generate_at_creates_a_distinct_key_and_never_overwrites() {
        let dir = tempdir();
        let active = dir.join("sem-service-key.json");
        let current = ServiceIdentityKey::load_or_create(&active).expect("current");

        // 轮换第一步：在全新路径生成一把与当前身份不同的新钥。
        let staged_path = dir.join("sem-service-key-next.json");
        let staged = ServiceIdentityKey::generate_at(&staged_path).expect("generate");
        assert_ne!(staged.key_id(), current.key_id());
        assert_ne!(staged.public_key_bytes(), current.public_key_bytes());
        assert_ne!(staged.public_key_sha256(), current.public_key_sha256());
        let reloaded = ServiceIdentityKey::load(&staged_path).expect("reload staged");
        assert_eq!(reloaded.public_key_bytes(), staged.public_key_bytes());

        // 目标已存在：拒绝，且既有文件逐字节不变。
        let before = fs::read(&staged_path).unwrap();
        match ServiceIdentityKey::generate_at(&staged_path) {
            Err(ServiceKeyError::Exists { .. }) => {}
            other => panic!("expected Exists, got {other:?}"),
        }
        assert_eq!(fs::read(&staged_path).unwrap(), before);

        // 对当前身份文件调用 generate 同样拒绝（最常见的误操作）。
        let active_before = fs::read(&active).unwrap();
        assert!(matches!(
            ServiceIdentityKey::generate_at(&active),
            Err(ServiceKeyError::Exists { .. })
        ));
        assert_eq!(fs::read(&active).unwrap(), active_before);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn public_key_fingerprint_is_sha256_of_the_raw_public_key_bytes() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };

        let dir = tempdir();
        let path = dir.join("sem-service-key.json");
        let key = ServiceIdentityKey::load_or_create(&path).expect("create");
        let fingerprint = key.public_key_sha256();
        assert_eq!(fingerprint.len(), 64);
        assert!(
            fingerprint
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "小写 hex"
        );
        assert_eq!(fingerprint, hex(&Sha256::digest(key.public_key_bytes())));
        // 对 base64 文本（而不是原始字节）求哈希是常见的误算——必须不成立。
        assert_ne!(
            fingerprint,
            hex(&Sha256::digest(key.public_key_base64().as_bytes()))
        );
        assert_eq!(
            STANDARD.decode(key.public_key_base64()).unwrap().as_slice(),
            key.public_key_bytes()
        );
        // key_id 只是公钥前 4 字节的标签，不是安全标识符。
        assert!(key.key_id().starts_with("sem-identity-"));
        assert_eq!(key.key_id().len(), "sem-identity-".len() + 8);
        let _ = fs::remove_dir_all(dir);
    }
}
