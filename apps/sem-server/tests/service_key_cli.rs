//! `sem-server admin identity service-key show|generate` 的进程级集成测试：
//! 真二进制、真文件系统，不经过任何内部函数。
//!
//! 验证的是信任锚管理面的安全纪律（IR-03 / RIV1-P1-05）：
//! - `show` 输出 key_id / 公钥 / SHA-256 指纹，**绝不输出私钥**；对不存在的
//!   文件直接失败，而不是顺手生成一把新身份；
//! - `generate` 只写全新路径；目标已存在（包括当前生效的身份文件）时失败，
//!   且既有文件逐字节不变；
//! - 两个命令都不需要数据库（指向必然不可达的数据库地址仍成功）。

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sem_infrastructure::identity::service_key::ServiceIdentityKey;

const BIN: &str = env!("CARGO_BIN_EXE_sem-server");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sem-service-key-cli-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 运行 `sem-server admin identity service-key <args...>`。
/// 数据库地址指向必然不可达的端口：信任锚管理面不得依赖数据库。
fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(BIN);
    command
        .args(["admin", "identity", "service-key"])
        .args(args)
        .env(
            "SEM_DATABASE_URL",
            "postgres://nobody:nothing@127.0.0.1:1/none",
        )
        .env_remove("SEM_SERVICE_KEY_PATH");
    for (key, value) in env {
        command.env(key, value);
    }
    command.output().expect("spawn sem-server")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn text(path: &Path) -> String {
    path.to_str().expect("utf-8 temp path").to_string()
}

fn private_seed_of(key_file: &Path) -> String {
    let raw = std::fs::read_to_string(key_file).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    value["private_key"].as_str().unwrap().to_string()
}

#[test]
fn show_never_generates_a_missing_key() {
    let dir = TempDir::new("show-missing");
    let path = dir.path().join("missing-key.json");

    let output = run(&["show", "--service-key-path", &text(&path)], &[]);

    assert!(
        !output.status.success(),
        "missing key file must fail: {}",
        stdout(&output)
    );
    assert!(
        stderr(&output).contains("does not exist"),
        "{}",
        stderr(&output)
    );
    assert!(!path.exists(), "show 绝不能顺手生成一把新身份");
    assert!(
        stdout(&output).trim().is_empty(),
        "失败时不得输出任何密钥材料: {:?}",
        stdout(&output)
    );
}

#[test]
fn show_prints_public_material_and_never_the_private_seed() {
    let dir = TempDir::new("show-text");
    let path = dir.path().join("sem-service-key.json");
    let key = ServiceIdentityKey::load_or_create(&path).expect("create key");
    let before = std::fs::read(&path).unwrap();

    let output = run(&["show", "--service-key-path", &text(&path)], &[]);

    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains(&format!("key_id:            {}", key.key_id())),
        "{out}"
    );
    assert!(
        out.contains(&format!("public_key:        {}", key.public_key_base64())),
        "{out}"
    );
    assert!(
        out.contains(&format!("public_key_sha256: {}", key.public_key_sha256())),
        "{out}"
    );

    // 私钥 seed 的 base64 绝不出现在任何输出流。
    let seed = private_seed_of(&path);
    assert!(!seed.is_empty());
    let combined = format!("{out}{}", stderr(&output));
    assert!(!combined.contains(&seed), "私钥不得进入 show 的任何输出");
    assert!(!combined.contains("private_key"), "输出不得出现私钥字段名");

    // 导出公钥不得改动密钥文件。
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn show_json_is_machine_readable_and_public_only() {
    let dir = TempDir::new("show-json");
    let path = dir.path().join("sem-service-key.json");
    let key = ServiceIdentityKey::load_or_create(&path).expect("create key");

    let output = run(
        &[
            "show",
            "--service-key-path",
            &text(&path),
            "--format",
            "json",
        ],
        &[],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let value: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("valid json");
    assert_eq!(
        value,
        serde_json::json!({
            "key_id": key.key_id(),
            "public_key": key.public_key_base64(),
            "public_key_sha256": key.public_key_sha256(),
            "created_at": key.created_at(),
        })
    );
    assert_eq!(value.as_object().unwrap().len(), 4);
    assert!(!stdout(&output).contains(&private_seed_of(&path)));
}

#[test]
fn show_defaults_to_the_service_key_path_env() {
    let dir = TempDir::new("show-env");
    let path = dir.path().join("sem-service-key.json");
    let key = ServiceIdentityKey::load_or_create(&path).expect("create key");

    let output = run(&["show"], &[("SEM_SERVICE_KEY_PATH", &text(&path))]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains(key.key_id()));
}

#[test]
fn generate_stages_a_new_key_and_never_overwrites() {
    let dir = TempDir::new("generate");
    let active = dir.path().join("sem-service-key.json");
    let current = ServiceIdentityKey::load_or_create(&active).expect("current key");
    let staged = dir.path().join("sem-service-key-next.json");

    // 轮换第一步：在全新路径生成一把与当前身份不同的新钥。
    let output = run(&["generate", "--out", &text(&staged)], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let staged_key = ServiceIdentityKey::load(&staged).expect("staged key loads back");
    assert!(stdout(&output).contains(&format!("key_id:            {}", staged_key.key_id())));
    assert_ne!(staged_key.key_id(), current.key_id());
    assert_ne!(staged_key.public_key_sha256(), current.public_key_sha256());
    assert!(
        stderr(&output).contains("NOT active"),
        "必须提示新钥尚未生效: {}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains(&private_seed_of(&staged)));

    // 目标已存在：拒绝，既有文件逐字节不变。
    let staged_before = std::fs::read(&staged).unwrap();
    let output = run(&["generate", "--out", &text(&staged)], &[]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("refusing to generate"),
        "{}",
        stderr(&output)
    );
    assert_eq!(std::fs::read(&staged).unwrap(), staged_before);

    // 最常见的误操作：对当前生效的身份文件执行 generate —— 同样拒绝。
    let active_before = std::fs::read(&active).unwrap();
    let output = run(&["generate", "--out", &text(&active)], &[]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("refusing to generate"));
    assert_eq!(std::fs::read(&active).unwrap(), active_before);
    assert_eq!(
        ServiceIdentityKey::load(&active).unwrap().key_id(),
        current.key_id(),
        "当前身份必须原样保留"
    );
}

#[test]
fn generate_requires_an_explicit_output_path() {
    let output = run(&["generate"], &[]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("missing required flag --out"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn unknown_action_and_bad_format_are_rejected() {
    let output = run(&["rotate"], &[]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("show | generate"),
        "{}",
        stderr(&output)
    );

    let dir = TempDir::new("bad-format");
    let path = dir.path().join("sem-service-key.json");
    ServiceIdentityKey::load_or_create(&path).expect("create key");
    let output = run(
        &[
            "show",
            "--service-key-path",
            &text(&path),
            "--format",
            "yaml",
        ],
        &[],
    );
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("invalid --format"),
        "{}",
        stderr(&output)
    );
}
