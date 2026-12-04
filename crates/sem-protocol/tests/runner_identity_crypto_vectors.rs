//! Runner Identity V1 跨语言加密向量的一致性测试。
//!
//! 消费 `tests/protocol/fixtures/runner-identity-crypto-v1.json`
//! （profile `SEM-RUNNER-IDENTITY-HTTP-CRYPTO-V1`），证明：
//! 1. fixture 中每个 transcript 都能由**生产** transcript 构造函数重建，
//!    canonical bytes 与 `domain_prefix || canonical_utf8` 逐字节一致；
//! 2. fixture 中每个签名都能用 fixture 公钥验证通过；
//! 3. fixture 公钥与 TEST-ONLY seed 推导公钥一致（密钥自洽）；
//! 4. Ed25519 确定性签名：用 fixture seed 重新签名得到与 fixture 相同签名。
//!
//! Linux/Rust 与 Windows/C# Runner 实现必须消费同一份 fixture（见
//! `PROVENANCE-runner-identity-crypto-v1.md`），本测试保证该 fixture
//! 不是从未被验证的"死文档"：向量无效时此处立刻失败。

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sem_protocol::runner_identity::{
    auth_signed_bytes, challenge_envelope_signed_bytes, identity_assertion_signed_bytes,
    ChallengeEnvelope, ChallengePurpose, IdentityAssertion, RotationTranscriptFields,
};
use serde_json::Value;
use uuid::Uuid;

const FIXTURE_PATH: &str = "../../tests/protocol/fixtures/runner-identity-crypto-v1.json";
const AUTHORITY: &str = "sem.example.net:8443";

fn load_fixture() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_PATH);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "crypto-vector fixture 必须存在且可读 {}: {e}",
            path.display()
        )
    });
    serde_json::from_str(&raw).expect("crypto-vector fixture 必须是合法 JSON")
}

fn key_pair(keys: &Value, name: &str) -> (SigningKey, VerifyingKey) {
    let entry = &keys[name];
    let seed_hex = entry["private_seed_hex_test_only"]
        .as_str()
        .expect("seed hex");
    let mut seed = [0u8; 32];
    hex_decode(seed_hex, &mut seed);
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let fixture_pub = STANDARD
        .decode(entry["public_key_base64"].as_str().expect("public key b64"))
        .expect("public key base64");
    assert_eq!(
        verifying.to_bytes().as_slice(),
        fixture_pub.as_slice(),
        "{name} fixture 公钥必须与 TEST-ONLY seed 推导公钥一致"
    );
    (signing, verifying)
}

fn hex_decode(hex: &str, out: &mut [u8]) {
    assert_eq!(hex.len(), out.len() * 2, "hex 长度必须匹配");
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("合法 hex");
    }
}

/// 从 canonical transcript JSON 重建 ChallengeEnvelope（字段与生产 DTO 一致）。
fn envelope_from_canonical(canonical: &Value) -> ChallengeEnvelope {
    ChallengeEnvelope {
        challenge_id: Uuid::parse_str(canonical["challenge_id"].as_str().unwrap()).unwrap(),
        purpose: match canonical["purpose"].as_str().unwrap() {
            "authenticate" => ChallengePurpose::Authenticate,
            "key_rotation" => ChallengePurpose::KeyRotation,
            other => panic!("未知 purpose: {other}"),
        },
        computer_id: Uuid::parse_str(canonical["computer_id"].as_str().unwrap()).unwrap(),
        runner_id: Uuid::parse_str(canonical["runner_id"].as_str().unwrap()).unwrap(),
        key_version: canonical["key_version"].as_u64().unwrap(),
        nonce: canonical["nonce"].as_str().unwrap().to_string(),
        issued_at: canonical["issued_at"].as_u64().unwrap(),
        expires_at: canonical["expires_at"].as_u64().unwrap(),
    }
}

fn expected_signed_bytes(vector: &Value) -> Vec<u8> {
    let prefix = vector["domain_prefix_utf8"].as_str().unwrap();
    let mut bytes = prefix.as_bytes().to_vec();
    bytes.extend_from_slice(vector["canonical_utf8"].as_str().unwrap().as_bytes());
    bytes
}

fn verify_vector(
    name: &str,
    vector: &Value,
    expected_bytes: &[u8],
    verifying: &VerifyingKey,
    signing: &SigningKey,
) {
    // 1. 生产重建 bytes 与 fixture 逐字节一致。
    assert_eq!(
        expected_bytes,
        expected_signed_bytes(vector),
        "{name}: 生产 transcript 构造必须逐字节复现 fixture"
    );
    // 2. fixture 签名对 fixture 公钥验证通过。
    let signature = Signature::from_bytes(
        &STANDARD
            .decode(vector["signature_base64"].as_str().unwrap())
            .expect("signature base64")
            .try_into()
            .expect("signature 必须 64 字节"),
    );
    verifying
        .verify(expected_bytes, &signature)
        .unwrap_or_else(|e| panic!("{name}: fixture 签名必须验证通过: {e}"));
    // 3. Ed25519 确定性：用 fixture seed 重签得到同一签名。
    assert_eq!(
        signing.sign(expected_bytes).to_bytes(),
        signature.to_bytes(),
        "{name}: 确定性重签必须与 fixture 签名一致"
    );
}

#[test]
fn runner_authenticate_vector_matches_production_transcript_and_signature() {
    let fixture = load_fixture();
    let (runner_signing, runner_verifying) = key_pair(&fixture["keys"], "runner");
    let vector = &fixture["vectors"]["runner_authenticate"];
    let envelope = envelope_from_canonical(
        &serde_json::from_str::<Value>(vector["canonical_utf8"].as_str().unwrap()).unwrap(),
    );
    let bytes = auth_signed_bytes(&envelope, AUTHORITY, None).expect("signed bytes");
    verify_vector(
        "runner_authenticate",
        vector,
        &bytes,
        &runner_verifying,
        &runner_signing,
    );
}

#[test]
fn runner_key_rotation_vector_matches_production_transcript_and_signature() {
    let fixture = load_fixture();
    let (runner_signing, runner_verifying) = key_pair(&fixture["keys"], "runner");
    let vector = &fixture["vectors"]["runner_key_rotation"];
    let canonical: Value =
        serde_json::from_str(vector["canonical_utf8"].as_str().unwrap()).unwrap();
    let envelope = envelope_from_canonical(&canonical);
    let rotation_json = &canonical["rotation"];
    let rotation = RotationTranscriptFields {
        request_id: Uuid::parse_str(rotation_json["request_id"].as_str().unwrap()).unwrap(),
        new_public_key: rotation_json["new_public_key"]
            .as_str()
            .unwrap()
            .to_string(),
        new_key_version: rotation_json["new_key_version"].as_u64().unwrap(),
    };
    // 新公钥必须与 fixture 中 rotation_new_runner 公钥一致（轮换目标自洽）。
    let rotation_pub = STANDARD
        .decode(
            fixture["keys"]["rotation_new_runner"]["public_key_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        STANDARD.decode(&rotation.new_public_key).unwrap(),
        rotation_pub,
        "rotation transcript 绑定的新公钥必须是 fixture 中的 rotation_new_runner 公钥"
    );
    let bytes = auth_signed_bytes(&envelope, AUTHORITY, Some(&rotation)).expect("signed bytes");
    verify_vector(
        "runner_key_rotation",
        vector,
        &bytes,
        &runner_verifying,
        &runner_signing,
    );
}

#[test]
fn sem_challenge_envelope_vectors_match_production_transcript_and_signature() {
    let fixture = load_fixture();
    let (sem_signing, sem_verifying) = key_pair(&fixture["keys"], "sem_service");
    for name in [
        "sem_challenge_envelope_authenticate",
        "sem_challenge_envelope_key_rotation",
    ] {
        let vector = &fixture["vectors"][name];
        let envelope = envelope_from_canonical(
            &serde_json::from_str::<Value>(vector["canonical_utf8"].as_str().unwrap()).unwrap(),
        );
        let bytes = challenge_envelope_signed_bytes(&envelope, AUTHORITY).expect("signed bytes");
        verify_vector(name, vector, &bytes, &sem_verifying, &sem_signing);
    }
}

#[test]
fn sem_identity_assertion_vector_matches_production_transcript_and_signature() {
    let fixture = load_fixture();
    let (sem_signing, sem_verifying) = key_pair(&fixture["keys"], "sem_service");
    let vector = &fixture["vectors"]["sem_identity_assertion"];
    let canonical: Value =
        serde_json::from_str(vector["canonical_utf8"].as_str().unwrap()).unwrap();
    let assertion = IdentityAssertion {
        assertion_id: Uuid::parse_str(canonical["assertion_id"].as_str().unwrap()).unwrap(),
        audience: canonical["audience"].as_str().unwrap().to_string(),
        computer_id: Uuid::parse_str(canonical["computer_id"].as_str().unwrap()).unwrap(),
        runner_id: Uuid::parse_str(canonical["runner_id"].as_str().unwrap()).unwrap(),
        key_version: canonical["key_version"].as_u64().unwrap(),
        authenticated_at: canonical["authenticated_at"].as_u64().unwrap(),
        expires_at: canonical["expires_at"].as_u64().unwrap(),
    };
    assert_eq!(
        assertion.audience,
        sem_protocol::runner_identity::ASSERTION_AUDIENCE,
        "assertion audience 必须是协议声明的 identity-assertion audience"
    );
    let bytes = identity_assertion_signed_bytes(&assertion).expect("signed bytes");
    verify_vector(
        "sem_identity_assertion",
        vector,
        &bytes,
        &sem_verifying,
        &sem_signing,
    );
}

#[test]
fn auth_and_assertion_domains_are_distinct_in_vectors() {
    let fixture = load_fixture();
    let auth_prefix = fixture["vectors"]["runner_authenticate"]["domain_prefix_utf8"]
        .as_str()
        .unwrap();
    let assertion_prefix = fixture["vectors"]["sem_identity_assertion"]["domain_prefix_utf8"]
        .as_str()
        .unwrap();
    assert_eq!(
        auth_prefix,
        sem_protocol::runner_identity::AUTH_DOMAIN_PREFIX
    );
    assert_eq!(
        assertion_prefix,
        sem_protocol::runner_identity::ASSERTION_DOMAIN_PREFIX
    );
    assert_ne!(auth_prefix, assertion_prefix, "两个签名域必须分离");
}
