//! Shared-vector conformance for the data-channel session transcript.
//!
//! Mirrors `runner_identity_crypto_vectors.rs`: the checked-in fixture is the
//! single source of truth; this test rebuilds the signed bytes through the
//! production transcript functions and verifies the fixed Ed25519 signature.
//! Locally generated expectations are forbidden (protocol draft section 14).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sem_protocol::canonical::canonical_json;
use sem_protocol::runner_data::{
    data_session_signed_bytes, verify_data_session_shape, DATA_SESSION_AUDIENCE, DATA_SESSION_KIND,
};
use serde_json::Value;
use uuid::Uuid;

fn load_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/protocol/fixtures/runner-data-session-crypto-v1.json"
    ))
    .unwrap()
}

fn vector_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn session_transcript_matches_fixture_bytes_and_signature() {
    let fixture = load_fixture();
    let fields = &fixture["session_fields"];
    let session_id = Uuid::parse_str(fields["session_id"].as_str().unwrap()).unwrap();
    let computer_id = Uuid::parse_str(fields["computer_id"].as_str().unwrap()).unwrap();
    let runner_id = Uuid::parse_str(fields["runner_id"].as_str().unwrap()).unwrap();
    let key_version = fields["key_version"].as_u64().unwrap();
    let issued_at = fields["issued_at"].as_u64().unwrap();
    let expires_at = fields["expires_at"].as_u64().unwrap();

    // Derive the public key from the fixed TEST-ONLY seed; it must reproduce
    // the fixture's published key.
    let seed: [u8; 32] = vector_hex(
        fixture["keys"]["sem_service"]["private_seed_hex_test_only"]
            .as_str()
            .unwrap(),
    )
    .try_into()
    .unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    assert_eq!(
        public,
        vector_hex_public(&fixture),
        "Rust Ed25519 derivation must reproduce the fixture SEM public key"
    );

    // Exact signed bytes: domain prefix || canonical transcript.
    let vector = &fixture["vectors"]["data_channel_session"];
    let mut expected = vector["domain_prefix_utf8"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    expected.extend_from_slice(vector["canonical_utf8"].as_str().unwrap().as_bytes());
    let bytes = data_session_signed_bytes(
        session_id,
        computer_id,
        runner_id,
        key_version,
        issued_at,
        expires_at,
    )
    .unwrap();
    assert_eq!(
        bytes, expected,
        "session transcript bytes must match exactly"
    );

    // The fixed signature verifies against the derived public key.
    let signature_bytes = ed25519_dalek::Signature::from_slice(&decode_base64(
        vector["signature_base64"].as_str().unwrap(),
    ))
    .unwrap();
    VerifyingKey::from_bytes(&public)
        .unwrap()
        .verify(&bytes, &signature_bytes)
        .expect("fixture session signature must verify");

    // Independent canonicalization of the parsed transcript reproduces the
    // fixture canonical string byte for byte.
    let parsed: Value = serde_json::from_str(vector["canonical_utf8"].as_str().unwrap()).unwrap();
    assert_eq!(
        canonical_json(&parsed).unwrap(),
        vector["canonical_utf8"].as_str().unwrap().as_bytes(),
    );

    // Shape verification (client-side order) accepts the fixture identity
    // tuple and rejects a mismatched one.
    let canonical_str = vector["canonical_utf8"].as_str().unwrap();
    let (parsed_sid, _issued, _expires) =
        verify_data_session_shape(canonical_str, (computer_id, runner_id, key_version))
            .expect("fixture transcript must pass shape verification");
    assert_eq!(parsed_sid, session_id);
    assert!(
        verify_data_session_shape(canonical_str, (computer_id, runner_id, key_version + 1))
            .is_err()
    );
    assert_eq!(DATA_SESSION_AUDIENCE, "sem-runner-data-session-v1");
    assert_eq!(DATA_SESSION_KIND, "data_channel_session");
}

fn vector_hex_public(fixture: &Value) -> [u8; 32] {
    let encoded = fixture["keys"]["sem_service"]["public_key_base64"]
        .as_str()
        .unwrap();
    decode_base64(encoded).try_into().unwrap()
}

fn decode_base64(value: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .unwrap()
}
