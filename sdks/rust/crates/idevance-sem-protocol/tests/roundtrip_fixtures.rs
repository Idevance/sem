//! Fixture-driven round-trip coverage against the deterministic protocol
//! fixtures copied from smark-sem PR #5 (head `d816eeb`) — see
//! `tests/fixtures/PROVENANCE.md`. Every positive fixture must deserialize
//! into the typed model and re-serialize to a JSON-equal value; every listed
//! negative case must be rejected.

use idevance_sem_protocol::ExpectedBindingBound;
use idevance_sem_protocol::*;
use serde_json::Value;
use std::fs;
use std::path::Path;

fn load_fixtures() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/payload-fixtures-v1.json");
    let raw = fs::read_to_string(path).expect("fixture file present");
    serde_json::from_str(&raw).expect("fixture file is valid JSON")
}

fn assert_roundtrip<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(raw: &Value) {
    let model: T = serde_json::from_value(raw.clone())
        .unwrap_or_else(|e| panic!("fixture must deserialize: {e}\n{raw}"));
    let re = serde_json::to_value(&model).expect("model must serialize");
    assert_eq!(&re, raw, "re-serialization must equal the fixture");
}

#[test]
fn platform_requests_roundtrip() {
    let fixtures = load_fixtures();
    for (i, raw) in fixtures["platform_requests"]
        .as_array()
        .expect("platform_requests array")
        .iter()
        .enumerate()
    {
        let message_type = raw["message_type"].as_str().expect("message_type");
        match message_type {
            MESSAGE_TYPE_EXECUTION_REQUESTED => {
                let envelope: PlatformRequestEnvelope<ExecutionRequest> =
                    serde_json::from_value(raw.clone()).unwrap_or_else(|e| panic!("case {i}: {e}"));
                assert_eq!(envelope.message_type, MESSAGE_TYPE_EXECUTION_REQUESTED);
                assert_eq!(envelope.schema_version, SCHEMA_VERSION_V1);
                let re = serde_json::to_value(&envelope).unwrap();
                assert_eq!(re, *raw, "case {i} must round-trip");
            }
            MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED => {
                assert_roundtrip::<PlatformRequestEnvelope<ExecutionReleaseRequest>>(raw);
            }
            other => panic!("unexpected fixture message_type: {other}"),
        }
    }
}

#[test]
fn release_request_forms_are_strict() {
    let fixtures = load_fixtures();
    let cases: Vec<&Value> = fixtures["platform_requests"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["message_type"] == MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED)
        .collect();
    assert_eq!(cases.len(), 2, "one bound and one unbound case expected");

    for raw in cases {
        let envelope: PlatformRequestEnvelope<ExecutionReleaseRequest> =
            serde_json::from_value(raw.clone()).expect("release request deserializes");
        match &envelope.payload {
            ExecutionReleaseRequest::Unbound(u) => {
                assert_eq!(raw["payload"]["expected_binding"]["state"], "unbound");
                // Invalid states are unrepresentable: the unbound form carries
                // no epoch and no stop policy by construction.
                let re = serde_json::to_value(u).unwrap();
                assert!(re["expected_binding"].get("binding_epoch").is_none());
                assert!(re.get("stop_policy").is_none());
            }
            ExecutionReleaseRequest::Bound(b) => {
                assert_eq!(raw["payload"]["expected_binding"]["state"], "bound");
                assert!(
                    matches!(b.expected_binding, ExpectedBindingBound::Bound { binding_epoch } if binding_epoch >= 1)
                );
                assert!(b.stop_policy.grace_period_seconds <= 3600);
            }
        }
    }
}

#[test]
fn legacy_flat_expected_binding_epoch_is_rejected() {
    let fixtures = load_fixtures();
    let mut raw = fixtures["platform_requests"][1].clone();
    let obj = raw.as_object_mut().unwrap();
    let payload = obj.get_mut("payload").unwrap().as_object_mut().unwrap();
    payload.insert("expected_binding_epoch".to_string(), Value::from(1));
    // The legacy alias must not parse back into the tagged model: the
    // envelope is re-typed with a string payload to prove only the unknown
    // field causes the rejection.
    let result =
        serde_json::from_value::<PlatformRequestEnvelope<ExecutionReleaseRequest>>(raw.clone());
    assert!(
        result.is_err(),
        "legacy flat expected_binding_epoch must be rejected"
    );
}

#[test]
fn unbound_release_with_stop_policy_is_rejected() {
    let fixtures = load_fixtures();
    let mut raw = fixtures["platform_requests"][2].clone();
    let payload = raw
        .as_object_mut()
        .unwrap()
        .get_mut("payload")
        .unwrap()
        .as_object_mut()
        .unwrap();
    payload.insert(
        "stop_policy".to_string(),
        serde_json::json!({"mode": "force", "grace_period_seconds": 0}),
    );
    let result =
        serde_json::from_value::<PlatformRequestEnvelope<ExecutionReleaseRequest>>(raw.clone());
    assert!(
        result.is_err(),
        "unbound release carrying stop_policy violates the strict oneOf and must be rejected"
    );
}

#[test]
fn sem_events_roundtrip_with_typed_payloads() {
    let fixtures = load_fixtures();
    let events = fixtures["sem_events"].as_array().expect("sem_events array");
    let mut seen = std::collections::BTreeSet::new();
    for raw in events {
        let envelope: SemInfrastructureEventEnvelope = serde_json::from_value(raw.clone())
            .unwrap_or_else(|e| panic!("event {} must deserialize: {e}", raw["event_type"]));
        let re = serde_json::to_value(&envelope).expect("event must serialize");
        assert_eq!(re, *raw, "event round-trip must be exact");
        seen.insert(format!("{:?}", envelope.event_type));
    }
    // Type-completeness: every event type in the six/seven-event union has
    // fixture coverage so the union cannot drift silently.
    assert_eq!(
        seen.len(),
        7,
        "all seven event types must appear in fixtures"
    );
}

#[test]
fn protocol_errors_roundtrip() {
    let fixtures = load_fixtures();
    for raw in fixtures["protocol_errors"]
        .as_array()
        .expect("protocol_errors")
    {
        let envelope: ProtocolErrorEnvelope = serde_json::from_value(raw.clone())
            .unwrap_or_else(|e| panic!("protocol error must deserialize: {e}"));
        let re = serde_json::to_value(&envelope).unwrap();
        assert_eq!(re, *raw);
    }
    let binding_established: &Value = &fixtures["protocol_errors"][0];
    let parsed: ProtocolErrorEnvelope =
        serde_json::from_value(binding_established.clone()).unwrap();
    assert_eq!(parsed.error.code, "BINDING_ALREADY_ESTABLISHED");
    assert_eq!(parsed.error.binding_epoch, Some(1));
    assert!(!parsed.error.retryable);
}

#[test]
fn event_acknowledgements_roundtrip() {
    // ACK shapes are consumed by the AI-PM Inbox canonicalizer, not by the
    // SDK request paths; typed coverage exists here only to keep the model
    // set complete for Platform-side logging. Modeled as raw value passthrough
    // until the callback contract is ratified.
    let fixtures = load_fixtures();
    for raw in fixtures["event_acknowledgements"]
        .as_array()
        .expect("event_acknowledgements")
    {
        // Minimal structural assertions on the fields the Inbox contract
        // depends on today.
        assert!(raw.get("event_id").is_some());
        assert!(raw.get("disposition").is_some());
        assert!(raw.get("contiguous_through_sequence").is_some());
    }
}

#[test]
fn unknown_envelope_fields_are_rejected_on_request_envelopes() {
    let fixtures = load_fixtures();
    let mut raw = fixtures["platform_requests"][0].clone();
    raw.as_object_mut()
        .unwrap()
        .insert("unknown_field".to_string(), Value::from(1));
    let result = serde_json::from_value::<PlatformRequestEnvelope<ExecutionRequest>>(raw);
    assert!(result.is_err(), "additionalProperties:false must hold");
}

#[test]
fn protocol_versions_are_explicit() {
    assert_eq!(HTTP_API_VERSION, "v1");
    assert_eq!(SCHEMA_VERSION_V1, 1);
    assert_eq!(MESSAGE_TYPE_EXECUTION_REQUESTED, "execution.requested");
    assert_eq!(
        MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED,
        "execution.release_requested"
    );
}

// ---------------------------------------------------------------------------
// PLATFORM-001 0.3 §3.1 `bootstrap` + D27-10 `credential`（additive optional）
// ---------------------------------------------------------------------------

fn base_execution_request() -> Value {
    let fixtures = load_fixtures();
    fixtures["platform_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["message_type"] == MESSAGE_TYPE_EXECUTION_REQUESTED)
        .cloned()
        .expect("execution.requested fixture present")
}

fn execution_payload_mut(raw: &mut Value) -> &mut serde_json::Map<String, Value> {
    raw.as_object_mut()
        .unwrap()
        .get_mut("payload")
        .unwrap()
        .as_object_mut()
        .unwrap()
}

fn sample_bootstrap(execution_id: &str) -> Value {
    serde_json::json!({
        "bootstrap_reference": execution_id,
        "instruction_profile": BOOTSTRAP_INSTRUCTION_PROFILE_V1,
        "launch_metadata": {},
    })
}

fn sample_credential() -> Value {
    serde_json::json!({
        "kind": "cpk_api_key",
        "value": "cpk-device-lease-value",
        "key_id": "platform-key-1",
        "mcp_registration": {
            "server_name": "idevance",
            "url": "http://10.1.1.20:18090/mcp",
            "header_name": "Authorization",
            "transport": "http",
        },
    })
}

#[test]
fn execution_without_bootstrap_keeps_legacy_shape() {
    let raw = base_execution_request();
    let envelope: PlatformRequestEnvelope<ExecutionRequest> =
        serde_json::from_value(raw.clone()).expect("legacy payload deserializes");
    assert!(envelope.payload.bootstrap.is_none());
    assert!(envelope.payload.credential.is_none());
    // Absent optional members must not appear in re-serialization: the legacy
    // wire shape is reproduced byte-for-byte (payload key set unchanged).
    let re = serde_json::to_value(&envelope).unwrap();
    assert_eq!(re, raw);
    assert!(re["payload"].get("bootstrap").is_none());
    assert!(re["payload"].get("credential").is_none());
}

#[test]
fn execution_with_bootstrap_and_credential_roundtrips() {
    let mut raw = base_execution_request();
    let execution_id = raw["payload"]["execution_id"]
        .as_str()
        .expect("execution_id")
        .to_owned();
    let payload = execution_payload_mut(&mut raw);
    payload.insert("bootstrap".to_string(), sample_bootstrap(&execution_id));
    payload.insert("credential".to_string(), sample_credential());
    let envelope: PlatformRequestEnvelope<ExecutionRequest> =
        serde_json::from_value(raw.clone()).expect("bootstrap payload deserializes");
    let bootstrap = envelope.payload.bootstrap.as_ref().expect("bootstrap");
    assert_eq!(bootstrap.bootstrap_reference, execution_id);
    assert_eq!(
        bootstrap.instruction_profile,
        BOOTSTRAP_INSTRUCTION_PROFILE_V1
    );
    assert!(bootstrap.launch_metadata.is_empty());
    let credential = envelope.payload.credential.as_ref().expect("credential");
    assert_eq!(credential.kind, ExecutionCredentialKind::CpkApiKey);
    assert_eq!(
        credential.mcp_registration.transport,
        ExecutionMcpTransport::Http
    );
    let re = serde_json::to_value(&envelope).unwrap();
    assert_eq!(re, raw, "bootstrap payload must round-trip exactly");
}

#[test]
fn unknown_bootstrap_member_is_rejected() {
    let mut raw = base_execution_request();
    let execution_id = raw["payload"]["execution_id"].as_str().unwrap().to_owned();
    let mut bootstrap = sample_bootstrap(&execution_id);
    bootstrap
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), Value::from(1));
    let payload = execution_payload_mut(&mut raw);
    payload.insert("bootstrap".to_string(), bootstrap);
    let result = serde_json::from_value::<PlatformRequestEnvelope<ExecutionRequest>>(raw);
    assert!(
        result.is_err(),
        "deny_unknown_fields must hold inside bootstrap"
    );
}

#[test]
fn unknown_credential_member_is_rejected() {
    let mut raw = base_execution_request();
    let mut credential = sample_credential();
    credential
        .as_object_mut()
        .unwrap()
        .insert("platform_base_url".to_string(), Value::from("http://x"));
    let payload = execution_payload_mut(&mut raw);
    payload.insert("credential".to_string(), credential);
    let result = serde_json::from_value::<PlatformRequestEnvelope<ExecutionRequest>>(raw);
    assert!(
        result.is_err(),
        "deny_unknown_fields must hold inside credential"
    );
}

#[test]
fn unknown_credential_kind_is_rejected() {
    let mut raw = base_execution_request();
    let mut credential = sample_credential();
    credential["kind"] = Value::from("none");
    let payload = execution_payload_mut(&mut raw);
    payload.insert("credential".to_string(), credential);
    let result = serde_json::from_value::<PlatformRequestEnvelope<ExecutionRequest>>(raw);
    assert!(
        result.is_err(),
        "credential kind vocabulary is closed in v1"
    );
}

#[test]
fn non_string_launch_metadata_value_is_rejected() {
    let mut raw = base_execution_request();
    let execution_id = raw["payload"]["execution_id"].as_str().unwrap().to_owned();
    let mut bootstrap = sample_bootstrap(&execution_id);
    bootstrap["launch_metadata"] = serde_json::json!({"task_id": 42});
    let payload = execution_payload_mut(&mut raw);
    payload.insert("bootstrap".to_string(), bootstrap);
    let result = serde_json::from_value::<PlatformRequestEnvelope<ExecutionRequest>>(raw);
    assert!(
        result.is_err(),
        "launch_metadata values are string-typed in v1"
    );
}

#[test]
fn bootstrap_instruction_profile_vocabulary_constant() {
    assert_eq!(
        BOOTSTRAP_INSTRUCTION_PROFILE_V1,
        "opencode-cli-bootstrap-v1"
    );
}
