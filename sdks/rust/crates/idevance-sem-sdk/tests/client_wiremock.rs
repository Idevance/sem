//! Wire-level integration tests against a mock SEM server (wiremock):
//! acceptance, typed error mapping, conditional read, and transport
//! ambiguity classification. The mock signs responses with the deterministic
//! vector key so the real verifier path runs end to end.

use std::sync::Arc;
use std::time::Duration;

use idevance_sem_sdk::{
    BoundReleaseRequest, Ed25519RequestSigner, Ed25519ResponseVerifier, ExecutionRead,
    ExecutionReleaseRequest, ExecutionRequest, ExpectedBindingBound, ExpectedBindingUnbound,
    FencingConflict, GetExecutionRequest, Prompt, ReleaseExecutionRequest, RunnerRequirements,
    SemClient, SemClientConfig, SemSdkError, StaticPeerKeys, StopPolicy, StopPolicyMode,
    SubmitExecutionRequest, SupervisionMode, TransportSecurity, UnboundReleaseRequest,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use uuid::Uuid;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const VECTOR_SEM_KEY_ID: &str = "sem-test-key-v1";
const VECTOR_UNIX_TIME: u64 = 1795608000;

fn load_vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-vectors-v1.json");
    serde_json::from_str(&fs::read_to_string(path).expect("crypto vectors present"))
        .expect("crypto vectors valid JSON")
}

fn vector_str(section: &str, field: &str) -> String {
    load_vectors()[section][field].as_str().unwrap().to_string()
}

fn verifier() -> Ed25519ResponseVerifier {
    let mut keys = StaticPeerKeys::new();
    keys.insert_base64(
        VECTOR_SEM_KEY_ID,
        &vector_str("http_response", "public_key_base64"),
    )
    .unwrap();
    Ed25519ResponseVerifier::new(Arc::new(keys))
        // The mock re-signs with fixed created/expires; freeze the clock so
        // verification sees a live window.
        .with_clock(Arc::new(|| VECTOR_UNIX_TIME + 1))
}

fn test_config(base_url: url::Url) -> SemClientConfig {
    SemClientConfig {
        base_url,
        transport_security: TransportSecurity::InternalHttpAllowed,
        request_signer: Arc::new(
            Ed25519RequestSigner::new(
                &vector_str("http", "test_private_seed_base64"),
                "ai-pm-test-key-v1",
            )
            .unwrap(),
        ),
        response_verifier: Arc::new(verifier()),
        request_timeout: Duration::from_secs(5),
        max_response_bytes: 1024 * 1024,
    }
}

fn client(server: &MockServer) -> SemClient {
    SemClient::new(test_config(url::Url::parse(&server.uri()).unwrap())).unwrap()
}

fn sample_execution_request() -> ExecutionRequest {
    ExecutionRequest {
        execution_id: Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
        prompt: Prompt {
            content_type: "text/plain; charset=utf-8".to_string(),
            body: "test-only".to_string(),
        },
        harness_profile: "codex".to_string(),
        runner_requirements: RunnerRequirements {
            capabilities: vec!["linux".to_string()],
            supervision_mode: SupervisionMode::Unattended,
        },
        bootstrap: None,
        credential: None,
    }
}

fn authority_with_port(url: &url::Url) -> String {
    match url.port() {
        Some(port) => format!("{}:{}", url.host_str().unwrap(), port),
        None => url.host_str().unwrap().to_string(),
    }
}

/// Signs a response over the fully dynamic request context the mock sees,
/// following the same D-04 response profile the SDK verifier enforces.
#[allow(clippy::too_many_arguments)] // test helper mirroring the wire profile
fn signed_response_dynamic(
    status: u16,
    body: &str,
    request_id: &str,
    request_method: &str,
    request_authority: &str,
    request_path: &str,
    request_body: &[u8],
    if_none_match: Option<&str>,
) -> ResponseTemplate {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use ed25519_dalek::{Signature, Signer, SigningKey};

    let key = SigningKey::from_bytes(
        idevance_sem_sdk::signing::decode_key_base64(&vector_str(
            "http_response",
            "test_private_seed_base64",
        ))
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap(),
    );
    let body_digest = idevance_sem_sdk::signing::content_digest(body.as_bytes());
    let is_304 = status == 304;
    let mut covered = format!(
        "(\"@status\" \"content-digest\";sf \"x-sem-request-id\" \"{}\"",
        if is_304 { "etag" } else { "content-type" }
    );
    covered.push_str(" \"@method\";req \"@authority\";req \"@path\";req \"content-digest\";req;sf");
    if if_none_match.is_some() {
        covered.push_str(" \"if-none-match\";req");
    }
    covered.push(')');
    let params_value = format!(
        "{covered};created={VECTOR_UNIX_TIME};expires={};nonce=\"c2VtLXJlc3BvbnNlLXRlc3Qtbm9uY2UtMDE\";keyid=\"{VECTOR_SEM_KEY_ID}\";alg=\"ed25519\"",
        VECTOR_UNIX_TIME + 60
    );

    let mut lines = vec![
        format!("\"@status\": {status}"),
        format!("\"content-digest\";sf: {body_digest}"),
        format!("\"x-sem-request-id\": {request_id}"),
    ];
    if is_304 {
        // A 304 echoes the exact ETag the client conditionalized on.
        lines.push(format!("\"etag\": {}", if_none_match.unwrap_or("\"v1\"")));
    } else {
        lines.push("\"content-type\": text/plain".to_string());
    }
    lines.push(format!("\"@method\";req: {request_method}"));
    lines.push(format!("\"@authority\";req: {request_authority}"));
    lines.push(format!("\"@path\";req: {request_path}"));
    lines.push(format!(
        "\"content-digest\";req;sf: {}",
        idevance_sem_sdk::signing::content_digest(request_body)
    ));
    if let Some(inm) = if_none_match {
        lines.push(format!("\"if-none-match\";req: {inm}"));
    }
    lines.push(format!("\"@signature-params\": {params_value}"));
    let base = lines.join("\n");
    let signature: Signature = key.sign(base.as_bytes());

    let mut template = ResponseTemplate::new(status)
        .insert_header("Signature", BASE64.encode(signature.to_bytes()))
        .insert_header("Signature-Input", params_value)
        .insert_header("Content-Digest", body_digest)
        .insert_header("X-SEM-Request-Id", request_id)
        .set_body_string(body.to_string());
    if is_304 {
        template = template.insert_header("ETag", if_none_match.unwrap_or("\"v1\""));
    }
    // Note: wiremock labels string bodies `text/plain`; the mock must sign
    // exactly the header value wiremock will emit (see signed content-type
    // line below), so no explicit Content-Type override is inserted here.
    template
}

fn header_value(req: &Request, name: &str) -> String {
    req.headers
        .iter()
        .find(|(k, _)| k.as_str().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.to_str().map(|s| s.to_string()).unwrap_or_default())
        .unwrap_or_default()
}

fn authority_from_request(req: &Request) -> String {
    // RFC 9421 @authority equals the Host header exactly; req.url may carry
    // a rewritten host (wiremock normalizes to localhost), so never use it.
    let host = header_value(req, "Host");
    if host.is_empty() {
        authority_with_port(&req.url)
    } else {
        host
    }
}

#[tokio::test]
async fn submit_execution_accepts_signed_202() {
    let server = MockServer::start().await;
    let request_id = Uuid::new_v4();
    let message_id = Uuid::new_v4();
    let acceptance = json!({
        "message_id": message_id,
        "request_id": request_id,
        "execution_id": "11111111-1111-4111-8111-111111111111",
        "acceptance": "accepted",
        "accepted_at": "2026-11-25T12:00:00Z"
    });
    Mock::given(method("POST"))
        .and(path_regex("^/internal/sem/v1/executions$"))
        .respond_with(move |req: &Request| {
            let body = req.body.clone();
            signed_response_dynamic(
                202,
                &serde_json::to_string(&acceptance).unwrap(),
                &header_value(req, "Idempotency-Key"),
                "POST",
                &authority_from_request(req),
                req.url.path(),
                &body,
                None,
            )
        })
        .mount(&server)
        .await;

    let client = client(&server);
    let acceptance_envelope = client
        .submit_execution(SubmitExecutionRequest {
            request_id,
            message_id,
            correlation_id: None,
            payload: sample_execution_request(),
        })
        .await
        .expect("signed 202 must be accepted: {result:?}");
    assert_eq!(
        acceptance_envelope.execution_id,
        "11111111-1111-4111-8111-111111111111"
            .parse::<Uuid>()
            .unwrap()
    );
}

#[tokio::test]
async fn tampered_response_body_fails_closed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex("^/internal/sem/v1/executions$"))
        .respond_with(|req: &Request| {
            let body = req.body.clone();
            let signed = signed_response_dynamic(
                202,
                "{\"acceptance\":\"accepted\",\"execution_id\":\"11111111-1111-4111-8111-111111111111\",\"message_id\":\"22222222-2222-4222-8222-222222222222\",\"request_id\":\"33333333-3333-4333-8333-333333333333\",\"accepted_at\":\"2026-11-25T12:00:00Z\"}",
                &header_value(req, "Idempotency-Key"),
                "POST",
                &authority_from_request(req),
                req.url.path(),
                &body,
                None,
            );
            // Tamper after signing: body no longer matches the digest.
            signed.set_body_string("{\"acceptance\":\"accepted\",\"hacked\":true}")
        })
        .mount(&server)
        .await;

    let client = client(&server);
    let result = client
        .submit_execution(SubmitExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: sample_execution_request(),
        })
        .await;
    assert!(
        matches!(result, Err(SemSdkError::Protocol(_))),
        "a tampered 2xx body must be rejected as a protocol violation"
    );
}

#[tokio::test]
async fn unsigned_401_surfaces_as_unverified_pre_authentication() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401).set_body_string("unauthorized"))
        .mount(&server)
        .await;
    let client = client(&server);
    let result = client
        .submit_execution(SubmitExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: sample_execution_request(),
        })
        .await;
    assert!(matches!(
        result,
        Err(SemSdkError::UnverifiedPreAuthentication { status: 401 })
    ));
}

#[tokio::test]
async fn signed_409_binding_already_established_maps_to_fencing_conflict() {
    let server = MockServer::start().await;
    let request_id = Uuid::new_v4();
    let message_id = Uuid::new_v4();
    let execution_id: Uuid = "22222222-2222-4222-8222-222222222222".parse().unwrap();
    let release_id = Uuid::new_v4();

    let error_body = json!({
        "message_id": message_id,
        "in_reply_to": request_id,
        "error": {
            "code": "BINDING_ALREADY_ESTABLISHED",
            "class": "conflict",
            "retryable": false,
            "detail": "dispatch won against the unbound release; reconcile and re-release with the actual epoch",
            "execution_id": execution_id,
            "binding_epoch": 7
        }
    });
    Mock::given(method("POST"))
        .and(path_regex("/release$"))
        .respond_with(move |req: &Request| {
            let body = req.body.clone();
            signed_response_dynamic(
                409,
                &serde_json::to_string(&error_body).unwrap(),
                &header_value(req, "Idempotency-Key"),
                "POST",
                &authority_from_request(req),
                req.url.path(),
                &body,
                None,
            )
        })
        .mount(&server)
        .await;

    let client = client(&server);
    let result = client
        .request_release(ReleaseExecutionRequest {
            request_id,
            message_id,
            correlation_id: None,
            payload: ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
                execution_id,
                release_id,
                expected_binding: ExpectedBindingUnbound,
            }),
        })
        .await;
    match result {
        Err(SemSdkError::FencingConflict(FencingConflict::DispatchWins {
            actual_binding_epoch,
        })) => {
            assert_eq!(actual_binding_epoch, 7);
        }
        ref other => panic!("expected DispatchWins fencing conflict, got {other:?}"),
    }
}

#[tokio::test]
async fn conditional_read_304_returns_not_modified() {
    let server = MockServer::start().await;
    let request_id = Uuid::new_v4();
    let message_id = Uuid::new_v4();
    let execution_id: Uuid = "11111111-1111-4111-8111-111111111111"
        .parse::<Uuid>()
        .unwrap();
    let etag = "\"state-v1\"";

    Mock::given(method("GET"))
        .and(path_regex("^/internal/sem/v1/executions/[0-9a-f-]+$"))
        .respond_with(move |req: &Request| {
            let if_none_match = Some(header_value(req, "If-None-Match"));
            signed_response_dynamic(
                304,
                "",
                &header_value(req, "Idempotency-Key"),
                "GET",
                &authority_from_request(req),
                req.url.path(),
                b"",
                if_none_match.as_deref(),
            )
        })
        .mount(&server)
        .await;

    let client = client(&server);
    let result = client
        .get_execution(GetExecutionRequest {
            execution_id,
            request_id,
            message_id,
            condition: Some(etag.to_string()),
        })
        .await
        .expect("304 must read as NotModified: {result:?}");
    match result {
        ExecutionRead::NotModified { etag: returned } => assert_eq!(returned, etag),
        other => panic!("expected NotModified, got {other:?}"),
    }
}

#[tokio::test]
async fn timeout_after_transmission_is_outcome_unknown() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(|_: &Request| {
            ResponseTemplate::new(202).set_delay(Duration::from_millis(500))
        })
        .mount(&server)
        .await;

    let config = SemClientConfig {
        request_timeout: Duration::from_millis(50),
        ..test_config(url::Url::parse(&server.uri()).unwrap())
    };
    let client = SemClient::new(config).unwrap();
    let result = client
        .submit_execution(SubmitExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: sample_execution_request(),
        })
        .await;
    assert!(
        matches!(result, Err(SemSdkError::OutcomeUnknown)),
        "timeout must never classify as a definitive failure"
    );
}

#[tokio::test]
async fn unsigned_409_is_rejected_as_protocol_violation() {
    let server = MockServer::start().await;
    let execution_id: Uuid = "22222222-2222-4222-8222-222222222222".parse().unwrap();
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(409)
                .insert_header("Content-Type", "application/json")
                .set_body_string("{\"error\":{\"code\":\"X\"}}"),
        )
        .mount(&server)
        .await;
    let client = client(&server);
    let result = client
        .request_release(ReleaseExecutionRequest {
            request_id: Uuid::new_v4(),
            message_id: Uuid::new_v4(),
            correlation_id: None,
            payload: ExecutionReleaseRequest::Bound(BoundReleaseRequest {
                execution_id,
                release_id: Uuid::new_v4(),
                expected_binding: ExpectedBindingBound::Bound { binding_epoch: 1 },
                stop_policy: StopPolicy {
                    mode: StopPolicyMode::GracefulThenForce,
                    grace_period_seconds: 30,
                },
            }),
        })
        .await;
    assert!(
        matches!(result, Err(SemSdkError::Protocol(_))),
        "an unsigned authenticated error must fail closed"
    );
}

#[tokio::test]
async fn signed_404_maps_to_not_found() {
    let server = MockServer::start().await;
    let request_id = Uuid::new_v4();
    let message_id = Uuid::new_v4();
    let execution_id: Uuid = "99999999-9999-4999-8999-999999999999".parse().unwrap();
    let error_body = json!({
        "message_id": message_id,
        "in_reply_to": request_id,
        "error": {
            "code": "EXECUTION_UNKNOWN",
            "class": "protocol",
            "retryable": false,
            "detail": "execution identifier is unknown to SEM"
        }
    });
    Mock::given(method("GET"))
        .and(path_regex("^/internal/sem/v1/executions/[0-9a-f-]+$"))
        .respond_with(move |req: &Request| {
            signed_response_dynamic(
                404,
                &serde_json::to_string(&error_body).unwrap(),
                &header_value(req, "Idempotency-Key"),
                "GET",
                &authority_from_request(req),
                req.url.path(),
                b"",
                None,
            )
        })
        .mount(&server)
        .await;
    let client = client(&server);
    let result = client
        .get_execution(GetExecutionRequest {
            execution_id,
            request_id,
            message_id,
            condition: None,
        })
        .await;
    assert!(matches!(result, Err(SemSdkError::NotFound(_))));
}
