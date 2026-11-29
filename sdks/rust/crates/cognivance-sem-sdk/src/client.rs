//! The three-operation client. Async only; never owns a runtime, never
//! retries, never exposes a body before signature verification succeeds.

use std::sync::Arc;

use chrono::Utc;
use cognivance_sem_protocol::{
    ExecutionAcceptanceEnvelope, ExecutionReleaseRequest, ExecutionRequest,
    ExecutionSnapshotEnvelope, PlatformRequestEnvelope, ProtocolErrorEnvelope,
    ReleaseAcceptanceEnvelope, MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED,
    MESSAGE_TYPE_EXECUTION_REQUESTED, SCHEMA_VERSION_V1,
};
use uuid::Uuid;

use crate::config::SemClientConfig;
use crate::error::{FencingConflict, SemSdkError};
use crate::headers::*;
use crate::signing_api::{self as sa, HttpMessageSigner, HttpMessageVerifier};

/// Caller-supplied identities for `submit_execution`. The SDK never
/// generates a new `request_id` after an ambiguous result — a retry by
/// AI-PM must preserve the exact request identity and semantic body.
#[derive(Debug, Clone)]
pub struct SubmitExecutionRequest {
    /// `Idempotency-Key` and envelope `request_id`.
    pub request_id: Uuid,
    /// `X-SEM-Message-Id` and envelope `message_id`.
    pub message_id: Uuid,
    pub correlation_id: Option<Uuid>,
    pub payload: ExecutionRequest,
}

/// Caller-supplied identities for the read/reconciliation GET. The SDK does
/// not invent protocol identities.
#[derive(Debug, Clone)]
pub struct GetExecutionRequest {
    pub execution_id: Uuid,
    pub request_id: Uuid,
    pub message_id: Uuid,
    /// HTTP `If-None-Match` validator. A conditional retry/reconciliation
    /// must preserve the request identity and the exact value for that
    /// operation; the SDK never caches an ETag on the caller's behalf.
    pub condition: Option<String>,
}

/// Outcome of `get_execution`. `NotModified` carries the ETag (opaque; do
/// not normalize or reconstruct it).
#[derive(Debug, Clone)]
pub enum ExecutionRead {
    Modified {
        snapshot: ExecutionSnapshotEnvelope,
        etag: Option<String>,
    },
    NotModified {
        etag: String,
    },
}

#[derive(Debug, Clone)]
pub struct ReleaseExecutionRequest {
    pub request_id: Uuid,
    pub message_id: Uuid,
    pub correlation_id: Option<Uuid>,
    pub payload: ExecutionReleaseRequest,
}

pub struct SemClient {
    http: reqwest::Client,
    base_url: url::Url,
    signer: Arc<dyn HttpMessageSigner>,
    verifier: Arc<dyn HttpMessageVerifier>,
    max_response_bytes: usize,
}

impl SemClient {
    pub fn new(config: SemClientConfig) -> Result<Self, SemSdkError> {
        config.validate()?;
        // TLS verification is always on (native-tls default); there is no
        // API surface here to weaken it.
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .build()
            .map_err(|e| SemSdkError::Configuration(format!("reqwest client build failed: {e}")))?;
        Ok(Self {
            http,
            base_url: config.base_url,
            signer: config.request_signer,
            verifier: config.response_verifier,
            max_response_bytes: config.max_response_bytes,
        })
    }

    /// `POST /internal/sem/v1/executions` — durably submit an opaque
    /// execution request. 202 means SEM durably accepted; it does not mean a
    /// Runner was bound or a Harness started.
    pub async fn submit_execution(
        &self,
        request: SubmitExecutionRequest,
    ) -> Result<ExecutionAcceptanceEnvelope, SemSdkError> {
        let envelope = request_envelope(
            request.request_id,
            request.message_id,
            request.correlation_id,
            MESSAGE_TYPE_EXECUTION_REQUESTED,
            request.payload,
        );
        let path = "/internal/sem/v1/executions";
        let (outcome, request_context) = self.post_signed(path, &envelope).await?;
        match outcome.status {
            202 => {}
            401 | 413 => {
                return Err(SemSdkError::UnverifiedPreAuthentication {
                    status: outcome.status,
                })
            }
            _ => {
                return Err(self
                    .map_authenticated_error(outcome, &request_context, request.request_id)
                    .await);
            }
        }
        self.accept_json(outcome, &request_context, request.request_id)
            .await
    }

    /// `GET /internal/sem/v1/executions/{execution_id}` — read/reconcile SEM
    /// infrastructure state. A 404 is an unknown identifier, never an empty
    /// or queued execution.
    pub async fn get_execution(
        &self,
        request: GetExecutionRequest,
    ) -> Result<ExecutionRead, SemSdkError> {
        let path = format!("/internal/sem/v1/executions/{}", request.execution_id);
        let authority = authority_of(&self.base_url);
        let body = Vec::new();
        let content_digest = crate::signing::content_digest(&body);

        let mut covered = vec![
            (
                CONTENT_TYPE_HEADER.to_string(),
                CONTENT_TYPE_JSON.to_string(),
            ),
            (IDEMPOTENCY_KEY.to_string(), request.request_id.to_string()),
            (
                MESSAGE_ID_HEADER.to_string(),
                request.message_id.to_string(),
            ),
        ];
        let mut extra_headers = vec![
            (IDEMPOTENCY_KEY.to_string(), request.request_id.to_string()),
            (
                MESSAGE_ID_HEADER.to_string(),
                request.message_id.to_string(),
            ),
        ];
        if let Some(etag) = &request.condition {
            extra_headers.push((IF_NONE_MATCH_HEADER.to_string(), etag.clone()));
            covered.push((IF_NONE_MATCH_HEADER.to_string(), etag.clone()));
        }

        let request_context = sa::OutgoingRequestContext {
            method: "GET".to_string(),
            authority,
            path,
            covered_header_values: covered,
            body,
        };
        let outcome = self
            .send_signed(&request_context, extra_headers, &content_digest)
            .await?;
        match outcome.status {
            200 | 304 => {}
            401 | 413 => {
                return Err(SemSdkError::UnverifiedPreAuthentication {
                    status: outcome.status,
                });
            }
            _ => {
                return Err(self
                    .map_authenticated_error(outcome, &request_context, request.request_id)
                    .await);
            }
        }

        let status = outcome.status;
        let (headers, body) = self.read_verified(outcome, &request_context).await?;
        enforce_response_correlation(
            lookup(&headers, REQUEST_ID_RESPONSE_HEADER).as_deref(),
            request.request_id,
        )?;
        let etag = lookup(&headers, ETAG_HEADER);
        match status {
            304 => {
                let etag = etag.or(request.condition.clone()).ok_or_else(|| {
                    SemSdkError::Protocol("304 without ETag or If-None-Match".into())
                })?;
                Ok(ExecutionRead::NotModified { etag })
            }
            _ => {
                let snapshot: ExecutionSnapshotEnvelope = deserialize_verified(&body)?;
                Ok(ExecutionRead::Modified { snapshot, etag })
            }
        }
    }

    /// `POST /internal/sem/v1/executions/{execution_id}/release` — persist a
    /// binding-fenced release intent.
    pub async fn request_release(
        &self,
        request: ReleaseExecutionRequest,
    ) -> Result<ReleaseAcceptanceEnvelope, SemSdkError> {
        let envelope = request_envelope(
            request.request_id,
            request.message_id,
            request.correlation_id,
            MESSAGE_TYPE_EXECUTION_RELEASE_REQUESTED,
            request.payload,
        );
        let execution_id = match &envelope.payload {
            ExecutionReleaseRequest::Unbound(u) => u.execution_id,
            ExecutionReleaseRequest::Bound(b) => b.execution_id,
        };
        let path = format!("/internal/sem/v1/executions/{execution_id}/release");
        let (outcome, request_context) = self.post_signed(&path, &envelope).await?;
        match outcome.status {
            202 => {}
            401 | 413 => {
                return Err(SemSdkError::UnverifiedPreAuthentication {
                    status: outcome.status,
                })
            }
            _ => {
                return Err(self
                    .map_authenticated_error(outcome, &request_context, request.request_id)
                    .await);
            }
        }
        self.accept_json(outcome, &request_context, request.request_id)
            .await
    }

    // ------------------------------------------------------------------
    // shared plumbing
    // ------------------------------------------------------------------

    /// Builds the envelope, enforces local header/envelope agreement, signs
    /// and sends. Returns the raw response plus the exact request context
    /// (needed to verify the response binding).
    async fn post_signed<P: serde::Serialize>(
        &self,
        path: &str,
        envelope: &PlatformRequestEnvelope<P>,
    ) -> Result<(VerifiedOutcome, sa::OutgoingRequestContext), SemSdkError> {
        enforce_request_header_agreement(
            envelope.request_id,
            envelope.request_id,
            envelope.message_id,
            envelope.message_id,
        )?;
        let body = serde_json::to_vec(envelope)
            .map_err(|e| SemSdkError::Protocol(format!("envelope serialization failed: {e}")))?;
        let content_digest = crate::signing::content_digest(&body);
        let request_context = sa::OutgoingRequestContext {
            method: "POST".to_string(),
            authority: authority_of(&self.base_url),
            path: path.to_string(),
            covered_header_values: vec![
                (
                    CONTENT_TYPE_HEADER.to_string(),
                    CONTENT_TYPE_JSON.to_string(),
                ),
                (IDEMPOTENCY_KEY.to_string(), envelope.request_id.to_string()),
                (
                    MESSAGE_ID_HEADER.to_string(),
                    envelope.message_id.to_string(),
                ),
            ],
            body,
        };
        let extra_headers = vec![
            (IDEMPOTENCY_KEY.to_string(), envelope.request_id.to_string()),
            (
                MESSAGE_ID_HEADER.to_string(),
                envelope.message_id.to_string(),
            ),
        ];
        let outcome = self
            .send_signed(&request_context, extra_headers, &content_digest)
            .await?;
        Ok((outcome, request_context))
    }

    async fn send_signed(
        &self,
        request_context: &sa::OutgoingRequestContext,
        extra_headers: Vec<(String, String)>,
        content_digest: &str,
    ) -> Result<VerifiedOutcome, SemSdkError> {
        let signed = self.signer.sign_request(request_context)?;
        let url = format!(
            "{}{}",
            self.base_url.as_str().trim_end_matches('/'),
            request_context.path
        );
        let method = reqwest::Method::from_bytes(request_context.method.as_bytes())
            .map_err(|e| SemSdkError::Configuration(format!("invalid method: {e}")))?;
        let mut builder = self
            .http
            .request(method, &url)
            .header(CONTENT_TYPE_HEADER, CONTENT_TYPE_JSON)
            .header(CONTENT_DIGEST_HEADER, content_digest);
        for (name, value) in &extra_headers {
            builder = builder.header(name, value);
        }
        builder = builder.header(SIGNATURE_HEADER, signed.signature);
        builder = builder.header(SIGNATURE_INPUT_HEADER, signed.signature_input);
        let outcome = builder.body(request_context.body.clone()).send().await;
        match outcome {
            Ok(response) => {
                let status = response.status().as_u16();
                Ok(VerifiedOutcome { response, status })
            }
            Err(e) => Err(classify_transport_error(e)),
        }
    }

    /// Verifies signature + request binding and consumes the response into
    /// `(headers, body)`. Fail-closed on every integrity problem.
    async fn read_verified(
        &self,
        outcome: VerifiedOutcome,
        request_context: &sa::OutgoingRequestContext,
    ) -> Result<(Vec<(String, String)>, Vec<u8>), SemSdkError> {
        let header_names = [
            SIGNATURE_HEADER,
            SIGNATURE_INPUT_HEADER,
            CONTENT_DIGEST_HEADER,
            REQUEST_ID_RESPONSE_HEADER,
            ETAG_HEADER,
            CONTENT_TYPE_HEADER,
        ];
        let mut headers: Vec<(String, String)> = Vec::new();
        for name in header_names {
            if let Some(value) = outcome.response.headers().get(name) {
                let value = value
                    .to_str()
                    .map_err(|_| SemSdkError::Protocol(format!("non-ASCII {name} header")))?;
                headers.push((name.to_string(), value.to_string()));
            }
        }
        if outcome.response.content_length().unwrap_or(0) as usize > self.max_response_bytes {
            return Err(SemSdkError::Protocol(
                "response exceeds max_response_bytes".into(),
            ));
        }
        let body = match outcome.response.bytes().await {
            Ok(bytes) => bytes.to_vec(),
            // A partially-read body is indistinguishable from a failed one.
            Err(_) => return Err(SemSdkError::OutcomeUnknown),
        };
        if body.len() > self.max_response_bytes {
            return Err(SemSdkError::Protocol(
                "response body exceeds max_response_bytes".into(),
            ));
        }
        self.verifier
            .verify_response(&sa::IncomingResponseContext {
                status: outcome.status,
                response_headers: headers.clone(),
                body: body.clone(),
                request: request_context.clone(),
            })
            .map_err(fail_closed_verification)?;
        Ok((headers, body))
    }

    /// Deserialize a verified 2xx JSON body with strict typing.
    async fn accept_json<T: serde::de::DeserializeOwned>(
        &self,
        outcome: VerifiedOutcome,
        request_context: &sa::OutgoingRequestContext,
        request_id: Uuid,
    ) -> Result<T, SemSdkError> {
        let (headers, body) = self.read_verified(outcome, request_context).await?;
        enforce_response_correlation(
            lookup(&headers, REQUEST_ID_RESPONSE_HEADER).as_deref(),
            request_id,
        )?;
        deserialize_verified(&body)
    }

    /// Verifies a signed error response and maps it into the typed taxonomy.
    /// Always returns an error; the `Ok` variant is unreachable.
    async fn map_authenticated_error(
        &self,
        outcome: VerifiedOutcome,
        request_context: &sa::OutgoingRequestContext,
        request_id: Uuid,
    ) -> SemSdkError {
        let retry_after = outcome
            .response
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let status = outcome.status;
        let (headers, body) = match self.read_verified(outcome, request_context).await {
            Ok(pair) => pair,
            Err(e) => return e,
        };
        if let Err(e) = enforce_response_correlation(
            lookup(&headers, REQUEST_ID_RESPONSE_HEADER).as_deref(),
            request_id,
        ) {
            return e;
        }
        let envelope: ProtocolErrorEnvelope = match deserialize_verified(&body) {
            Ok(envelope) => envelope,
            Err(e) => return e,
        };
        match status {
            400 | 422 => SemSdkError::Validation(Box::new(envelope)),
            404 => SemSdkError::NotFound(Box::new(envelope)),
            409 => {
                if envelope.error.code == "BINDING_ALREADY_ESTABLISHED" {
                    match envelope.error.binding_epoch {
                        Some(epoch) => {
                            SemSdkError::FencingConflict(FencingConflict::DispatchWins {
                                actual_binding_epoch: epoch,
                            })
                        }
                        None => SemSdkError::Protocol(
                            "409 BINDING_ALREADY_ESTABLISHED without binding_epoch".to_string(),
                        ),
                    }
                } else {
                    SemSdkError::IdempotencyConflict(Box::new(envelope))
                }
            }
            412 => SemSdkError::FencingConflict(FencingConflict::StaleBindingEpoch),
            429 => SemSdkError::RateLimited {
                retry_after_seconds: retry_after,
            },
            500 | 502 | 503 | 504 => SemSdkError::TransientService(Box::new(envelope)),
            other => SemSdkError::Protocol(format!("unexpected authenticated status {other}")),
        }
    }
}

/// Raw response plus its status, kept together so the status is never read
/// after the response is consumed.
struct VerifiedOutcome {
    response: reqwest::Response,
    status: u16,
}

fn fail_closed_verification(e: SemSdkError) -> SemSdkError {
    match e {
        // A verifier-reported authentication failure on an authenticated
        // response is an integrity violation, not a client auth problem.
        SemSdkError::Authentication(_) => SemSdkError::Protocol(
            "response signature classified as authentication failure; treating as integrity violation"
                .to_string(),
        ),
        other => other,
    }
}

fn request_envelope<P: serde::Serialize>(
    request_id: Uuid,
    message_id: Uuid,
    correlation_id: Option<Uuid>,
    message_type: &str,
    payload: P,
) -> PlatformRequestEnvelope<P> {
    PlatformRequestEnvelope {
        message_id,
        request_id,
        schema_version: SCHEMA_VERSION_V1,
        message_type: message_type.to_string(),
        occurred_at: Utc::now(),
        correlation_id,
        payload,
    }
}

fn deserialize_verified<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, SemSdkError> {
    serde_json::from_slice(body)
        .map_err(|e| SemSdkError::Protocol(format!("schema-invalid body: {e}")))
}

fn lookup(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn authority_of(base_url: &url::Url) -> String {
    match base_url.port() {
        Some(port) => format!("{}:{}", base_url.host_str().unwrap_or_default(), port),
        None => base_url.host_str().unwrap_or_default().to_string(),
    }
}

fn classify_transport_error(e: reqwest::Error) -> SemSdkError {
    // Timeout or any mid-flight failure after the request may have been
    // received: the outcome at SEM is unknown and must never be guessed.
    if e.is_timeout() {
        return SemSdkError::OutcomeUnknown;
    }
    if e.is_connect() {
        return SemSdkError::Transport(format!("connect failure: {e}"));
    }
    if e.is_request() {
        return SemSdkError::Transport(format!("request build/transport failure: {e}"));
    }
    if e.is_decode() {
        return SemSdkError::Protocol(format!("response decode failure: {e}"));
    }
    SemSdkError::OutcomeUnknown
}
