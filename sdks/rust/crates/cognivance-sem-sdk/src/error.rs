//! Error taxonomy — the twelve typed categories of D-12 §5. The SDK must
//! never collapse a timeout, malformed response or bad signature into a
//! definitive protocol failure: timeouts after transmission are
//! [`SemSdkError::OutcomeUnknown`], signature/shape problems are
//! [`SemSdkError::Protocol`], and unsigned pre-authentication responses are
//! [`SemSdkError::UnverifiedPreAuthentication`].

use cognivance_sem_protocol::ProtocolErrorEnvelope;

/// Typed fencing conflict. Never transiently retryable: AI-PM must reconcile
/// current infrastructure state and make a new business decision before
/// issuing a new request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FencingConflict {
    /// 409 `BINDING_ALREADY_ESTABLISHED`: dispatch won against an
    /// `expected_binding = unbound` release. Carries the actual current
    /// binding epoch; AI-PM reconciles and re-releases with the bound form.
    DispatchWins { actual_binding_epoch: u64 },
    /// 412: the supplied `binding_epoch` does not match the current binding.
    /// Never retry with a modified epoch inside the same request identity.
    StaleBindingEpoch,
}

#[derive(Debug, thiserror::Error)]
pub enum SemSdkError {
    /// Invalid client configuration (bad base_url, zero timeout, scheme
    /// mismatch, missing signer/verifier).
    #[error("configuration error: {0}")]
    Configuration(String),
    /// Signed response classified as an authentication failure by SEM.
    #[error("authentication rejected by SEM")]
    Authentication(Box<ProtocolErrorEnvelope>),
    /// 401 / early-413 responses that arrive before authentication completes.
    /// Deliberately surfaced *unverified*: their bodies are not protocol
    /// evidence and must never be trusted.
    #[error(
        "unverified pre-authentication response (status {status}); body is not protocol evidence"
    )]
    UnverifiedPreAuthentication { status: u16 },
    /// Any integrity failure: missing/invalid signature on an authenticated
    /// response, unverifiable digest, schema-invalid body, oversized body,
    /// or request-context binding mismatch. Fail closed.
    #[error("protocol violation: {0}")]
    Protocol(String),
    /// Signed 400/422: structurally invalid or protocol-invariant-violating
    /// request. Retrying unchanged will fail again.
    #[error("request rejected by SEM: {}", detail(.0))]
    Validation(Box<ProtocolErrorEnvelope>),
    /// Signed 409 idempotency conflict: same key reused with different body.
    #[error("idempotency conflict")]
    IdempotencyConflict(Box<ProtocolErrorEnvelope>),
    /// Typed fencing conflict (409 BINDING_ALREADY_ESTABLISHED / 412).
    #[error("fencing conflict: {0:?}")]
    FencingConflict(FencingConflict),
    /// Signed 404: the execution identifier is unknown to SEM. Never
    /// translated into an empty/queued execution.
    #[error("execution unknown to SEM")]
    NotFound(Box<ProtocolErrorEnvelope>),
    /// Signed 429 with Retry-After (seconds). The SDK does not retry.
    #[error("rate limited; retry after {retry_after_seconds:?}s")]
    RateLimited { retry_after_seconds: Option<u64> },
    /// Signed retryable 5xx: transient service failure. A retry (an AI-PM
    /// decision) must reuse the exact request identity.
    #[error("transient SEM failure: {}", detail(.0))]
    TransientService(Box<ProtocolErrorEnvelope>),
    /// Transport failure that occurred *before* the request could have been
    /// received (e.g. DNS/connect errors). Safe to classify locally.
    #[error("transport failure: {0}")]
    Transport(String),
    /// Post-transmission ambiguity: timeout, connection reset mid-flight, or
    /// any state where SEM may have durably processed the request. Callers
    /// must reconcile (e.g. `get_execution`) instead of guessing; the SDK
    /// never guesses on the caller's behalf.
    #[error("outcome unknown after transmission; reconcile via get_execution")]
    OutcomeUnknown,
}

fn detail(envelope: &ProtocolErrorEnvelope) -> &str {
    &envelope.error.detail
}
