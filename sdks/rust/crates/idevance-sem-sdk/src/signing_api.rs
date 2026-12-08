//! Signing/verification seams (D-12 §4). Traits live here so the base crate
//! carries zero crypto dependencies; the reference Ed25519/RFC 9421/9530
//! implementation ships behind the `sign-ed25519` feature
//! (`crate::signing`). The embedding application may also supply its own
//! implementations (e.g. an HSM-backed signer).

use crate::error::SemSdkError;

/// Everything the signer needs to produce `Signature` / `Signature-Input`
/// headers for one outgoing request.
#[derive(Debug, Clone)]
pub struct OutgoingRequestContext {
    pub method: String,
    pub authority: String,
    pub path: String,
    /// Ordered `(header_name, header_value)` pairs covered by the profile.
    /// Order matters: it defines the signature-base line order.
    pub covered_header_values: Vec<(String, String)>,
    /// Exact request body bytes (already serialized).
    pub body: Vec<u8>,
}

/// `Signature` and `Signature-Input` header values, ready to attach.
#[derive(Debug, Clone)]
pub struct SignedHeaders {
    pub signature: String,
    pub signature_input: String,
}

/// Everything the verifier needs to verify one response against its
/// originating request (the RFC 9421 response profile binds both).
#[derive(Debug, Clone)]
pub struct IncomingResponseContext {
    pub status: u16,
    /// Raw response header values (`Signature`, `Signature-Input`,
    /// `Content-Digest`, `X-SEM-Request-Id`, `ETag`, `Content-Type`), in
    /// profile order for covered components.
    pub response_headers: Vec<(String, String)>,
    /// Raw response body bytes (verbatim).
    pub body: Vec<u8>,
    /// The originating request context (method/authority/path and the
    /// request-side covered headers incl. its `Content-Digest`).
    pub request: OutgoingRequestContext,
}

pub trait HttpMessageSigner: Send + Sync {
    fn sign_request(&self, context: &OutgoingRequestContext) -> Result<SignedHeaders, SemSdkError>;
}

/// Verification success marker: the response is authentic and bound to the
/// exact request context.
pub struct VerifiedResponse;

pub trait HttpMessageVerifier: Send + Sync {
    /// Must fail closed: any missing signature, unknown key, bad digest,
    /// expired params or context mismatch is an error. Callers must not read
    /// or expose the body before this returns `Ok`.
    fn verify_response(
        &self,
        context: &IncomingResponseContext,
    ) -> Result<VerifiedResponse, SemSdkError>;
}

/// Everything the verifier needs to authenticate one incoming request
/// (server side of the D-04 request profile).
#[derive(Debug, Clone)]
pub struct IncomingRequestContext {
    pub method: String,
    pub authority: String,
    pub path: String,
    /// Raw request header values (`Signature`, `Signature-Input`,
    /// `Content-Digest`, `Content-Type`, `Idempotency-Key`,
    /// `X-SEM-Message-ID`, optional `If-None-Match`).
    pub request_headers: Vec<(String, String)>,
    /// Raw request body bytes (verbatim, before any parsing).
    pub body: Vec<u8>,
}

/// Verification success: the request is authentic under the resolved key.
pub struct VerifiedRequest {
    pub key_id: String,
}

/// Server-side counterpart of [`HttpMessageVerifier`]: authenticates incoming
/// platform requests before any body parsing. Fail-closed on every mismatch.
pub trait HttpRequestVerifier: Send + Sync {
    fn verify_request(
        &self,
        context: &IncomingRequestContext,
    ) -> Result<VerifiedRequest, SemSdkError>;
}

/// Everything the server needs to produce signed response headers for the
/// response to one verified request (D-04 response profile binds both sides).
#[derive(Debug, Clone)]
pub struct OutgoingResponseContext {
    pub status: u16,
    /// Exact response body bytes about to be sent.
    pub body: Vec<u8>,
    /// Response `Content-Type` (ignored for 304, which carries `etag`).
    pub content_type: String,
    /// `ETag` value for 304 responses.
    pub etag: Option<String>,
    /// `X-SEM-Request-Id` response value — must echo the request's
    /// `Idempotency-Key` (client-side correlation is enforced).
    pub request_id: String,
    /// The verified originating request (source of the `;req` components).
    pub request: IncomingRequestContext,
}

/// Signed response header values, ready to attach in profile order.
pub struct SignedResponseParts {
    /// `X-SEM-Request-Id` (server-generated correlation id).
    pub request_id: String,
    pub content_digest: String,
    pub signature: String,
    pub signature_input: String,
    /// Present unless status is 304.
    pub content_type: Option<String>,
    /// Present only for 304.
    pub etag: Option<String>,
}
