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
    pub method: &'static str,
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
