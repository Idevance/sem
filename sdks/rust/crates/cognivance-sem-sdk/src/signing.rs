//! Reference RFC 9421 (HTTP Message Signatures) + RFC 9530 (Content-Digest)
//! implementation over Ed25519, following the D-04 draft profile pinned by
//! `crypto-vectors-v1.json` (profile `D04-SEC-01-draft-test-vectors-v1`).
//! The vectors are the executable spec of this module.
//!
//! Profile (draft, pending ratification):
//! - request covered components, in order:
//!   `@method`, `@authority`, `@path`, `content-digest;sf`, `content-type`,
//!   `idempotency-key`, `x-sem-message-id` — plus `if-none-match` when the
//!   request carries one (skeleton assumption; not yet vector-pinned);
//! - response covered components, in order:
//!   `@status`, `content-digest;sf`, `x-sem-request-id`,
//!   [`content-type` | `etag` for 304],
//!   `@method;req`, `@authority;req`, `@path;req`, `content-digest;req;sf`
//!   — plus `if-none-match;req` for 304 responses;
//! - signature params: `created`, `expires`, `nonce`, `keyid`,
//!   `alg="ed25519"`.
//!
//! Fail-closed rules: missing/unknown/expired signatures, digest mismatch,
//! profile mismatch and key-resolution failure are all hard errors. Private
//! key material never appears in `Debug` output.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::engine::general_purpose::{
    STANDARD as BASE64, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::SemSdkError;
use crate::headers::{
    CONTENT_DIGEST_HEADER, CONTENT_TYPE_HEADER, ETAG_HEADER, IDEMPOTENCY_KEY, IF_NONE_MATCH_HEADER,
    MESSAGE_ID_HEADER, REQUEST_ID_RESPONSE_HEADER, SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER,
};
use crate::signing_api::{
    HttpMessageSigner, HttpMessageVerifier, HttpRequestVerifier, IncomingRequestContext,
    IncomingResponseContext, OutgoingRequestContext, OutgoingResponseContext, SignedHeaders,
    SignedResponseParts, VerifiedRequest, VerifiedResponse,
};

pub const ALG_ED25519: &str = "ed25519";
/// Signature lifetime used by the reference signer (`created + 60s`).
pub const DEFAULT_SIGNATURE_TTL_SECONDS: u64 = 60;

// ---------------------------------------------------------------------------
// RFC 9530 Content-Digest
// ---------------------------------------------------------------------------

/// Builds the D-04 `Content-Digest` value for a body. The trailing `=` of
/// the 44-character base64 encoding is the base64 padding itself, so the
/// format is `sha-256=:<padded base64>:` (per the pinned vectors).
pub fn content_digest(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    format!("sha-256=:{}:", BASE64.encode(digest))
}

/// Decodes key material in any of the base64 variants the D-04 vectors and
/// deployments mix (std padded, url-safe, unpadded).
pub fn decode_key_base64(value: &str) -> Result<Vec<u8>, SemSdkError> {
    for engine in [&BASE64, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(value.trim()) {
            return Ok(bytes);
        }
    }
    Err(SemSdkError::Configuration(
        "key material is not valid base64".into(),
    ))
}

/// Verifies a `Content-Digest` header value against body bytes. Fails closed
/// on any mismatch.
pub fn verify_content_digest(header_value: &str, body: &[u8]) -> Result<(), SemSdkError> {
    let expected = content_digest(body);
    if header_value != expected {
        return Err(SemSdkError::Protocol(format!(
            "content-digest mismatch: header {header_value} does not cover the received body"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// covered-component model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Component {
    Method,
    Authority,
    Path,
    Status,
    /// Response-side header component (`;sf` flag on content-digest).
    ResHeader {
        name: String,
        sf: bool,
    },
    /// Request-derived component bound into a response signature (`;req`).
    ReqMethod,
    ReqAuthority,
    ReqPath,
    ReqHeader {
        name: String,
        sf: bool,
    },
}

impl Component {
    /// `"name";req;sf` — quotes around the identifier, semicolon parameters
    /// outside, in RFC order (`;req` then `;sf`).
    fn id(&self) -> String {
        // RFC 9421 component identifiers are lowercase, independently of the
        // on-wire header casing used for value lookup.
        let (identifier, params) = match self {
            Component::Method => ("@method".to_string(), ""),
            Component::Authority => ("@authority".to_string(), ""),
            Component::Path => ("@path".to_string(), ""),
            Component::Status => ("@status".to_string(), ""),
            Component::ResHeader { name, sf } => {
                (name.to_ascii_lowercase(), if *sf { ";sf" } else { "" })
            }
            Component::ReqMethod => ("@method".to_string(), ";req"),
            Component::ReqAuthority => ("@authority".to_string(), ";req"),
            Component::ReqPath => ("@path".to_string(), ";req"),
            Component::ReqHeader { name, sf } => (
                name.to_ascii_lowercase(),
                if *sf { ";req;sf" } else { ";req" },
            ),
        };
        format!("\"{identifier}\"{params}")
    }
}

/// `( “id” “id”;sf … )` covered-component list as it appears in
/// `Signature-Input` and inside `@signature-params`.
fn covered_list(components: &[Component]) -> String {
    let ids: Vec<String> = components.iter().map(|c| c.id()).collect();
    format!("({})", ids.join(" "))
}

#[derive(Debug, Clone)]
pub struct SignatureParams {
    pub created: u64,
    pub expires: u64,
    pub nonce: String,
    pub key_id: String,
    pub alg: String,
}

/// Canonical `@signature-params` value (covered list + parameters).
fn signature_params_value(components: &[Component], params: &SignatureParams) -> String {
    format!(
        "{};created={};expires={};nonce=\"{}\";keyid=\"{}\";alg=\"{}\"",
        covered_list(components),
        params.created,
        params.expires,
        params.nonce,
        params.key_id,
        params.alg
    )
}

/// D-04 request profile covered components.
fn request_profile(if_none_match: Option<&str>) -> Vec<Component> {
    let mut components = vec![
        Component::Method,
        Component::Authority,
        Component::Path,
        Component::ResHeader {
            name: CONTENT_DIGEST_HEADER.to_string(),
            sf: true,
        },
        Component::ResHeader {
            name: CONTENT_TYPE_HEADER.to_string(),
            sf: false,
        },
        Component::ResHeader {
            name: IDEMPOTENCY_KEY.to_string(),
            sf: false,
        },
        Component::ResHeader {
            name: MESSAGE_ID_HEADER.to_string(),
            sf: false,
        },
    ];
    if if_none_match.is_some() {
        components.push(Component::ResHeader {
            name: IF_NONE_MATCH_HEADER.to_string(),
            sf: false,
        });
    }
    components
}

/// D-04 response profile covered components. For 304 the response-side
/// `content-type` slot is replaced by `etag` and `if-none-match;req` is
/// appended (per the `http_304` vector).
fn response_profile(is_304: bool) -> Vec<Component> {
    let mut components = vec![
        Component::Status,
        Component::ResHeader {
            name: CONTENT_DIGEST_HEADER.to_string(),
            sf: true,
        },
        Component::ResHeader {
            name: REQUEST_ID_RESPONSE_HEADER.to_string(),
            sf: false,
        },
    ];
    if is_304 {
        components.push(Component::ResHeader {
            name: ETAG_HEADER.to_string(),
            sf: false,
        });
    } else {
        components.push(Component::ResHeader {
            name: CONTENT_TYPE_HEADER.to_string(),
            sf: false,
        });
    }
    components.extend([
        Component::ReqMethod,
        Component::ReqAuthority,
        Component::ReqPath,
        Component::ReqHeader {
            name: CONTENT_DIGEST_HEADER.to_string(),
            sf: true,
        },
    ]);
    if is_304 {
        components.push(Component::ReqHeader {
            name: IF_NONE_MATCH_HEADER.to_string(),
            sf: false,
        });
    }
    components
}

/// One signature-base line. `id` already carries its quotes.
fn base_line(id: &str, value: &str) -> String {
    format!("{id}: {value}")
}

fn request_base(
    context: &OutgoingRequestContext,
    components: &[Component],
    params_value: &str,
) -> String {
    let mut lines = Vec::new();
    for component in components {
        let value = match component {
            Component::Method | Component::ReqMethod => context.method.to_string(),
            Component::Authority | Component::ReqAuthority => context.authority.clone(),
            Component::Path | Component::ReqPath => context.path.clone(),
            Component::ResHeader { name, .. } => match name.as_str() {
                // The digest component always covers the exact bytes being
                // sent; computing it here cannot disagree with the header.
                CONTENT_DIGEST_HEADER => content_digest(&context.body),
                _ => header_value(&context.covered_header_values, name).unwrap_or_default(),
            },
            Component::ReqHeader { name, .. } => match name.as_str() {
                CONTENT_DIGEST_HEADER => content_digest(&context.body),
                _ => header_value(&context.covered_header_values, name).unwrap_or_default(),
            },
            Component::Status => unreachable!("status is response-only"),
        };
        lines.push(base_line(&component.id(), &value));
    }
    lines.push(format!("\"@signature-params\": {params_value}"));
    lines.join("\n")
}

fn response_base(
    context: &IncomingResponseContext,
    components: &[Component],
    params_value: &str,
) -> Result<String, SemSdkError> {
    let mut lines = Vec::new();
    for component in components {
        let value = match component {
            Component::Status => context.status.to_string(),
            Component::ResHeader { name, .. } => header_value(&context.response_headers, name)
                .ok_or_else(|| {
                    SemSdkError::Protocol(format!("response is missing covered header {name}"))
                })?,
            Component::ReqMethod => context.request.method.to_string(),
            Component::ReqAuthority => context.request.authority.clone(),
            Component::ReqPath => context.request.path.clone(),
            Component::ReqHeader { name, .. } => match name.as_str() {
                // The request-side digest is recomputed from the exact
                // request bytes this client sent.
                CONTENT_DIGEST_HEADER => content_digest(&context.request.body),
                _ => {
                    header_value(&context.request.covered_header_values, name).ok_or_else(|| {
                        SemSdkError::Protocol(format!(
                            "originating request is missing covered header {name}"
                        ))
                    })?
                }
            },
            _ => unreachable!("request-only components in response profile"),
        };
        lines.push(base_line(&component.id(), &value));
    }
    lines.push(format!("\"@signature-params\": {params_value}"));
    Ok(lines.join("\n"))
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

// ---------------------------------------------------------------------------
// peer key resolution
// ---------------------------------------------------------------------------

/// Resolves a `keyid` from a `Signature-Input` to a verifying key. AI-PM
/// supplies the production implementation (key service / config); this crate
/// ships a static map for tests and small deployments.
pub trait PeerKeyResolver: Send + Sync {
    fn resolve(&self, key_id: &str) -> Result<VerifyingKey, SemSdkError>;
}

/// Static keyid → public-key map. Public keys are raw 32-byte Ed25519
/// public keys, base64 (std, padded) encoded.
#[derive(Clone, Default)]
pub struct StaticPeerKeys {
    keys: BTreeMap<String, VerifyingKey>,
}

impl StaticPeerKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_base64(
        &mut self,
        key_id: &str,
        public_key_base64: &str,
    ) -> Result<(), SemSdkError> {
        let bytes = decode_key_base64(public_key_base64)
            .map_err(|e| SemSdkError::Configuration(format!("peer key {key_id}: {e}")))?;
        let key =
            VerifyingKey::from_bytes(bytes.as_slice().try_into().map_err(|_| {
                SemSdkError::Configuration(format!("peer key {key_id}: not 32 bytes"))
            })?)
            .map_err(|e| SemSdkError::Configuration(format!("peer key {key_id}: {e}")))?;
        self.keys.insert(key_id.to_string(), key);
        Ok(())
    }
}

impl PeerKeyResolver for StaticPeerKeys {
    fn resolve(&self, key_id: &str) -> Result<VerifyingKey, SemSdkError> {
        self.keys.get(key_id).copied().ok_or_else(|| {
            SemSdkError::Protocol(format!("unknown or untrusted signature keyid {key_id:?}"))
        })
    }
}

// ---------------------------------------------------------------------------
// request signer
// ---------------------------------------------------------------------------

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;
type NonceProvider = Arc<dyn Fn() -> String + Send + Sync>;

/// Ed25519 request signer implementing the D-04 request profile. Holds the
/// AI-PM-side signing key. `Debug` output never contains key material.
pub struct Ed25519RequestSigner {
    key: SigningKey,
    key_id: String,
    clock: Clock,
    nonce: NonceProvider,
}

impl std::fmt::Debug for Ed25519RequestSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519RequestSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl Ed25519RequestSigner {
    pub fn new(signing_key_base64: &str, key_id: &str) -> Result<Self, SemSdkError> {
        let seed = decode_key_base64(signing_key_base64)?;
        let key =
            SigningKey::from_bytes(seed.as_slice().try_into().map_err(|_| {
                SemSdkError::Configuration("signing key must be 32 bytes".to_string())
            })?);
        Ok(Self {
            key,
            key_id: key_id.to_string(),
            clock: Arc::new(default_unix_time),
            nonce: Arc::new(random_nonce),
        })
    }

    /// Overrides the clock (unix seconds). For deterministic tests.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the nonce provider. For deterministic tests.
    pub fn with_nonce_provider(mut self, nonce: NonceProvider) -> Self {
        self.nonce = nonce;
        self
    }
}

fn default_unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn random_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    STANDARD_NO_PAD.encode(bytes)
}

impl HttpMessageSigner for Ed25519RequestSigner {
    fn sign_request(&self, context: &OutgoingRequestContext) -> Result<SignedHeaders, SemSdkError> {
        let if_none_match = header_value(&context.covered_header_values, IF_NONE_MATCH_HEADER);
        let components = request_profile(if_none_match.as_deref());
        let created = (self.clock)();
        let params = SignatureParams {
            created,
            expires: created.saturating_add(DEFAULT_SIGNATURE_TTL_SECONDS),
            nonce: (self.nonce)(),
            key_id: self.key_id.clone(),
            alg: ALG_ED25519.to_string(),
        };
        let params_value = signature_params_value(&components, &params);
        let base = request_base(context, &components, &params_value);
        let signature = self.key.sign(base.as_bytes());
        Ok(SignedHeaders {
            signature: BASE64.encode(signature.to_bytes()),
            signature_input: params_value,
        })
    }
}

// ---------------------------------------------------------------------------
// response verifier
// ---------------------------------------------------------------------------

/// Ed25519 response verifier implementing the D-04 response profile.
/// Fails closed on every integrity problem.
pub struct Ed25519ResponseVerifier {
    keys: Arc<dyn PeerKeyResolver>,
    clock: Clock,
}

impl std::fmt::Debug for Ed25519ResponseVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519ResponseVerifier")
            .finish_non_exhaustive()
    }
}

impl Ed25519ResponseVerifier {
    pub fn new(keys: Arc<dyn PeerKeyResolver>) -> Self {
        Self {
            keys,
            clock: Arc::new(default_unix_time),
        }
    }

    /// Overrides the clock (unix seconds). For deterministic tests.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }
}

impl HttpMessageVerifier for Ed25519ResponseVerifier {
    fn verify_response(
        &self,
        context: &IncomingResponseContext,
    ) -> Result<VerifiedResponse, SemSdkError> {
        let signature_b64 =
            header_value(&context.response_headers, SIGNATURE_HEADER).ok_or_else(|| {
                SemSdkError::Protocol("response missing Signature header".to_string())
            })?;
        let signature_input = header_value(&context.response_headers, SIGNATURE_INPUT_HEADER)
            .ok_or_else(|| {
                SemSdkError::Protocol("response missing Signature-Input header".to_string())
            })?;

        let params = parse_signature_params(&signature_input)?;
        if params.alg != ALG_ED25519 {
            return Err(SemSdkError::Protocol(format!(
                "unsupported signature alg {:?}",
                params.alg
            )));
        }
        let now = (self.clock)();
        if params.expires < now {
            return Err(SemSdkError::Protocol(
                "signature params expired".to_string(),
            ));
        }
        if params.created > now.saturating_add(60) {
            return Err(SemSdkError::Protocol(
                "signature params created in the future".to_string(),
            ));
        }

        let is_304 = context.status == 304;
        let components = response_profile(is_304);

        // The header must be byte-identical to the canonical reconstruction:
        // any covered-component or parameter difference is a profile
        // violation, and the base is built from the canonical value.
        let canonical_params = signature_params_value(&components, &params);
        if signature_input != canonical_params {
            return Err(SemSdkError::Protocol(format!(
                "Signature-Input does not match the D-04 response profile: got {signature_input}, expected {canonical_params}"
            )));
        }

        // The response digest must cover the exact received body bytes.
        let response_digest = header_value(&context.response_headers, CONTENT_DIGEST_HEADER)
            .ok_or_else(|| {
                SemSdkError::Protocol("response missing Content-Digest header".to_string())
            })?;
        verify_content_digest(&response_digest, &context.body)?;

        let base = response_base(context, &components, &canonical_params)?;
        let key = self.keys.resolve(&params.key_id)?;
        let signature_bytes = BASE64
            .decode(signature_b64.trim())
            .map_err(|e| SemSdkError::Protocol(format!("Signature header is not base64: {e}")))?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|e| SemSdkError::Protocol(format!("Signature header is not 64 bytes: {e}")))?;
        key.verify(base.as_bytes(), &signature).map_err(|_| {
            SemSdkError::Protocol("response signature verification failed".to_string())
        })?;
        Ok(VerifiedResponse)
    }
}

// ---------------------------------------------------------------------------
// server-side request verification (mirror of Ed25519ResponseVerifier)
// ---------------------------------------------------------------------------

/// Server-side authenticator for platform requests under the D-04 request
/// profile. Mirrors [`Ed25519ResponseVerifier`] fail-closed rules: missing or
/// unparsable signature, unsupported alg, expired/forever-future params,
/// profile-byte mismatch, digest mismatch, unknown key or bad Ed25519
/// signature are all hard errors, and the body must not be trusted before
/// [`Ed25519RequestVerifier::verify_request`] returns `Ok`.
pub struct Ed25519RequestVerifier {
    keys: Arc<dyn PeerKeyResolver>,
    clock: Clock,
}

impl Ed25519RequestVerifier {
    pub fn new(keys: Arc<dyn PeerKeyResolver>) -> Self {
        Self {
            keys,
            clock: Arc::new(default_unix_time),
        }
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }
}

impl HttpRequestVerifier for Ed25519RequestVerifier {
    fn verify_request(
        &self,
        context: &IncomingRequestContext,
    ) -> Result<VerifiedRequest, SemSdkError> {
        let signature_b64 = header_value(&context.request_headers, SIGNATURE_HEADER)
            .ok_or_else(|| SemSdkError::Protocol("request missing Signature header".to_string()))?;
        let signature_input = header_value(&context.request_headers, SIGNATURE_INPUT_HEADER)
            .ok_or_else(|| {
                SemSdkError::Protocol("request missing Signature-Input header".to_string())
            })?;

        let params = parse_signature_params(&signature_input)?;
        if params.alg != ALG_ED25519 {
            return Err(SemSdkError::Protocol(format!(
                "unsupported signature alg {:?}",
                params.alg
            )));
        }
        let now = (self.clock)();
        if params.expires < now {
            return Err(SemSdkError::Protocol(
                "signature params expired".to_string(),
            ));
        }
        if params.created > now.saturating_add(60) {
            return Err(SemSdkError::Protocol(
                "signature params created in the future".to_string(),
            ));
        }

        let if_none_match = header_value(&context.request_headers, IF_NONE_MATCH_HEADER);
        let components = request_profile(if_none_match.as_deref());

        // Byte-identical canonical reconstruction: any covered-component or
        // parameter difference is a profile violation.
        let canonical_params = signature_params_value(&components, &params);
        if signature_input != canonical_params {
            return Err(SemSdkError::Protocol(format!(
                "Signature-Input does not match the D-04 request profile: got {signature_input}, expected {canonical_params}"
            )));
        }

        // The request digest must cover the exact received body bytes.
        let request_digest = header_value(&context.request_headers, CONTENT_DIGEST_HEADER)
            .ok_or_else(|| {
                SemSdkError::Protocol("request missing Content-Digest header".to_string())
            })?;
        verify_content_digest(&request_digest, &context.body)?;

        let base = server_request_base(context, &components, &canonical_params)?;
        let key = self.keys.resolve(&params.key_id)?;
        let signature_bytes = BASE64
            .decode(signature_b64.trim())
            .map_err(|e| SemSdkError::Protocol(format!("Signature header is not base64: {e}")))?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|e| SemSdkError::Protocol(format!("Signature header is not 64 bytes: {e}")))?;
        key.verify(base.as_bytes(), &signature).map_err(|_| {
            SemSdkError::Protocol("request signature verification failed".to_string())
        })?;
        Ok(VerifiedRequest {
            key_id: params.key_id,
        })
    }
}

/// Server-side response signer: mirror of [`Ed25519RequestSigner`], producing
/// the D-04 response profile headers a [`Ed25519ResponseVerifier`] client will
/// accept. The response base binds the received request (via the `;req`
/// components), so the caller must pass the verified request context back in.
pub struct Ed25519ResponseSigner {
    key: SigningKey,
    key_id: String,
    clock: Clock,
    nonce: NonceProvider,
}

impl std::fmt::Debug for Ed25519ResponseSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519ResponseSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl Ed25519ResponseSigner {
    pub fn new(signing_key_base64: &str, key_id: &str) -> Result<Self, SemSdkError> {
        let seed = decode_key_base64(signing_key_base64)?;
        let key =
            SigningKey::from_bytes(seed.as_slice().try_into().map_err(|_| {
                SemSdkError::Configuration("signing key must be 32 bytes".to_string())
            })?);
        Ok(Self {
            key,
            key_id: key_id.to_string(),
            clock: Arc::new(default_unix_time),
            nonce: Arc::new(random_nonce),
        })
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_nonce_provider(mut self, nonce: NonceProvider) -> Self {
        self.nonce = nonce;
        self
    }

    pub fn sign_response(
        &self,
        context: &OutgoingResponseContext,
    ) -> Result<SignedResponseParts, SemSdkError> {
        let is_304 = context.status == 304;
        let components = response_profile(is_304);
        let created = (self.clock)();
        let params = SignatureParams {
            created,
            expires: created.saturating_add(DEFAULT_SIGNATURE_TTL_SECONDS),
            nonce: (self.nonce)(),
            key_id: self.key_id.clone(),
            alg: ALG_ED25519.to_string(),
        };
        let params_value = signature_params_value(&components, &params);

        let request_id = context.request_id.clone();
        let content_digest_value = content_digest(&context.body);
        let etag = if is_304 { context.etag.clone() } else { None };
        let content_type = if is_304 {
            None
        } else {
            Some(context.content_type.clone())
        };

        // Assemble the header set the client will receive, in profile order,
        // then reuse the shared response base builder over it.
        let mut response_headers = vec![
            (
                CONTENT_DIGEST_HEADER.to_string(),
                content_digest_value.clone(),
            ),
            (REQUEST_ID_RESPONSE_HEADER.to_string(), request_id.clone()),
        ];
        if is_304 {
            response_headers.push((
                ETAG_HEADER.to_string(),
                etag.clone().ok_or_else(|| {
                    SemSdkError::Protocol("304 response requires an ETag".to_string())
                })?,
            ));
        } else {
            response_headers.push((
                CONTENT_TYPE_HEADER.to_string(),
                content_type.clone().unwrap_or_default(),
            ));
        }

        let covered_header_values = covered_request_header_values(&context.request);
        let virtual_ctx = IncomingResponseContext {
            status: context.status,
            response_headers,
            body: context.body.clone(),
            request: OutgoingRequestContext {
                method: context.request.method.clone(),
                authority: context.request.authority.clone(),
                path: context.request.path.clone(),
                covered_header_values,
                body: context.request.body.clone(),
            },
        };
        let base = response_base(&virtual_ctx, &components, &params_value)?;
        let signature = self.key.sign(base.as_bytes());
        Ok(SignedResponseParts {
            request_id,
            content_digest: content_digest_value,
            signature: BASE64.encode(signature.to_bytes()),
            signature_input: params_value,
            content_type,
            etag,
        })
    }
}

/// Extracts the request-side covered header values (`idempotency-key`,
/// `x-sem-message-id`, optional `if-none-match`) from a received request, in
/// the order the client's request profile covers them.
fn covered_request_header_values(request: &IncomingRequestContext) -> Vec<(String, String)> {
    let mut values = Vec::new();
    for name in [IDEMPOTENCY_KEY, MESSAGE_ID_HEADER, IF_NONE_MATCH_HEADER] {
        if let Some(value) = header_value(&request.request_headers, name) {
            values.push((name.to_string(), value));
        }
    }
    values
}

/// Signature base for a received request. Covered header values are taken
/// verbatim from the received headers (the digest has already been verified
/// against the body); a missing covered header is fail-closed.
fn server_request_base(
    context: &IncomingRequestContext,
    components: &[Component],
    params_value: &str,
) -> Result<String, SemSdkError> {
    let mut lines = Vec::new();
    for component in components {
        let value = match component {
            Component::Method | Component::ReqMethod => context.method.clone(),
            Component::Authority | Component::ReqAuthority => context.authority.clone(),
            Component::Path | Component::ReqPath => context.path.clone(),
            Component::ResHeader { name, .. } | Component::ReqHeader { name, .. } => {
                header_value(&context.request_headers, name).ok_or_else(|| {
                    SemSdkError::Protocol(format!("request is missing covered header {name}"))
                })?
            }
            Component::Status => unreachable!("status is response-only"),
        };
        lines.push(base_line(&component.id(), &value));
    }
    lines.push(format!("\"@signature-params\": {params_value}"));
    Ok(lines.join("\n"))
}

/// Parses the fixed D-04 `Signature-Input` format:
/// `( “id” … );created=N;expires=N;nonce="b64";keyid="id";alg="ed25519"`.
fn parse_signature_params(value: &str) -> Result<SignatureParams, SemSdkError> {
    let open = value
        .find('(')
        .ok_or_else(|| SemSdkError::Protocol("Signature-Input missing covered list".to_string()))?;
    let close = value[open..].find(')').map(|i| i + open).ok_or_else(|| {
        SemSdkError::Protocol("Signature-Input missing covered list terminator".to_string())
    })?;
    let mut created = None;
    let mut expires = None;
    let mut nonce = None;
    let mut key_id = None;
    let mut alg = None;
    for part in value[close + 1..].split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("created=") {
            created = rest.parse().ok();
        } else if let Some(rest) = part.strip_prefix("expires=") {
            expires = rest.parse().ok();
        } else if let Some(rest) = part.strip_prefix("nonce=") {
            nonce = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = part.strip_prefix("keyid=") {
            key_id = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = part.strip_prefix("alg=") {
            alg = Some(rest.trim_matches('"').to_string());
        }
    }
    Ok(SignatureParams {
        created: created
            .ok_or_else(|| SemSdkError::Protocol("Signature-Input missing created".to_string()))?,
        expires: expires
            .ok_or_else(|| SemSdkError::Protocol("Signature-Input missing expires".to_string()))?,
        nonce: nonce
            .ok_or_else(|| SemSdkError::Protocol("Signature-Input missing nonce".to_string()))?,
        key_id: key_id
            .ok_or_else(|| SemSdkError::Protocol("Signature-Input missing keyid".to_string()))?,
        alg: alg.ok_or_else(|| SemSdkError::Protocol("Signature-Input missing alg".to_string()))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::fs;
    use std::path::Path;

    const VECTOR_UNIX_TIME: u64 = 1795608000;
    const VECTOR_KEY_ID: &str = "sem-test-key-v1";

    fn load_vectors() -> Value {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crypto-vectors-v1.json");
        serde_json::from_str(&fs::read_to_string(path).expect("crypto vectors present"))
            .expect("crypto vectors valid JSON")
    }

    fn request_context_from_vector(v: &Value) -> OutgoingRequestContext {
        OutgoingRequestContext {
            method: "POST".to_string(),
            authority: v["http"]["authority"].as_str().unwrap().to_string(),
            path: v["http"]["path"].as_str().unwrap().to_string(),
            covered_header_values: vec![
                (
                    CONTENT_TYPE_HEADER.to_string(),
                    v["http"]["content_type"].as_str().unwrap().to_string(),
                ),
                (
                    IDEMPOTENCY_KEY.to_string(),
                    v["http"]["idempotency_key"].as_str().unwrap().to_string(),
                ),
                (
                    MESSAGE_ID_HEADER.to_string(),
                    v["http"]["message_id"].as_str().unwrap().to_string(),
                ),
            ],
            body: v["http"]["body"].as_str().unwrap().as_bytes().to_vec(),
        }
    }

    #[test]
    fn content_digest_matches_vector() {
        let v = load_vectors();
        assert_eq!(
            content_digest(v["http"]["body"].as_str().unwrap().as_bytes()),
            v["http"]["content_digest"].as_str().unwrap()
        );
    }

    #[test]
    fn request_signature_base_matches_vector() {
        let v = load_vectors();
        let context = request_context_from_vector(&v);
        let params = parse_signature_params(v["http"]["signature_params"].as_str().unwrap())
            .expect("vector params parse");
        let components = request_profile(None);
        // The canonical reconstruction must be byte-identical to the vector's
        // params string and signature base.
        let params_value = signature_params_value(&components, &params);
        assert_eq!(
            params_value,
            v["http"]["signature_params"].as_str().unwrap(),
            "canonical params value must equal the vector"
        );
        let base = request_base(&context, &components, &params_value);
        assert_eq!(base, v["http"]["signature_base"].as_str().unwrap());
    }

    #[test]
    fn request_signature_verifies_against_vector_and_tamper_fails() {
        let v = load_vectors();
        let context = request_context_from_vector(&v);
        let params =
            parse_signature_params(v["http"]["signature_params"].as_str().unwrap()).unwrap();
        let components = request_profile(None);
        let base = request_base(
            &context,
            &components,
            &signature_params_value(&components, &params),
        );
        let signature_bytes = BASE64
            .decode(v["http"]["signature_base64"].as_str().unwrap())
            .unwrap();
        let public = BASE64
            .decode(v["http"]["public_key_base64"].as_str().unwrap())
            .unwrap();
        let key = VerifyingKey::from_bytes(public.as_slice().try_into().unwrap()).unwrap();
        let signature = Signature::from_slice(&signature_bytes).unwrap();
        key.verify(base.as_bytes(), &signature)
            .expect("vector signature verifies");

        // Tampering with any covered byte must invalidate the signature.
        let mut tampered = base.clone();
        tampered.replace_range(0..1, "#");
        assert!(key.verify(tampered.as_bytes(), &signature).is_err());
    }

    #[test]
    fn reference_signer_reproduces_vector_signature() {
        let v = load_vectors();
        let signer = Ed25519RequestSigner::new(
            v["http"]["test_private_seed_base64"].as_str().unwrap(),
            "ai-pm-test-key-v1",
        )
        .unwrap()
        .with_clock(Arc::new(|| VECTOR_UNIX_TIME))
        .with_nonce_provider(Arc::new(|| "dGhpcy1pcy1hLXRlc3Qtbm9uY2UtMDE".to_string()));
        let context = request_context_from_vector(&v);
        let signed = signer.sign_request(&context).unwrap();
        assert_eq!(
            signed.signature,
            v["http"]["signature_base64"].as_str().unwrap()
        );
        assert_eq!(
            signed.signature_input,
            v["http"]["signature_params"].as_str().unwrap()
        );
    }

    #[test]
    fn rfc9421_official_vector_roundtrip() {
        let v = load_vectors();
        let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(
                v["rfc9421_official_ed25519"]["test_private_seed_base64url"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let key = SigningKey::from_bytes(seed.as_slice().try_into().unwrap());
        let public = BASE64
            .decode(
                v["rfc9421_official_ed25519"]["public_key_base64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(key.verifying_key().to_bytes(), public.as_slice());

        let base = v["rfc9421_official_ed25519"]["signature_base"]
            .as_str()
            .unwrap();
        let expected_signature = BASE64
            .decode(
                v["rfc9421_official_ed25519"]["signature_base64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let signature = key.sign(base.as_bytes());
        assert_eq!(signature.to_bytes(), expected_signature.as_slice());
    }

    fn response_context_from_vector(section: &str, v: &Value) -> IncomingResponseContext {
        let req = &v[section]["request"];
        let resp = &v[section]["response"];
        let mut request_covered = Vec::new();
        if let Some(inm) = req.get("if_none_match") {
            request_covered.push((
                IF_NONE_MATCH_HEADER.to_string(),
                inm.as_str().unwrap().to_string(),
            ));
        }
        let mut response_headers = vec![
            (
                CONTENT_DIGEST_HEADER.to_string(),
                resp["content_digest"].as_str().unwrap().to_string(),
            ),
            (
                REQUEST_ID_RESPONSE_HEADER.to_string(),
                resp["request_id"].as_str().unwrap().to_string(),
            ),
            (
                SIGNATURE_HEADER.to_string(),
                v[section]["signature_base64"].as_str().unwrap().to_string(),
            ),
            (
                SIGNATURE_INPUT_HEADER.to_string(),
                v[section]["signature_params"].as_str().unwrap().to_string(),
            ),
        ];
        if let Some(content_type) = resp.get("content_type") {
            response_headers.push((
                CONTENT_TYPE_HEADER.to_string(),
                content_type.as_str().unwrap().to_string(),
            ));
        }
        if let Some(etag) = resp.get("etag") {
            response_headers.push((ETAG_HEADER.to_string(), etag.as_str().unwrap().to_string()));
        }
        IncomingResponseContext {
            status: resp["status"].as_u64().unwrap() as u16,
            response_headers,
            body: resp["body"].as_str().unwrap().as_bytes().to_vec(),
            request: OutgoingRequestContext {
                method: if section == "http_304" {
                    "GET".to_string()
                } else {
                    "POST".to_string()
                },
                authority: req["authority"].as_str().unwrap().to_string(),
                path: req["path"].as_str().unwrap().to_string(),
                covered_header_values: request_covered,
                body: req["body"].as_str().unwrap().as_bytes().to_vec(),
            },
        }
    }

    fn verifier_with_vector_key(v: &Value, section: &str) -> Ed25519ResponseVerifier {
        let mut keys = StaticPeerKeys::new();
        keys.insert_base64(
            VECTOR_KEY_ID,
            v[section]["public_key_base64"].as_str().unwrap(),
        )
        .unwrap();
        Ed25519ResponseVerifier::new(Arc::new(keys)).with_clock(Arc::new(|| VECTOR_UNIX_TIME + 1))
    }

    #[test]
    fn response_vector_verifies_and_tamper_fails() {
        let v = load_vectors();
        let context = response_context_from_vector("http_response", &v);
        let verifier = verifier_with_vector_key(&v, "http_response");
        verifier
            .verify_response(&context)
            .expect("202 response vector verifies");

        // A tampered body must fail the digest check before the signature.
        let mut tampered = context.clone();
        tampered.body = b"{\"acceptance\":\"accepted\",\"tampered\":true}".to_vec();
        assert!(verifier.verify_response(&tampered).is_err());

        // A tampered X-SEM-Request-Id must fail the covered-component check.
        let mut swapped = context.clone();
        swapped.response_headers[1].1 = "00000000-0000-4000-8000-000000000000".to_string();
        assert!(verifier.verify_response(&swapped).is_err());
    }

    #[test]
    fn response_304_vector_verifies() {
        let v = load_vectors();
        let context = response_context_from_vector("http_304", &v);
        let verifier = verifier_with_vector_key(&v, "http_304");
        verifier
            .verify_response(&context)
            .expect("304 response vector verifies");
    }

    #[test]
    fn expired_signature_params_fail_closed() {
        let v = load_vectors();
        let context = response_context_from_vector("http_response", &v);
        let verifier = verifier_with_vector_key(&v, "http_response")
            .with_clock(Arc::new(|| VECTOR_UNIX_TIME + 3600));
        assert!(verifier.verify_response(&context).is_err());
    }

    #[test]
    fn unknown_keyid_fails_closed() {
        let v = load_vectors();
        let context = response_context_from_vector("http_response", &v);
        let verifier = Ed25519ResponseVerifier::new(Arc::new(StaticPeerKeys::new()))
            .with_clock(Arc::new(|| VECTOR_UNIX_TIME + 1));
        assert!(verifier.verify_response(&context).is_err());
    }

    #[test]
    fn missing_signature_headers_fail_closed() {
        let v = load_vectors();
        let mut context = response_context_from_vector("http_response", &v);
        context.response_headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case(SIGNATURE_HEADER)
                && !k.eq_ignore_ascii_case(SIGNATURE_INPUT_HEADER)
        });
        let verifier = verifier_with_vector_key(&v, "http_response");
        assert!(verifier.verify_response(&context).is_err());
    }
}
