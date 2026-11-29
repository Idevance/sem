//! Client configuration. There is deliberately **no** option to disable TLS
//! verification, no HTTP-downgrade switch and no retry policy: none of them
//! may exist per D-12 §2/§4/§6.

use std::sync::Arc;
use std::time::Duration;
use url::Url;

use crate::error::SemSdkError;
pub use crate::signing_api::{HttpMessageSigner, HttpMessageVerifier};

/// Transport security policy. Verification is always on; the only choices
/// are which trust anchors and pins apply. Cleartext HTTP is permitted by the
/// integration contract on restricted internal networks only — callers must
/// pass [`TransportSecurity::InternalHttpAllowed`] explicitly so the decision
/// is visible in code.
#[derive(Debug, Clone)]
pub enum TransportSecurity {
    /// HTTPS with the OS/reqwest default trust store plus optional explicit
    /// certificate/public-key pins.
    Https {
        /// Explicit SPKI/certificate pins (opaque strings; format is a
        /// deployment decision). Empty means default enterprise trust store
        /// only. Pin enforcement proof is a documented D-12 open item; the
        /// skeleton passes them through for future use.
        pins: Vec<String>,
    },
    /// Cleartext HTTP restricted to internal networks. Exists so that
    /// deployments which have not yet terminated TLS locally are explicit,
    /// not accidental.
    InternalHttpAllowed,
}

impl Default for TransportSecurity {
    fn default() -> Self {
        TransportSecurity::Https { pins: Vec::new() }
    }
}

#[derive(Clone)]
pub struct SemClientConfig {
    /// Base URL, e.g. `https://sem.internal.example`. Path suffixes
    /// (`/internal/sem/v1/...`) are appended by the client.
    pub base_url: Url,
    pub transport_security: TransportSecurity,
    /// Signs every outgoing request. Required.
    pub request_signer: Arc<dyn HttpMessageSigner>,
    /// Verifies every authenticated response before the body is exposed.
    /// Required.
    pub response_verifier: Arc<dyn HttpMessageVerifier>,
    /// Per-request total timeout. Default: 10s.
    pub request_timeout: Duration,
    /// Hard cap on accepted response body bytes. Default: 2 MiB. Oversized
    /// responses fail closed as [`SemSdkError::Protocol`].
    pub max_response_bytes: usize,
}

impl std::fmt::Debug for SemClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SemClientConfig")
            .field("base_url", &self.base_url.as_str())
            .field("transport_security", &self.transport_security)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl SemClientConfig {
    pub fn validate(&self) -> Result<(), SemSdkError> {
        if !matches!(self.base_url.scheme(), "https" | "http") {
            return Err(SemSdkError::Configuration(format!(
                "base_url scheme must be http or https, got {:?}",
                self.base_url.scheme()
            )));
        }
        if self.base_url.path() != "/" {
            return Err(SemSdkError::Configuration(format!(
                "base_url must not carry a path suffix, got {:?}",
                self.base_url.path()
            )));
        }
        if matches!(self.base_url.scheme(), "http")
            && !matches!(
                self.transport_security,
                TransportSecurity::InternalHttpAllowed
            )
        {
            return Err(SemSdkError::Configuration(
                "cleartext http base_url requires TransportSecurity::InternalHttpAllowed explicitly"
                    .to_string(),
            ));
        }
        if matches!(self.transport_security, TransportSecurity::Https { .. })
            && !matches!(self.base_url.scheme(), "https")
        {
            return Err(SemSdkError::Configuration(
                "TransportSecurity::Https requires an https base_url; downgrade is not allowed"
                    .to_string(),
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(SemSdkError::Configuration(
                "request_timeout must be non-zero".to_string(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(SemSdkError::Configuration(
                "max_response_bytes must be non-zero".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct NoopSigner;
    impl HttpMessageSigner for NoopSigner {
        fn sign_request(
            &self,
            _context: &crate::signing_api::OutgoingRequestContext,
        ) -> Result<crate::signing_api::SignedHeaders, SemSdkError> {
            Ok(crate::signing_api::SignedHeaders {
                signature: "sig".into(),
                signature_input: "in".into(),
            })
        }
    }
    struct NoopVerifier;
    impl HttpMessageVerifier for NoopVerifier {
        fn verify_response(
            &self,
            _context: &crate::signing_api::IncomingResponseContext,
        ) -> Result<crate::signing_api::VerifiedResponse, SemSdkError> {
            Ok(crate::signing_api::VerifiedResponse)
        }
    }

    fn base_config(scheme: &str) -> SemClientConfig {
        SemClientConfig {
            base_url: Url::parse(&format!("{scheme}://sem.internal.example")).unwrap(),
            transport_security: TransportSecurity::default(),
            request_signer: Arc::new(NoopSigner),
            response_verifier: Arc::new(NoopVerifier),
            request_timeout: Duration::from_secs(10),
            max_response_bytes: 2 * 1024 * 1024,
        }
    }

    #[test]
    fn https_config_validates() {
        assert!(base_config("https").validate().is_ok());
    }

    #[test]
    fn cleartext_http_requires_explicit_internal_flag() {
        let cfg = base_config("http");
        assert!(cfg.validate().is_err());
        let cfg = SemClientConfig {
            transport_security: TransportSecurity::InternalHttpAllowed,
            ..base_config("http")
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn https_to_http_downgrade_is_rejected() {
        let cfg = SemClientConfig {
            transport_security: TransportSecurity::Https { pins: Vec::new() },
            ..base_config("http")
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn base_url_path_suffix_is_rejected() {
        let mut cfg = base_config("https");
        cfg.base_url = Url::parse("https://sem.internal.example/internal/").unwrap();
        assert!(cfg.validate().is_err());
    }
}
