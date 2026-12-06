//! Versioned wire-level protocol primitives.
//!
//! Normative semantics are documented in
//! docs/protocol/PLATFORM-SEM-RUNNER-PROTOCOL-V1.md; Runner 通道身份/注册
//! 契约见 `runner_identity` 与
//! docs/architecture/computer-identity-enrollment-v1-implementation-design.md。

pub mod authority;
pub mod canonical;
pub mod runner_identity;

pub use authority::{AuthorityError, CanonicalAuthority};
pub use canonical::CanonicalJsonError;
pub use runner_identity::{
    auth_signed_bytes, auth_transcript, challenge_envelope_signed_bytes,
    challenge_envelope_transcript, error_codes, format_enrollment_code, format_rotation_credential,
    identity_assertion_signed_bytes, identity_assertion_transcript, parse_enrollment_code,
    parse_rotation_credential, sem_key_rotation_ack_signed_bytes, sem_key_rotation_ack_transcript,
    sem_key_rotation_notice_signed_bytes, sem_key_rotation_notice_transcript, AuthChallengePayload,
    AuthChallengeResult, AuthVerifyPayload, AuthVerifyResult, ChallengeEnvelope, ChallengePurpose,
    EnrollmentRedeemPayload, EnrollmentRedeemResult, IdentityAssertion, KeyRotationPayload,
    KeyRotationRequestPayload, KeyRotationRequestResult, KeyRotationResult,
    RotationTranscriptFields, RunnerRequestEnvelope, SemKeyRotationAckFields,
    SemKeyRotationAckPayload, SemKeyRotationAckResult, SemKeyRotationNotice,
    SemKeyRotationNoticeFields, ServiceSignature, ALGORITHM_ED25519, ASSERTION_AUDIENCE,
    ASSERTION_DOMAIN_PREFIX, ASSERTION_TTL_SECONDS, AUTH_AUDIENCE, AUTH_DOMAIN_PREFIX,
    CHALLENGE_TTL_SECONDS, CODE_RANDOM_BYTES, MT_AUTH_CHALLENGE, MT_AUTH_VERIFY,
    MT_ENROLLMENT_REDEEM, MT_KEY_ROTATION, MT_KEY_ROTATION_REQUEST, MT_SEM_KEY_ROTATION_ACK,
    RUNNER_API_VERSION, RUNNER_METADATA_MAX_BYTES, RUNNER_SCHEMA_VERSION,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const HTTP_API_VERSION: &str = "v1";
pub const RUNNER_WSS_SUBPROTOCOL: &str = "smark.runner.v1";
pub const SCHEMA_VERSION_V1: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunnerMessage<T> {
    pub message_id: Uuid,
    pub message_type: String,
    pub schema_version: u16,
    pub connection_id: Uuid,
    pub connection_epoch: u64,
    pub sent_at: DateTime<Utc>,
    pub correlation_id: Option<Uuid>,
    pub payload: T,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlatformAggregate {
    pub aggregate_type: String,
    pub id: Uuid,
    pub project_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlatformEvent<T> {
    pub event_id: Uuid,
    pub event_type: String,
    pub schema_version: u16,
    pub occurred_at: DateTime<Utc>,
    pub aggregate: PlatformAggregate,
    pub correlation_id: Uuid,
    pub payload: T,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_versions_are_explicit() {
        assert_eq!(HTTP_API_VERSION, "v1");
        assert_eq!(RUNNER_WSS_SUBPROTOCOL, "smark.runner.v1");
        assert_eq!(SCHEMA_VERSION_V1, 1);
        assert_eq!(RUNNER_API_VERSION, "v1");
        assert_eq!(RUNNER_SCHEMA_VERSION, 1);
    }
}
