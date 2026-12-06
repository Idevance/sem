//! Identity 域错误。数据库只把这些规则落成约束；裁决在此。

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    #[error("enrollment code is malformed")]
    CodeMalformed,
    #[error("enrollment code does not belong to the given computer")]
    CodeComputerMismatch,
    #[error("enrollment code unknown")]
    CodeUnknown,
    #[error("enrollment code expired")]
    CodeExpired,
    #[error("enrollment code revoked")]
    CodeRevoked,
    #[error("enrollment code already consumed")]
    CodeAlreadyConsumed,
    #[error("computer already has an active runner")]
    ComputerOccupied,
    #[error("computer unknown")]
    ComputerUnknown,
    #[error("computer retired")]
    ComputerRetired,
    #[error("runner unknown")]
    RunnerUnknown,
    #[error("runner is not active")]
    RunnerNotActive,
    #[error("public key invalid")]
    PublicKeyInvalid,
    #[error("public key algorithm unsupported")]
    AlgorithmUnsupported,
    #[error("challenge unknown")]
    ChallengeUnknown,
    #[error("challenge expired")]
    ChallengeExpired,
    #[error("challenge already consumed")]
    ChallengeAlreadyUsed,
    #[error("challenge purpose mismatch")]
    ChallengePurposeMismatch,
    #[error("challenge nonce mismatch")]
    NonceMismatch,
    #[error("signature invalid")]
    SignatureInvalid,
    #[error("stale key version: expected {expected}, got {got}")]
    StaleKeyVersion { expected: u64, got: u64 },
    #[error("key version exhausted")]
    KeyVersionOverflow,
    #[error("replayed request id carries a different payload")]
    PayloadConflict,
    #[error("recovery blocked: runner authenticated {seconds_ago_secs}s ago, within the {quiesce_secs}s quiesce window; an old runner process may still be submitting requests, fail closed until it stays quiet for the full window")]
    RecoveryRunnerRecentlyActive {
        seconds_ago_secs: i64,
        quiesce_secs: i64,
    },
    #[error("rotation credential unknown, malformed, or not bound to this rotation request")]
    RotationCredentialInvalid,
    #[error("rotation credential expired")]
    RotationCredentialExpired,
    #[error("rotation credential already consumed")]
    RotationCredentialConsumed,
    #[error("rotation credential superseded by a re-issued credential for the same request")]
    RotationCredentialSuperseded,
    #[error("SEM key rotation notice unknown to SEM")]
    SemRotationUnknown,
    #[error("SEM key rotation notice expired")]
    SemRotationExpired,
    #[error("SEM key rotation notice is closed")]
    SemRotationClosed,
    #[error("SEM service signer key id does not match the requested old key id")]
    ServiceKeyMismatch,
    #[error("enrollment ttl out of configured bounds")]
    TtlOutOfBounds,
    #[error("runner metadata too large")]
    MetadataTooLarge,
    #[error("storage conflict: {0}")]
    StoreConflict(String),
    #[error("storage failure: {0}")]
    StoreFailure(String),
}
