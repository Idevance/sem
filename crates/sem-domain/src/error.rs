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
    #[error("RUNNER_ID_MISMATCH: active runner does not match the expected runner generation")]
    RunnerIdMismatch,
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
    #[error("challenge computer does not match the request computer")]
    ChallengeComputerMismatch,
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
    #[error("enrollment ttl out of configured bounds")]
    TtlOutOfBounds,
    #[error("runner metadata too large")]
    MetadataTooLarge,
    #[error("data channel session unknown")]
    DataSessionUnknown,
    #[error("storage conflict: {0}")]
    StoreConflict(String),
    #[error("storage failure: {0}")]
    StoreFailure(String),
}
