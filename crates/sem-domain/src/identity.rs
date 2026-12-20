//! Computer identity 与 Runner 密钥生命周期规则。
//!
//! 身份不变量（ComputerId 永久唯一且不可变、一机最多一个有效 Runner、
//! key_version 严格单调、已撤销/已消费不可复活）在此裁决；数据库迁移
//! （`0002_computer_identity.sql`）用 CHECK / partial unique 把同一批规则
//! 兜底到 PostgreSQL 层。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::IdentityError;

/// SEM 签发的永久计算机身份。UUIDv4（CSPRNG），不是硬件指纹；
/// Runner 不可选择、不可修改，密钥轮换不产生新 ComputerId。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ComputerId(pub Uuid);

/// Runner 公钥版本。从 1 起严格单调递增；不允许回退、分叉或并行双活。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyVersion(pub u64);

impl KeyVersion {
    pub const FIRST: KeyVersion = KeyVersion(1);

    /// `current + 1`；溢出 fail-closed。
    pub fn next(self) -> Result<KeyVersion, IdentityError> {
        self.0
            .checked_add(1)
            .map(KeyVersion)
            .ok_or(IdentityError::KeyVersionOverflow)
    }

    /// 候选版本必须恰为 `current + 1`（防回退/分叉/跳号）。
    pub fn expects_successor(self, candidate: KeyVersion) -> Result<(), IdentityError> {
        let expected = self.0 + 1;
        if candidate.0 == expected {
            Ok(())
        } else {
            Err(IdentityError::StaleKeyVersion {
                expected,
                got: candidate.0,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputerStatus {
    Active,
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengePurpose {
    Authenticate,
    KeyRotation,
    DataSession,
}

impl ChallengePurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            ChallengePurpose::Authenticate => "authenticate",
            ChallengePurpose::KeyRotation => "key_rotation",
            ChallengePurpose::DataSession => "data_session",
        }
    }

    pub fn parse(value: &str) -> Result<Self, IdentityError> {
        match value {
            "authenticate" => Ok(ChallengePurpose::Authenticate),
            "key_rotation" => Ok(ChallengePurpose::KeyRotation),
            "data_session" => Ok(ChallengePurpose::DataSession),
            _ => Err(IdentityError::ChallengePurposeMismatch),
        }
    }
}

/// 注册码的持久化事实（SEM 只持有 random 分量的哈希）。
#[derive(Debug, Clone, Copy)]
pub struct EnrollmentFact {
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// 注册码可兑换性：撤销 > 已消费 > 过期的判定顺序固定，错误可区分。
pub fn enrollment_redeemable(
    fact: &EnrollmentFact,
    now: DateTime<Utc>,
) -> Result<(), IdentityError> {
    if fact.revoked_at.is_some() {
        return Err(IdentityError::CodeRevoked);
    }
    if fact.consumed_at.is_some() {
        return Err(IdentityError::CodeAlreadyConsumed);
    }
    if now >= fact.expires_at {
        return Err(IdentityError::CodeExpired);
    }
    Ok(())
}

/// challenge 的持久化事实。
#[derive(Debug, Clone, Copy)]
pub struct ChallengeFact {
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

pub fn challenge_usable(fact: &ChallengeFact, now: DateTime<Utc>) -> Result<(), IdentityError> {
    if fact.consumed_at.is_some() {
        return Err(IdentityError::ChallengeAlreadyUsed);
    }
    if now >= fact.expires_at {
        return Err(IdentityError::ChallengeExpired);
    }
    Ok(())
}

/// 注册码有效期边界（秒）。默认 600，可配置，硬上下限 [60, 3600]。
pub const ENROLLMENT_TTL_DEFAULT_SECONDS: i64 = 600;
pub const ENROLLMENT_TTL_MIN_SECONDS: i64 = 60;
pub const ENROLLMENT_TTL_MAX_SECONDS: i64 = 3600;

/// Runner revoke receipt 的活跃度观察窗口（秒）。
///
/// 该窗口只用于把最近认证时间归类为审计观察值，不构成 revoke 前置门禁，
/// 也不是进程/主机隔离证明。旧进程可能存活但静默；执行隔离仍是独立门禁。
pub const RUNNER_ACTIVITY_OBSERVATION_SECONDS: i64 = 900;

pub fn clamp_enrollment_ttl(ttl: Option<i64>) -> Result<i64, IdentityError> {
    let ttl = ttl.unwrap_or(ENROLLMENT_TTL_DEFAULT_SECONDS);
    if (ENROLLMENT_TTL_MIN_SECONDS..=ENROLLMENT_TTL_MAX_SECONDS).contains(&ttl) {
        Ok(ttl)
    } else {
        Err(IdentityError::TtlOutOfBounds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(expires_in_secs: i64, consumed: bool, revoked: bool) -> EnrollmentFact {
        let now = Utc::now();
        EnrollmentFact {
            expires_at: now + chrono::Duration::seconds(expires_in_secs),
            consumed_at: consumed.then_some(now),
            revoked_at: revoked.then_some(now),
        }
    }

    #[test]
    fn key_version_is_strictly_monotonic() {
        assert_eq!(KeyVersion::FIRST.next().unwrap(), KeyVersion(2));
        assert_eq!(KeyVersion(41).next().unwrap(), KeyVersion(42));
        assert_eq!(KeyVersion::FIRST.expects_successor(KeyVersion(2)), Ok(()));
        assert!(KeyVersion(2).expects_successor(KeyVersion(2)).is_err());
        assert!(KeyVersion(2).expects_successor(KeyVersion(4)).is_err());
        assert_eq!(
            KeyVersion(u64::MAX).next(),
            Err(IdentityError::KeyVersionOverflow)
        );
    }

    #[test]
    fn enrollment_redeemability_is_ordered_and_distinct() {
        let now = Utc::now();
        assert_eq!(enrollment_redeemable(&fact(600, false, false), now), Ok(()));
        assert_eq!(
            enrollment_redeemable(&fact(-1, false, false), now),
            Err(IdentityError::CodeExpired)
        );
        assert_eq!(
            enrollment_redeemable(&fact(600, true, false), now),
            Err(IdentityError::CodeAlreadyConsumed)
        );
        assert_eq!(
            enrollment_redeemable(&fact(600, true, true), now),
            Err(IdentityError::CodeRevoked),
            "撤销优先于已消费，错误可区分"
        );
        assert_eq!(
            enrollment_redeemable(&fact(600, false, true), now),
            Err(IdentityError::CodeRevoked)
        );
    }

    #[test]
    fn challenge_usability_rejects_consumed_and_expired() {
        let now = Utc::now();
        let usable = ChallengeFact {
            expires_at: now + chrono::Duration::seconds(60),
            consumed_at: None,
        };
        assert_eq!(challenge_usable(&usable, now), Ok(()));
        let consumed = ChallengeFact {
            expires_at: usable.expires_at,
            consumed_at: Some(now),
        };
        assert_eq!(
            challenge_usable(&consumed, now),
            Err(IdentityError::ChallengeAlreadyUsed)
        );
        let expired = ChallengeFact {
            expires_at: now,
            consumed_at: None,
        };
        assert_eq!(
            challenge_usable(&expired, now),
            Err(IdentityError::ChallengeExpired)
        );
    }

    #[test]
    fn enrollment_ttl_is_bounded() {
        assert_eq!(clamp_enrollment_ttl(None), Ok(600));
        assert_eq!(clamp_enrollment_ttl(Some(60)), Ok(60));
        assert_eq!(clamp_enrollment_ttl(Some(3600)), Ok(3600));
        assert_eq!(
            clamp_enrollment_ttl(Some(59)),
            Err(IdentityError::TtlOutOfBounds)
        );
        assert_eq!(
            clamp_enrollment_ttl(Some(3601)),
            Err(IdentityError::TtlOutOfBounds)
        );
        assert_eq!(
            clamp_enrollment_ttl(Some(0)),
            Err(IdentityError::TtlOutOfBounds)
        );
    }

    #[test]
    fn purpose_wire_names_are_stable() {
        assert_eq!(ChallengePurpose::Authenticate.as_str(), "authenticate");
        assert_eq!(ChallengePurpose::KeyRotation.as_str(), "key_rotation");
        assert_eq!(
            ChallengePurpose::parse("authenticate").unwrap(),
            ChallengePurpose::Authenticate
        );
        assert!(ChallengePurpose::parse("other").is_err());
    }
}
