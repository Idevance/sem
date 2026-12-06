//! `IdentityTx` 的 PostgreSQL 实现。
//!
//! 约束兜底：唯一冲突按约束名映射为确定性领域错误
//! （`uq_runner_active_per_computer` → `ComputerOccupied`）；幂等表
//! `ON CONFLICT DO NOTHING` 无返回行 → `StoreConflict`；其余 SQL 失败只回
//! `StoreFailure`（真实错误进 tracing，不进响应）。

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sem_application::identity_ports::{
    AuditEventRow, ChallengeRow, ComputerRow, EnrollmentRow, IdempotentRedeemRow,
    IdempotentRotationRow, IdentityTx, KeyRow, RotationCredentialRow, RunnerRotationStatusRow,
    RunnerRow, SemRotationNoticeRow, SemRotationRunnerNoticeRow,
};
use sem_domain::{ChallengePurpose, ComputerStatus, IdentityError, KeyStatus, RunnerStatus};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// 约束名常量（数据库层兜底不变量的锚点）。
mod constraints {
    pub const UQ_RUNNER_ACTIVE_PER_COMPUTER: &str = "uq_runner_active_per_computer";
}

pub struct PgIdentityTx {
    tx: Transaction<'static, Postgres>,
}

fn map_err(context: &'static str, err: sqlx::Error) -> IdentityError {
    if let Some(db) = err.as_database_error() {
        if db.constraint() == Some(constraints::UQ_RUNNER_ACTIVE_PER_COMPUTER) {
            return IdentityError::ComputerOccupied;
        }
    }
    tracing::error!(context = context, error = %err, "identity storage failure");
    IdentityError::StoreFailure(context.to_string())
}

fn status_to_computer(value: &str) -> Result<ComputerStatus, IdentityError> {
    match value {
        "active" => Ok(ComputerStatus::Active),
        "retired" => Ok(ComputerStatus::Retired),
        other => Err(IdentityError::StoreFailure(format!(
            "unknown computer status {other}"
        ))),
    }
}

fn status_to_runner(value: &str) -> Result<RunnerStatus, IdentityError> {
    match value {
        "active" => Ok(RunnerStatus::Active),
        "revoked" => Ok(RunnerStatus::Revoked),
        other => Err(IdentityError::StoreFailure(format!(
            "unknown runner status {other}"
        ))),
    }
}

fn bytes32(value: Vec<u8>, context: &'static str) -> Result<[u8; 32], IdentityError> {
    value
        .try_into()
        .map_err(|_| IdentityError::StoreFailure(format!("{context}: hash column is not 32 bytes")))
}

fn key_version_i64(value: u64) -> Result<i64, IdentityError> {
    i64::try_from(value)
        .map_err(|_| IdentityError::StoreFailure("key_version overflow for BIGINT".into()))
}

fn purpose_from(value: &str) -> Result<ChallengePurpose, IdentityError> {
    ChallengePurpose::parse(value)
        .map_err(|_| IdentityError::StoreFailure("unknown challenge purpose".into()))
}

/// `sem_key_rotation_notice` 行的查询投影（notice_id, old/new key_id, 公钥,
/// 版本, 签发/过期/关闭时间）。
type SemNoticeRowTuple = (
    Uuid,
    String,
    String,
    Vec<u8>,
    i64,
    DateTime<Utc>,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);

fn sem_notice_from_row(row: SemNoticeRowTuple) -> Result<SemRotationNoticeRow, IdentityError> {
    Ok(SemRotationNoticeRow {
        notice_id: row.0,
        old_key_id: row.1,
        new_key_id: row.2,
        new_public_key: bytes32(row.3, "sem_rotation_notice.new_public_key")?,
        service_key_version: u64::try_from(row.4)
            .map_err(|_| IdentityError::StoreFailure("negative service_key_version".into()))?,
        issued_at: row.5,
        expires_at: row.6,
        closed_at: row.7,
    })
}

impl PgIdentityTx {
    pub async fn begin(pool: &PgPool) -> Result<Self, IdentityError> {
        let tx = pool.begin().await.map_err(|e| map_err("begin", e))?;
        Ok(Self { tx })
    }

    pub async fn commit(self) -> Result<(), IdentityError> {
        self.tx.commit().await.map_err(|e| map_err("commit", e))
    }

    pub async fn rollback(self) {
        let _ = self.tx.rollback().await;
    }
}

#[async_trait]
impl IdentityTx for PgIdentityTx {
    async fn computer_get(
        &mut self,
        computer_id: Uuid,
    ) -> Result<Option<ComputerRow>, IdentityError> {
        let row = sqlx::query_as::<_, (String, String, DateTime<Utc>, Option<DateTime<Utc>>)>(
            "SELECT status, display_name, created_at, retired_at FROM computer \
             WHERE computer_id = $1",
        )
        .bind(computer_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("computer_get", e))?;
        let Some((status, display_name, created_at, retired_at)) = row else {
            return Ok(None);
        };
        Ok(Some(ComputerRow {
            computer_id,
            status: status_to_computer(&status)?,
            display_name,
            created_at,
            retired_at,
        }))
    }

    async fn computer_insert(&mut self, row: ComputerRow) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO computer (computer_id, status, display_name, created_at, retired_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(row.computer_id)
        .bind(match row.status {
            ComputerStatus::Active => "active",
            ComputerStatus::Retired => "retired",
        })
        .bind(&row.display_name)
        .bind(row.created_at)
        .bind(row.retired_at)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("computer_insert", e))?;
        Ok(())
    }

    async fn enrollment_find_by_code_hash(
        &mut self,
        random_code_hash: [u8; 32],
    ) -> Result<Option<EnrollmentRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Vec<u8>,
                String,
                DateTime<Utc>,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
                Option<DateTime<Utc>>,
            ),
        >(
            "SELECT enrollment_code_id, computer_id, random_code_hash, created_by, \
             created_at, expires_at, consumed_at, revoked_at \
             FROM computer_enrollment_code WHERE random_code_hash = $1",
        )
        .bind(random_code_hash.as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_find_by_code_hash", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(EnrollmentRow {
            enrollment_code_id: row.0,
            computer_id: row.1,
            random_code_hash: bytes32(row.2, "enrollment_find_by_code_hash")?,
            created_by: row.3,
            created_at: row.4,
            expires_at: row.5,
            consumed_at: row.6,
            revoked_at: row.7,
        }))
    }

    async fn enrollment_lock_by_code_hash(
        &mut self,
        random_code_hash: [u8; 32],
    ) -> Result<Option<EnrollmentRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Vec<u8>,
                String,
                DateTime<Utc>,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
                Option<DateTime<Utc>>,
            ),
        >(
            "SELECT enrollment_code_id, computer_id, random_code_hash, created_by,              created_at, expires_at, consumed_at, revoked_at              FROM computer_enrollment_code WHERE random_code_hash = $1 FOR UPDATE",
        )
        .bind(random_code_hash.as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_lock_by_code_hash", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(EnrollmentRow {
            enrollment_code_id: row.0,
            computer_id: row.1,
            random_code_hash: bytes32(row.2, "enrollment_lock_by_code_hash")?,
            created_by: row.3,
            created_at: row.4,
            expires_at: row.5,
            consumed_at: row.6,
            revoked_at: row.7,
        }))
    }

    async fn enrollment_get(
        &mut self,
        enrollment_code_id: Uuid,
    ) -> Result<Option<EnrollmentRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                Vec<u8>,
                String,
                DateTime<Utc>,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
                Option<DateTime<Utc>>,
            ),
        >(
            "SELECT computer_id, random_code_hash, created_by, created_at, expires_at, \
             consumed_at, revoked_at FROM computer_enrollment_code WHERE enrollment_code_id = $1",
        )
        .bind(enrollment_code_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_get", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(EnrollmentRow {
            enrollment_code_id,
            computer_id: row.0,
            random_code_hash: bytes32(row.1, "enrollment_get")?,
            created_by: row.2,
            created_at: row.3,
            expires_at: row.4,
            consumed_at: row.5,
            revoked_at: row.6,
        }))
    }

    async fn enrollment_insert(&mut self, row: EnrollmentRow) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO computer_enrollment_code \
             (enrollment_code_id, computer_id, random_code_hash, created_by, created_at, \
              expires_at, consumed_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(row.enrollment_code_id)
        .bind(row.computer_id)
        .bind(row.random_code_hash.as_slice())
        .bind(&row.created_by)
        .bind(row.created_at)
        .bind(row.expires_at)
        .bind(row.consumed_at)
        .bind(row.revoked_at)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_insert", e))?;
        Ok(())
    }

    async fn enrollment_consume(
        &mut self,
        enrollment_code_id: Uuid,
        runner_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError> {
        let consumed = sqlx::query_scalar::<_, Uuid>(
            "UPDATE computer_enrollment_code SET consumed_at = $1, consumed_by_runner_id = $2 \
             WHERE enrollment_code_id = $3 AND consumed_at IS NULL AND revoked_at IS NULL \
             AND expires_at > $1 RETURNING enrollment_code_id",
        )
        .bind(now)
        .bind(runner_id)
        .bind(enrollment_code_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_consume", e))?;
        Ok(consumed.is_some())
    }

    async fn enrollment_revoke(
        &mut self,
        enrollment_code_id: Uuid,
        operator: &str,
        _reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError> {
        // reason 只进审计事件；注册码表只记撤销者与时间。
        let revoked = sqlx::query_scalar::<_, Uuid>(
            "UPDATE computer_enrollment_code SET revoked_at = $1, revoked_by = $2 \
             WHERE enrollment_code_id = $3 AND consumed_at IS NULL AND revoked_at IS NULL \
             RETURNING enrollment_code_id",
        )
        .bind(now)
        .bind(operator)
        .bind(enrollment_code_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_revoke", e))?;
        Ok(revoked.is_some())
    }

    async fn enrollment_request_get(
        &mut self,
        request_id: Uuid,
    ) -> Result<Option<IdempotentRedeemRow>, IdentityError> {
        let row = sqlx::query_as::<_, (Uuid, Uuid, Uuid, DateTime<Utc>, Vec<u8>)>(
            "SELECT enrollment_code_id, computer_id, runner_id, enrolled_at, payload_hash \
             FROM runner_enrollment_request WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_request_get", e))?;
        let Some((enrollment_code_id, computer_id, runner_id, enrolled_at, payload_hash)) = row
        else {
            return Ok(None);
        };
        Ok(Some(IdempotentRedeemRow {
            request_id,
            enrollment_code_id,
            computer_id,
            runner_id,
            // redeem 只创建 key_version=1（表不重复存列）。
            key_version: 1,
            enrolled_at,
            payload_hash: bytes32(payload_hash, "enrollment_request_get")?,
        }))
    }

    async fn enrollment_request_insert(
        &mut self,
        row: IdempotentRedeemRow,
    ) -> Result<(), IdentityError> {
        let inserted = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO runner_enrollment_request \
             (request_id, enrollment_code_id, computer_id, runner_id, enrolled_at, payload_hash, outcome) \
             VALUES ($1, $2, $3, $4, $5, $6, 'enrolled') \
             ON CONFLICT (request_id) DO NOTHING RETURNING request_id",
        )
        .bind(row.request_id)
        .bind(row.enrollment_code_id)
        .bind(row.computer_id)
        .bind(row.runner_id)
        .bind(row.enrolled_at)
        .bind(row.payload_hash.as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("enrollment_request_insert", e))?;
        if inserted.is_none() {
            return Err(IdentityError::StoreConflict(
                "request id already used".into(),
            ));
        }
        Ok(())
    }

    async fn runner_insert(&mut self, row: RunnerRow) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO runner (runner_id, computer_id, status, current_key_version, \
             created_at, last_authenticated_at, metadata) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(row.runner_id)
        .bind(row.computer_id)
        .bind(match row.status {
            RunnerStatus::Active => "active",
            RunnerStatus::Revoked => "revoked",
        })
        .bind(key_version_i64(row.current_key_version)?)
        .bind(row.created_at)
        .bind(row.last_authenticated_at)
        .bind(row.metadata)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("runner_insert", e))?;
        Ok(())
    }

    async fn runner_lock_active_by_computer(
        &mut self,
        computer_id: Uuid,
    ) -> Result<Option<RunnerRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                i64,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
                serde_json::Value,
            ),
        >(
            "SELECT runner_id, status, current_key_version, created_at, \
             last_authenticated_at, metadata FROM runner \
             WHERE computer_id = $1 AND status = 'active' FOR UPDATE",
        )
        .bind(computer_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("runner_lock_active_by_computer", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(RunnerRow {
            runner_id: row.0,
            computer_id,
            status: status_to_runner(&row.1)?,
            current_key_version: u64::try_from(row.2)
                .map_err(|_| IdentityError::StoreFailure("negative key_version".into()))?,
            created_at: row.3,
            last_authenticated_at: row.4,
            metadata: row.5,
        }))
    }

    async fn runner_get(&mut self, runner_id: Uuid) -> Result<Option<RunnerRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                String,
                i64,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
                serde_json::Value,
            ),
        >(
            "SELECT computer_id, status, current_key_version, created_at, \
             last_authenticated_at, metadata FROM runner WHERE runner_id = $1",
        )
        .bind(runner_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("runner_get", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(RunnerRow {
            runner_id,
            computer_id: row.0,
            status: status_to_runner(&row.1)?,
            current_key_version: u64::try_from(row.2)
                .map_err(|_| IdentityError::StoreFailure("negative key_version".into()))?,
            created_at: row.3,
            last_authenticated_at: row.4,
            metadata: row.5,
        }))
    }

    async fn runner_touch_authenticated(
        &mut self,
        runner_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<(), IdentityError> {
        sqlx::query("UPDATE runner SET last_authenticated_at = $1 WHERE runner_id = $2")
            .bind(now)
            .bind(runner_id)
            .execute(&mut *self.tx)
            .await
            .map_err(|e| map_err("runner_touch_authenticated", e))?;
        Ok(())
    }

    async fn runner_set_key_version(
        &mut self,
        runner_id: Uuid,
        key_version: u64,
    ) -> Result<(), IdentityError> {
        sqlx::query("UPDATE runner SET current_key_version = $1 WHERE runner_id = $2")
            .bind(key_version_i64(key_version)?)
            .bind(runner_id)
            .execute(&mut *self.tx)
            .await
            .map_err(|e| map_err("runner_set_key_version", e))?;
        Ok(())
    }

    async fn key_get_active(&mut self, runner_id: Uuid) -> Result<Option<KeyRow>, IdentityError> {
        let row = sqlx::query_as::<_, (i64, String, Vec<u8>, DateTime<Utc>, DateTime<Utc>)>(
            "SELECT key_version, algorithm, public_key, created_at, activated_at \
             FROM runner_public_key WHERE runner_id = $1 AND status = 'active'",
        )
        .bind(runner_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("key_get_active", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(KeyRow {
            runner_id,
            key_version: u64::try_from(row.0)
                .map_err(|_| IdentityError::StoreFailure("negative key_version".into()))?,
            algorithm: row.1,
            public_key: bytes32(row.2, "key_get_active")?,
            status: KeyStatus::Active,
            created_at: row.3,
            activated_at: row.4,
            revoked_at: None,
        }))
    }

    async fn key_insert_active(&mut self, row: KeyRow) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO runner_public_key (runner_id, key_version, algorithm, public_key, \
             status, created_at, activated_at, revoked_at) \
             VALUES ($1, $2, $3, $4, 'active', $5, $6, NULL)",
        )
        .bind(row.runner_id)
        .bind(key_version_i64(row.key_version)?)
        .bind(&row.algorithm)
        .bind(row.public_key.as_slice())
        .bind(row.created_at)
        .bind(row.activated_at)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("key_insert_active", e))?;
        Ok(())
    }

    async fn key_revoke(
        &mut self,
        runner_id: Uuid,
        key_version: u64,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError> {
        let revoked = sqlx::query_scalar::<_, Uuid>(
            "UPDATE runner_public_key SET status = 'revoked', revoked_at = $1 \
             WHERE runner_id = $2 AND key_version = $3 AND status = 'active' RETURNING runner_id",
        )
        .bind(now)
        .bind(runner_id)
        .bind(key_version_i64(key_version)?)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("key_revoke", e))?;
        Ok(revoked.is_some())
    }

    async fn challenge_insert(&mut self, row: ChallengeRow) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO runner_auth_challenge (challenge_id, runner_id, computer_id, purpose, \
             nonce_hash, key_version, issued_at, expires_at, consumed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(row.challenge_id)
        .bind(row.runner_id)
        .bind(row.computer_id)
        .bind(row.purpose.as_str())
        .bind(row.nonce_hash.as_slice())
        .bind(key_version_i64(row.key_version)?)
        .bind(row.issued_at)
        .bind(row.expires_at)
        .bind(row.consumed_at)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("challenge_insert", e))?;
        Ok(())
    }

    async fn challenge_lock(
        &mut self,
        challenge_id: Uuid,
    ) -> Result<Option<ChallengeRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                String,
                Vec<u8>,
                i64,
                DateTime<Utc>,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
            ),
        >(
            "SELECT runner_id, computer_id, purpose, nonce_hash, key_version, issued_at, \
             expires_at, consumed_at FROM runner_auth_challenge \
             WHERE challenge_id = $1 FOR UPDATE",
        )
        .bind(challenge_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("challenge_lock", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(ChallengeRow {
            challenge_id,
            runner_id: row.0,
            computer_id: row.1,
            purpose: purpose_from(&row.2)?,
            nonce_hash: bytes32(row.3, "challenge_lock")?,
            key_version: u64::try_from(row.4)
                .map_err(|_| IdentityError::StoreFailure("negative key_version".into()))?,
            issued_at: row.5,
            expires_at: row.6,
            consumed_at: row.7,
        }))
    }

    async fn challenge_consume(
        &mut self,
        challenge_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError> {
        let consumed = sqlx::query_scalar::<_, Uuid>(
            "UPDATE runner_auth_challenge SET consumed_at = $1 \
             WHERE challenge_id = $2 AND consumed_at IS NULL RETURNING challenge_id",
        )
        .bind(now)
        .bind(challenge_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("challenge_consume", e))?;
        Ok(consumed.is_some())
    }

    async fn rotation_request_get(
        &mut self,
        request_id: Uuid,
    ) -> Result<Option<IdempotentRotationRow>, IdentityError> {
        let row = sqlx::query_as::<_, (Uuid, i64, i64, DateTime<Utc>, Vec<u8>, Vec<u8>)>(
            "SELECT runner_id, from_key_version, to_key_version, rotated_at, new_public_key_hash, \
             payload_hash FROM runner_key_rotation WHERE request_id = $1",
        )
        .bind(request_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("rotation_request_get", e))?;
        let Some((
            runner_id,
            from_key_version,
            to_key_version,
            rotated_at,
            new_public_key_hash,
            payload_hash,
        )) = row
        else {
            return Ok(None);
        };
        Ok(Some(IdempotentRotationRow {
            request_id,
            runner_id,
            from_key_version: u64::try_from(from_key_version)
                .map_err(|_| IdentityError::StoreFailure("negative from_key_version".into()))?,
            to_key_version: u64::try_from(to_key_version)
                .map_err(|_| IdentityError::StoreFailure("negative to_key_version".into()))?,
            rotated_at,
            new_public_key_hash: bytes32(new_public_key_hash, "rotation_request_get")?,
            payload_hash: bytes32(payload_hash, "rotation_request_get")?,
        }))
    }

    async fn rotation_request_insert(
        &mut self,
        row: IdempotentRotationRow,
    ) -> Result<(), IdentityError> {
        let inserted = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO runner_key_rotation \
             (request_id, runner_id, from_key_version, to_key_version, rotated_at, new_public_key_hash, \
              payload_hash, outcome) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'rotated') \
             ON CONFLICT (request_id) DO NOTHING RETURNING request_id",
        )
        .bind(row.request_id)
        .bind(row.runner_id)
        .bind(key_version_i64(row.from_key_version)?)
        .bind(key_version_i64(row.to_key_version)?)
        .bind(row.rotated_at)
        .bind(row.new_public_key_hash.as_slice())
        .bind(row.payload_hash.as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("rotation_request_insert", e))?;
        if inserted.is_none() {
            return Err(IdentityError::StoreConflict(
                "request id already used".into(),
            ));
        }
        Ok(())
    }

    async fn rotation_credential_lock_by_random_hash(
        &mut self,
        random_code_hash: [u8; 32],
    ) -> Result<Option<RotationCredentialRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Uuid,
                Uuid,
                Vec<u8>,
                i64,
                i64,
                DateTime<Utc>,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
                Option<DateTime<Utc>>,
            ),
        >(
            "SELECT credential_id, request_id, runner_id, computer_id, new_public_key_hash, \
             from_key_version, to_key_version, created_at, expires_at, consumed_at, superseded_at \
             FROM runner_rotation_credential WHERE random_code_hash = $1 FOR UPDATE",
        )
        .bind(random_code_hash.as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("rotation_credential_lock_by_random_hash", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(RotationCredentialRow {
            credential_id: row.0,
            request_id: row.1,
            runner_id: row.2,
            computer_id: row.3,
            random_code_hash,
            new_public_key_hash: bytes32(row.4, "rotation_credential_lock")?,
            from_key_version: u64::try_from(row.5)
                .map_err(|_| IdentityError::StoreFailure("negative from_key_version".into()))?,
            to_key_version: u64::try_from(row.6)
                .map_err(|_| IdentityError::StoreFailure("negative to_key_version".into()))?,
            created_at: row.7,
            expires_at: row.8,
            consumed_at: row.9,
            superseded_at: row.10,
        }))
    }

    async fn rotation_credential_issue(
        &mut self,
        row: RotationCredentialRow,
        now: DateTime<Utc>,
    ) -> Result<u64, IdentityError> {
        // 先取代同 request_id 的活凭证（partial unique 保证至多一个），再插入。
        let superseded = sqlx::query_scalar::<_, Uuid>(
            "UPDATE runner_rotation_credential SET superseded_at = $1 \
             WHERE request_id = $2 AND consumed_at IS NULL AND superseded_at IS NULL \
             RETURNING credential_id",
        )
        .bind(now)
        .bind(row.request_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("rotation_credential_issue.supersede", e))?;
        sqlx::query(
            "INSERT INTO runner_rotation_credential \
             (credential_id, request_id, runner_id, computer_id, random_code_hash, \
              new_public_key_hash, from_key_version, to_key_version, created_at, expires_at, \
              consumed_at, superseded_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, NULL)",
        )
        .bind(row.credential_id)
        .bind(row.request_id)
        .bind(row.runner_id)
        .bind(row.computer_id)
        .bind(row.random_code_hash.as_slice())
        .bind(row.new_public_key_hash.as_slice())
        .bind(key_version_i64(row.from_key_version)?)
        .bind(key_version_i64(row.to_key_version)?)
        .bind(row.created_at)
        .bind(row.expires_at)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("rotation_credential_issue.insert", e))?;
        Ok(u64::from(superseded.is_some()))
    }

    async fn rotation_credential_consume(
        &mut self,
        credential_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError> {
        let consumed = sqlx::query_scalar::<_, Uuid>(
            "UPDATE runner_rotation_credential SET consumed_at = $1 \
             WHERE credential_id = $2 AND consumed_at IS NULL AND superseded_at IS NULL \
             RETURNING credential_id",
        )
        .bind(now)
        .bind(credential_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("rotation_credential_consume", e))?;
        Ok(consumed.is_some())
    }

    async fn sem_rotation_notice_get_open(
        &mut self,
    ) -> Result<Option<SemRotationNoticeRow>, IdentityError> {
        let row = sqlx::query_as::<_, SemNoticeRowTuple>(
            "SELECT notice_id, old_key_id, new_key_id, new_public_key, service_key_version, \
             issued_at, expires_at, closed_at FROM sem_key_rotation_notice \
             WHERE closed_at IS NULL ORDER BY issued_at DESC LIMIT 1",
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_notice_get_open", e))?;
        Ok(row.map(sem_notice_from_row).transpose()?)
    }

    async fn sem_rotation_notice_insert(
        &mut self,
        row: SemRotationNoticeRow,
    ) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO sem_key_rotation_notice \
             (notice_id, old_key_id, new_key_id, new_public_key, service_key_version, \
              issued_at, expires_at, closed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)",
        )
        .bind(row.notice_id)
        .bind(&row.old_key_id)
        .bind(&row.new_key_id)
        .bind(row.new_public_key.as_slice())
        .bind(i64::try_from(row.service_key_version).map_err(|_| {
            IdentityError::StoreFailure("service_key_version overflow for BIGINT".into())
        })?)
        .bind(row.issued_at)
        .bind(row.expires_at)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_notice_insert", e))?;
        Ok(())
    }

    async fn sem_rotation_notice_get(
        &mut self,
        notice_id: Uuid,
    ) -> Result<Option<SemRotationNoticeRow>, IdentityError> {
        let row = sqlx::query_as::<_, SemNoticeRowTuple>(
            "SELECT notice_id, old_key_id, new_key_id, new_public_key, service_key_version, \
             issued_at, expires_at, closed_at FROM sem_key_rotation_notice WHERE notice_id = $1",
        )
        .bind(notice_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_notice_get", e))?;
        Ok(row.map(sem_notice_from_row).transpose()?)
    }

    async fn sem_rotation_notice_max_version(&mut self) -> Result<u64, IdentityError> {
        let (max,): (Option<i64>,) =
            sqlx::query_as("SELECT max(service_key_version) FROM sem_key_rotation_notice")
                .fetch_one(&mut *self.tx)
                .await
                .map_err(|e| map_err("sem_rotation_notice_max_version", e))?;
        Ok(max.map(|v| u64::try_from(v).unwrap_or(0)).unwrap_or(0))
    }

    async fn sem_rotation_notice_close(
        &mut self,
        notice_id: Uuid,
        operator: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError> {
        let closed = sqlx::query_scalar::<_, Uuid>(
            "UPDATE sem_key_rotation_notice SET closed_at = $1, closed_by = $2, close_reason = $3 \
             WHERE notice_id = $4 AND closed_at IS NULL RETURNING notice_id",
        )
        .bind(now)
        .bind(operator)
        .bind(reason)
        .bind(notice_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_notice_close", e))?;
        Ok(closed.is_some())
    }

    async fn sem_rotation_runner_notice_get_or_create(
        &mut self,
        notice_id: Uuid,
        runner_id: Uuid,
        computer_id: Uuid,
        nonce: [u8; 32],
        nonce_hash: [u8; 32],
        now: DateTime<Utc>,
    ) -> Result<SemRotationRunnerNoticeRow, IdentityError> {
        sqlx::query(
            "INSERT INTO sem_key_rotation_runner_notice \
             (notice_id, runner_id, computer_id, nonce, nonce_hash, issued_at, acked_at, \
              ack_key_version) VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL) \
             ON CONFLICT (notice_id, runner_id) DO NOTHING",
        )
        .bind(notice_id)
        .bind(runner_id)
        .bind(computer_id)
        .bind(nonce.as_slice())
        .bind(nonce_hash.as_slice())
        .bind(now)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_runner_notice_get_or_create", e))?;
        self.sem_rotation_runner_notice_get(notice_id, runner_id)
            .await?
            .ok_or(IdentityError::StoreFailure(
                "sem rotation runner notice row vanished".into(),
            ))
    }

    async fn sem_rotation_runner_notice_ack(
        &mut self,
        notice_id: Uuid,
        runner_id: Uuid,
        ack_key_version: u64,
        now: DateTime<Utc>,
    ) -> Result<bool, IdentityError> {
        let acked = sqlx::query_as::<_, (Uuid, Uuid)>(
            "UPDATE sem_key_rotation_runner_notice SET acked_at = $1, ack_key_version = $2 \
             WHERE notice_id = $3 AND runner_id = $4 AND acked_at IS NULL \
             RETURNING notice_id, runner_id",
        )
        .bind(now)
        .bind(key_version_i64(ack_key_version)?)
        .bind(notice_id)
        .bind(runner_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_runner_notice_ack", e))?;
        Ok(acked.is_some())
    }

    async fn sem_rotation_runner_notice_get(
        &mut self,
        notice_id: Uuid,
        runner_id: Uuid,
    ) -> Result<Option<SemRotationRunnerNoticeRow>, IdentityError> {
        let row = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Vec<u8>,
                Vec<u8>,
                DateTime<Utc>,
                Option<DateTime<Utc>>,
                Option<i64>,
            ),
        >(
            "SELECT notice_id, computer_id, nonce, nonce_hash, issued_at, acked_at, \
             ack_key_version FROM sem_key_rotation_runner_notice \
             WHERE notice_id = $1 AND runner_id = $2",
        )
        .bind(notice_id)
        .bind(runner_id)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_runner_notice_get", e))?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(SemRotationRunnerNoticeRow {
            notice_id,
            runner_id,
            computer_id: row.1,
            nonce: bytes32(row.2, "sem_rotation_runner_notice_get.nonce")?,
            nonce_hash: bytes32(row.3, "sem_rotation_runner_notice_get.nonce_hash")?,
            issued_at: row.4,
            acked_at: row.5,
            ack_key_version: row
                .6
                .map(u64::try_from)
                .transpose()
                .map_err(|_| IdentityError::StoreFailure("negative ack_key_version".into()))?,
        }))
    }

    async fn sem_rotation_runner_notice_list(
        &mut self,
        notice_id: Uuid,
    ) -> Result<Vec<RunnerRotationStatusRow>, IdentityError> {
        let rows = sqlx::query_as::<
            _,
            (
                Uuid,
                Uuid,
                Option<Vec<u8>>,
                Option<DateTime<Utc>>,
                Option<i64>,
            ),
        >(
            "SELECT r.computer_id, r.runner_id, n.nonce_hash, n.acked_at, n.ack_key_version \
             FROM runner r \
             LEFT JOIN sem_key_rotation_runner_notice n \
               ON n.notice_id = $1 AND n.runner_id = r.runner_id \
             WHERE r.status = 'active' ORDER BY r.created_at",
        )
        .bind(notice_id)
        .fetch_all(&mut *self.tx)
        .await
        .map_err(|e| map_err("sem_rotation_runner_notice_list", e))?;
        rows.into_iter()
            .map(|row| {
                Ok(RunnerRotationStatusRow {
                    computer_id: row.0,
                    runner_id: row.1,
                    notice: row
                        .2
                        .map(|nonce_hash| {
                            Ok(SemRotationRunnerNoticeRow {
                                notice_id,
                                runner_id: row.1,
                                computer_id: row.0,
                                // status 视图不外送 nonce 明文。
                                nonce: [0; 32],
                                nonce_hash: bytes32(nonce_hash, "sem_rotation_runner_notice_list")?,
                                issued_at: Utc::now(),
                                acked_at: row.3,
                                ack_key_version: row.4.map(u64::try_from).transpose().map_err(
                                    |_| {
                                        IdentityError::StoreFailure(
                                            "negative ack_key_version".into(),
                                        )
                                    },
                                )?,
                            })
                        })
                        .transpose()?,
                })
            })
            .collect()
    }

    async fn audit_insert(&mut self, row: AuditEventRow) -> Result<(), IdentityError> {
        sqlx::query(
            "INSERT INTO identity_audit_event (event_id, occurred_at, action, computer_id, \
             runner_id, enrollment_code_id, key_version, operator, detail) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(row.event_id)
        .bind(row.occurred_at)
        .bind(row.action)
        .bind(row.computer_id)
        .bind(row.runner_id)
        .bind(row.enrollment_code_id)
        .bind(row.key_version.map(key_version_i64).transpose()?)
        .bind(row.operator)
        .bind(row.detail)
        .execute(&mut *self.tx)
        .await
        .map_err(|e| map_err("audit_insert", e))?;
        Ok(())
    }

    async fn accepted_executions_pending_release(&mut self) -> Result<u64, IdentityError> {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM execution WHERE infrastructure_state = 'accepted'",
        )
        .fetch_one(&mut *self.tx)
        .await
        .map_err(|e| map_err("accepted_executions_pending_release", e))?;
        Ok(count.max(0) as u64)
    }
}
