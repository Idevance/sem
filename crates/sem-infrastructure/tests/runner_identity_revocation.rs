//! PostgreSQL integration coverage for Runner generation revocation.
//!
//! These tests exercise transaction rollback, append-only parent/child audit receipts,
//! generation-scoped replay, stale enrollment-code invalidation, and the FK lock mode
//! required to avoid the redeem/revoke Computer-row deadlock.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sem_application::identity::{redeem, revoke_runner, RedeemCommand, RevokeRunnerCommand};
use sem_application::identity_ports::IdentityPorts;
use sem_domain::IdentityError;
use sem_infrastructure::identity::crypto::ServiceKeySignerAdapter;
use sem_infrastructure::identity::crypto::{
    Ed25519RunnerKeyVerifier, OsIdGenerator, OsRandomSource, Sha256CodeHasher, SystemClock,
};
use sem_infrastructure::identity::service_key::ServiceIdentityKey;
use sem_infrastructure::identity::store::PgIdentityTx;
use sem_protocol::format_enrollment_code;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

fn test_ports(service_key: Arc<ServiceIdentityKey>) -> IdentityPorts {
    IdentityPorts {
        clock: Arc::new(SystemClock),
        ids: Arc::new(OsIdGenerator),
        random: Arc::new(OsRandomSource),
        hasher: Arc::new(Sha256CodeHasher),
        verifier: Arc::new(Ed25519RunnerKeyVerifier),
        signer: Arc::new(ServiceKeySignerAdapter::new(service_key)),
    }
}

fn service_key() -> Arc<ServiceIdentityKey> {
    let dir = std::env::temp_dir().join(format!(
        "sem-runner-revoke-it-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    ServiceIdentityKey::load_or_create(&dir.join("sem-service-key.json"))
        .expect("service identity key")
}

struct Seed {
    computer_id: Uuid,
    runner_id: Uuid,
    outstanding_codes: Vec<Uuid>,
    consumed_code_id: Uuid,
}

async fn seed_runner(pool: &PgPool) -> Seed {
    let computer_id = Uuid::new_v4();
    let runner_id = Uuid::new_v4();
    sqlx::query("INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'runner-revoke-it')")
        .bind(computer_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runner (runner_id, computer_id, status, current_key_version) VALUES ($1, $2, 'active', 1)")
        .bind(runner_id)
        .bind(computer_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO runner_public_key (runner_id, key_version, algorithm, public_key, status) VALUES ($1, 1, 'ed25519', $2, 'active')")
        .bind(runner_id)
        .bind([0x21u8; 32].as_slice())
        .execute(pool)
        .await
        .unwrap();

    let mut outstanding_codes = Vec::new();
    for byte in [0x31u8, 0x32u8] {
        let enrollment_code_id = Uuid::new_v4();
        outstanding_codes.push(enrollment_code_id);
        sqlx::query(
            "INSERT INTO computer_enrollment_code (enrollment_code_id, computer_id, random_code_hash, created_by, expires_at) VALUES ($1, $2, $3, 'test-operator', now() + interval '10 minutes')",
        )
        .bind(enrollment_code_id)
        .bind(computer_id)
        .bind([byte; 32].as_slice())
        .execute(pool)
        .await
        .unwrap();
    }

    let consumed_code_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO computer_enrollment_code (enrollment_code_id, computer_id, random_code_hash, created_by, expires_at, consumed_at, consumed_by_runner_id) VALUES ($1, $2, $3, 'test-operator', now() + interval '10 minutes', now(), $4)",
    )
    .bind(consumed_code_id)
    .bind(computer_id)
    .bind([0x33u8; 32].as_slice())
    .bind(runner_id)
    .execute(pool)
    .await
    .unwrap();

    Seed {
        computer_id,
        runner_id,
        outstanding_codes,
        consumed_code_id,
    }
}

async fn attempt_revoke(
    pool: &PgPool,
    ports: &IdentityPorts,
    cmd: RevokeRunnerCommand,
) -> Result<sem_application::identity::RevokeRunnerOutcome, IdentityError> {
    let mut tx = PgIdentityTx::begin(pool).await.unwrap();
    let result = revoke_runner(&mut tx, ports, cmd).await;
    match &result {
        Ok(_) => tx.commit().await.unwrap(),
        Err(_) => tx.rollback().await,
    }
    result
}

fn command(computer_id: Uuid, runner_id: Uuid) -> RevokeRunnerCommand {
    RevokeRunnerCommand {
        computer_id,
        expected_runner_id: runner_id,
        operator: "admin-integration-test".into(),
        reason: "runner host identity lost".into(),
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn revoke_invalidates_only_outstanding_codes_and_replays_exact_receipt(pool: PgPool) {
    let seed = seed_runner(&pool).await;
    let ports = test_ports(service_key());

    let outcome = attempt_revoke(&pool, &ports, command(seed.computer_id, seed.runner_id))
        .await
        .expect("revoke");
    assert!(!outcome.replay);
    assert_eq!(outcome.invalidated_enrollment_codes, 2);

    let runner_status: String =
        sqlx::query_scalar("SELECT status FROM runner WHERE runner_id = $1")
            .bind(seed.runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runner_status, "revoked");

    let key_status: String = sqlx::query_scalar(
        "SELECT status FROM runner_public_key WHERE runner_id = $1 AND key_version = 1",
    )
    .bind(seed.runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(key_status, "revoked");

    let revoked_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM computer_enrollment_code WHERE computer_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        revoked_count, 2,
        "only the two outstanding codes are revoked"
    );

    let consumed_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM computer_enrollment_code WHERE enrollment_code_id = $1",
    )
    .bind(seed.consumed_code_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!consumed_revoked, "a consumed code must not be rewritten");

    let parent: (Uuid, serde_json::Value) = sqlx::query_as(
        "SELECT event_id, detail FROM identity_audit_event WHERE action = 'runner.revoked' AND computer_id = $1 AND runner_id = $2",
    )
    .bind(seed.computer_id)
    .bind(seed.runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(parent.0, outcome.revocation_event_id);
    assert_eq!(
        parent.1["invalidated_enrollment_codes"]["count"],
        serde_json::json!(2)
    );
    assert_eq!(
        parent.1["sem_observed"]["expected_runner_id_supplied"],
        serde_json::json!(true)
    );
    assert_eq!(
        parent.1["revoke_scope"]["process_stop_claimed"],
        serde_json::json!(false)
    );
    assert_eq!(
        parent.1["revoke_scope"]["execution_state_changed"],
        serde_json::json!(false)
    );

    let children: Vec<(Uuid, Option<Uuid>, serde_json::Value)> = sqlx::query_as(
        "SELECT enrollment_code_id, runner_id, detail FROM identity_audit_event WHERE action = 'enrollment.revoked' AND computer_id = $1 ORDER BY enrollment_code_id",
    )
    .bind(seed.computer_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut expected = seed.outstanding_codes.clone();
    expected.sort_unstable();
    assert_eq!(children.len(), 2);
    assert_eq!(
        children.iter().map(|row| row.0).collect::<Vec<_>>(),
        expected
    );
    for (code_id, runner_id, detail) in children {
        assert_eq!(
            runner_id, None,
            "child event subject is the enrollment code"
        );
        assert_eq!(detail["reason"], "runner_revocation");
        assert_eq!(detail["triggering_runner_id"], seed.runner_id.to_string());
        assert_eq!(
            detail["triggering_runner_revocation_event_id"],
            outcome.revocation_event_id.to_string()
        );
        assert_eq!(detail["operator_reason"], "runner host identity lost");
        assert!(seed.outstanding_codes.contains(&code_id));
    }

    let replay = attempt_revoke(
        &pool,
        &ports,
        RevokeRunnerCommand {
            reason: "delayed retry must not touch newer credentials".into(),
            ..command(seed.computer_id, seed.runner_id)
        },
    )
    .await
    .expect("receipt replay");
    assert!(replay.replay);
    assert_eq!(replay.revocation_event_id, outcome.revocation_event_id);
    assert_eq!(replay.invalidated_enrollment_codes, 2);
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event WHERE computer_id = $1 AND action IN ('runner.revoked', 'enrollment.revoked')",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit_count, 3,
        "receipt replay must not append duplicate events"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn b_same_reenrollment_uses_new_runner_and_old_receipt_does_not_touch_new_codes(
    pool: PgPool,
) {
    let seed = seed_runner(&pool).await;
    let ports = test_ports(service_key());
    let revoked = attempt_revoke(&pool, &ports, command(seed.computer_id, seed.runner_id))
        .await
        .expect("old generation revoke");

    let redeem_random = [0x51u8; 32];
    let still_outstanding_random = [0x52u8; 32];
    let redeem_code_id = Uuid::new_v4();
    let still_outstanding_code_id = Uuid::new_v4();
    for (code_id, random) in [
        (redeem_code_id, redeem_random),
        (still_outstanding_code_id, still_outstanding_random),
    ] {
        let code_hash = Sha256::digest(random);
        sqlx::query(
            "INSERT INTO computer_enrollment_code (enrollment_code_id, computer_id, random_code_hash, created_by, expires_at) VALUES ($1, $2, $3, 'post-revoke-operator', now() + interval '10 minutes')",
        )
        .bind(code_id)
        .bind(seed.computer_id)
        .bind(code_hash.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    }

    let new_key = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
    let code = format_enrollment_code(seed.computer_id, &redeem_random);
    let mut tx = PgIdentityTx::begin(&pool).await.unwrap();
    let enrolled = redeem(
        &mut tx,
        &ports,
        RedeemCommand {
            request_id: Uuid::new_v4(),
            computer_id: seed.computer_id,
            enrollment_code: code,
            public_key: new_key.verifying_key().to_bytes().to_vec(),
            algorithm: "ed25519".into(),
            runner_metadata: serde_json::json!({"runner_version":"integration-test"}),
            transport: "test".into(),
        },
    )
    .await
    .expect("B-same re-enrollment");
    tx.commit().await.unwrap();

    assert_eq!(enrolled.computer_id, seed.computer_id);
    assert_ne!(enrolled.runner_id, seed.runner_id);
    assert_eq!(enrolled.key_version, 1);

    // A delayed retry for the old generation must replay its exact receipt and
    // must not invalidate credentials issued after that original revoke.
    let replay = attempt_revoke(
        &pool,
        &ports,
        RevokeRunnerCommand {
            reason: "delayed retry for old generation".into(),
            ..command(seed.computer_id, seed.runner_id)
        },
    )
    .await
    .expect("old generation receipt replay");
    assert!(replay.replay);
    assert_eq!(replay.revocation_event_id, revoked.revocation_event_id);

    let new_runner_status: String =
        sqlx::query_scalar("SELECT status FROM runner WHERE runner_id = $1")
            .bind(enrolled.runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(new_runner_status, "active");

    let untouched_code_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM computer_enrollment_code WHERE enrollment_code_id = $1",
    )
    .bind(still_outstanding_code_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !untouched_code_revoked,
        "old receipt replay must not revoke newer codes"
    );

    let active_runner_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM runner WHERE computer_id = $1 AND status = 'active'",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active_runner_count, 1);
}

#[sqlx::test(migrations = "../../migrations")]
async fn wrong_runner_generation_rolls_back_code_invalidation(pool: PgPool) {
    let seed = seed_runner(&pool).await;
    let ports = test_ports(service_key());
    let err = attempt_revoke(&pool, &ports, command(seed.computer_id, Uuid::new_v4()))
        .await
        .expect_err("wrong generation must fail closed");
    assert_eq!(err, IdentityError::RunnerIdMismatch);

    let runner_status: String =
        sqlx::query_scalar("SELECT status FROM runner WHERE runner_id = $1")
            .bind(seed.runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runner_status, "active");
    let revoked_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM computer_enrollment_code WHERE computer_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        revoked_count, 0,
        "transaction rollback must restore code state"
    );
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event WHERE computer_id = $1 AND action = 'runner.revoked'",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 0);
}

#[sqlx::test(migrations = "../../migrations")]
async fn child_audit_failure_rolls_back_parent_and_identity_mutations(pool: PgPool) {
    let seed = seed_runner(&pool).await;
    let ports = test_ports(service_key());
    sqlx::query(
        "CREATE FUNCTION reject_runner_revoke_child() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected child audit failure'; END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_runner_revoke_child BEFORE INSERT ON identity_audit_event FOR EACH ROW WHEN (NEW.action = 'enrollment.revoked') EXECUTE FUNCTION reject_runner_revoke_child()",
    )
    .execute(&pool)
    .await
    .unwrap();

    let err = attempt_revoke(&pool, &ports, command(seed.computer_id, seed.runner_id))
        .await
        .expect_err("child audit failure must abort revoke");
    assert!(matches!(err, IdentityError::StoreFailure(_)));

    sqlx::query("DROP TRIGGER reject_runner_revoke_child ON identity_audit_event")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION reject_runner_revoke_child()")
        .execute(&pool)
        .await
        .unwrap();

    let runner_status: String =
        sqlx::query_scalar("SELECT status FROM runner WHERE runner_id = $1")
            .bind(seed.runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runner_status, "active");
    let key_status: String = sqlx::query_scalar(
        "SELECT status FROM runner_public_key WHERE runner_id = $1 AND key_version = 1",
    )
    .bind(seed.runner_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(key_status, "active");
    let revoked_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM computer_enrollment_code WHERE computer_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revoked_count, 0);
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event WHERE computer_id = $1 AND action IN ('runner.revoked', 'enrollment.revoked')",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit_count, 0,
        "parent receipt must roll back with failed child"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn computer_no_key_update_is_compatible_with_redeem_fk_key_share(pool: PgPool) {
    let computer_id = Uuid::new_v4();
    let enrollment_code_id = Uuid::new_v4();
    sqlx::query("INSERT INTO computer (computer_id, status, display_name) VALUES ($1, 'active', 'fk-lock-test')")
        .bind(computer_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO computer_enrollment_code (enrollment_code_id, computer_id, random_code_hash, created_by, expires_at) VALUES ($1, $2, $3, 'test', now() + interval '10 minutes')",
    )
    .bind(enrollment_code_id)
    .bind(computer_id)
    .bind([0x44u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();

    // Session A models revoke's Computer serialization anchor.
    let mut revoke_session = pool.begin().await.unwrap();
    sqlx::query("SELECT computer_id FROM computer WHERE computer_id = $1 FOR NO KEY UPDATE")
        .bind(computer_id)
        .fetch_one(&mut *revoke_session)
        .await
        .unwrap();

    // Session B follows redeem's order: enrollment-code row first, then Runner INSERT.
    let mut redeem_session = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '500ms'")
        .execute(&mut *redeem_session)
        .await
        .unwrap();
    sqlx::query(
        "SELECT enrollment_code_id FROM computer_enrollment_code WHERE enrollment_code_id = $1 FOR UPDATE",
    )
    .bind(enrollment_code_id)
    .fetch_one(&mut *redeem_session)
    .await
    .unwrap();

    // With no active generation yet, this INSERT reaches the FK check. Its implicit
    // FOR KEY SHARE must be compatible with Session A's FOR NO KEY UPDATE.
    sqlx::query(
        "INSERT INTO runner (runner_id, computer_id, status, current_key_version, metadata) VALUES ($1, $2, 'active', 1, '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(computer_id)
    .execute(&mut *redeem_session)
    .await
    .expect("FK KEY SHARE must not wait behind Computer FOR NO KEY UPDATE");

    redeem_session.rollback().await.unwrap();
    revoke_session.commit().await.unwrap();
}


async fn insert_redeemable_code(
    pool: &PgPool,
    computer_id: Uuid,
    enrollment_code_id: Uuid,
    random: [u8; 32],
) {
    let hash = Sha256::digest(random);
    sqlx::query(
        "INSERT INTO computer_enrollment_code (enrollment_code_id, computer_id, random_code_hash, created_by, expires_at) VALUES ($1, $2, $3, 'race-test-operator', now() + interval '10 minutes')",
    )
    .bind(enrollment_code_id)
    .bind(computer_id)
    .bind(hash.as_slice())
    .execute(pool)
    .await
    .unwrap();
}

fn redeem_command(computer_id: Uuid, random: [u8; 32]) -> RedeemCommand {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
    RedeemCommand {
        request_id: Uuid::new_v4(),
        computer_id,
        enrollment_code: format_enrollment_code(computer_id, &random),
        public_key: key.verifying_key().to_bytes().to_vec(),
        algorithm: "ed25519".into(),
        runner_metadata: serde_json::json!({"runner_version":"redeem-revoke-race-test"}),
        transport: "test".into(),
    }
}

async fn attempt_redeem(
    pool: &PgPool,
    ports: &IdentityPorts,
    cmd: RedeemCommand,
) -> Result<sem_application::identity::RedeemOutcome, IdentityError> {
    let mut tx = PgIdentityTx::begin(pool).await.unwrap();
    let result = redeem(&mut tx, ports, cmd).await;
    match &result {
        Ok(_) => tx.commit().await.unwrap(),
        Err(_) => tx.rollback().await,
    }
    result
}

/// Wait until another PostgreSQL backend is genuinely queued on an enrollment-code
/// row lock. This avoids treating task start order as evidence of transaction order.
async fn wait_for_enrollment_code_lock_wait(pool: &PgPool) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query ILIKE '%computer_enrollment_code%FOR UPDATE%')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected a PostgreSQL backend to wait on an enrollment-code FOR UPDATE lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn wait_for_runner_insert_pg_sleep(pool: &PgPool) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let sleeping: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep' AND query ILIKE 'INSERT INTO runner%')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if sleeping {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "redeem must reach Runner INSERT while holding its enrollment-code row lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn redeem_holding_code_lock_and_revoke_waiting_completes_without_deadlock(pool: PgPool) {
    let seed = seed_runner(&pool).await;
    let ports = test_ports(service_key());
    let random = [0x61u8; 32];
    let code_id = Uuid::from_u128(u128::MAX);
    insert_redeemable_code(&pool, seed.computer_id, code_id, random).await;

    // Hold the real redeem use case inside Runner INSERT, after it has locked the
    // code row. The trigger is a deterministic concurrency barrier, not product logic.
    sqlx::query(
        "CREATE FUNCTION pause_runner_insert_for_race() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1.5); RETURN NEW; END $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER pause_runner_insert_for_race BEFORE INSERT ON runner FOR EACH ROW EXECUTE FUNCTION pause_runner_insert_for_race()",
    )
    .execute(&pool)
    .await
    .unwrap();

    let redeem_pool = pool.clone();
    let redeem_ports = ports.clone();
    let redeem_cmd = redeem_command(seed.computer_id, random);
    let redeem_task = tokio::spawn(async move {
        attempt_redeem(&redeem_pool, &redeem_ports, redeem_cmd).await
    });
    wait_for_runner_insert_pg_sleep(&pool).await;

    // Revoke now acquires Computer FOR NO KEY UPDATE and queues behind the
    // redeem-held enrollment row. The real redeem path can finish its INSERT
    // attempt; the existing active Runner makes it fail with ComputerOccupied.
    let revoke_pool = pool.clone();
    let revoke_ports = ports.clone();
    let revoke_cmd = command(seed.computer_id, seed.runner_id);
    let revoke_task = tokio::spawn(async move {
        attempt_revoke(&revoke_pool, &revoke_ports, revoke_cmd).await
    });
    wait_for_enrollment_code_lock_wait(&pool).await;

    let redeem_error = redeem_task
        .await
        .expect("redeem task must not panic")
        .expect_err("the active Runner generation must reject a second active Runner");
    assert_eq!(redeem_error, IdentityError::ComputerOccupied);

    let revoked = revoke_task
        .await
        .expect("revoke task must not panic")
        .expect("revoke must complete after redeem releases the code row");
    assert!(!revoked.replay);
    assert_eq!(revoked.invalidated_enrollment_codes, 3);

    sqlx::query("DROP TRIGGER pause_runner_insert_for_race ON runner")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION pause_runner_insert_for_race()")
        .execute(&pool)
        .await
        .unwrap();

    let runner_status: String =
        sqlx::query_scalar("SELECT status FROM runner WHERE runner_id = $1")
            .bind(seed.runner_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runner_status, "revoked");
    let code_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM computer_enrollment_code WHERE enrollment_code_id = $1",
    )
    .bind(code_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(code_revoked);

    let redeem_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event WHERE computer_id = $1 AND action IN ('runner.enrolled', 'enrollment.redeemed')",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(redeem_audit_count, 0, "failed redeem must roll back all writes");
}

#[sqlx::test(migrations = "../../migrations")]
async fn redeem_waiting_on_revoke_code_lock_observes_revoked_code(pool: PgPool) {
    let seed = seed_runner(&pool).await;
    let ports = test_ports(service_key());
    let random = [0x62u8; 32];
    let code_id = Uuid::new_v4();
    insert_redeemable_code(&pool, seed.computer_id, code_id, random).await;

    // Session A executes the real revoke use case but deliberately keeps its
    // transaction open after all Computer/code/Runner/key/audit writes.
    let mut revoke_tx = PgIdentityTx::begin(&pool).await.unwrap();
    let revoked = revoke_runner(
        &mut revoke_tx,
        &ports,
        command(seed.computer_id, seed.runner_id),
    )
    .await
    .expect("revoke use case");
    assert_eq!(revoked.invalidated_enrollment_codes, 3);

    // Session B executes the real redeem use case and must queue on the code row.
    let redeem_pool = pool.clone();
    let redeem_ports = ports.clone();
    let redeem_cmd = redeem_command(seed.computer_id, random);
    let redeem_task = tokio::spawn(async move {
        attempt_redeem(&redeem_pool, &redeem_ports, redeem_cmd).await
    });
    wait_for_enrollment_code_lock_wait(&pool).await;

    revoke_tx.commit().await.unwrap();
    let redeem_result = redeem_task
        .await
        .expect("redeem task must not panic");
    assert_eq!(
        redeem_result.expect_err("revoked enrollment code must not redeem"),
        IdentityError::CodeRevoked
    );

    let active_runner_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM runner WHERE computer_id = $1 AND status = 'active'",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active_runner_count, 0);

    let event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_audit_event WHERE computer_id = $1 AND action IN ('runner.revoked', 'enrollment.revoked')",
    )
    .bind(seed.computer_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(event_count, 4, "one parent plus three code-child receipts");
}
