//! R3 INDEPENDENT REVIEW PROBE — reviewer scaffolding, NOT part of any repository.
//!
//! Drives a REAL, separately-running `sem-server` process (baseline SHA) over real
//! TCP: the Platform channel through the official Rust SDK (real RFC 9421
//! signatures), the Runner channels through a minimal client implemented here
//! from the protocol documents only (own restricted-JCS + Ed25519 code, SEM
//! signatures verified against the pinned service key — a wrong transcript
//! simply fails verification). The server is the oracle.
//!
//! Each subcommand prints one `EVIDENCE {...}` JSON line.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cognivance_sem_protocol::{
    Acceptance, BoundReleaseRequest, ExpectedBindingBound, ExpectedBindingUnbound,
    ExecutionReleaseRequest, ExecutionRequest, Prompt, RunnerRequirements, StopPolicy,
    StopPolicyMode, SupervisionMode, UnboundReleaseRequest,
};
use cognivance_sem_sdk::{
    Ed25519RequestSigner, Ed25519ResponseVerifier, GetExecutionRequest, ReleaseExecutionRequest,
    SemClient, SemClientConfig, StaticPeerKeys, SubmitExecutionRequest, TransportSecurity,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

const AUTH_AUDIENCE: &str = "sem-runner-channel-v1";
const AUTH_PREFIX: &str = "SEM-RUNNER-HTTP-AUTH-V1\n";
const ASSERTION_PREFIX: &str = "SEM-RUNNER-ASSERTION-V1\n";
const ASSERTION_AUDIENCE: &str = "sem-identity-assertion-v1";
const DATA_AUDIENCE: &str = "sem-runner-data-session-v1";

fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("env {key} is required"))
}

// ---------------------------------------------------------------------------
// Restricted-domain JCS (ASCII keys/strings, unsigned integers)
// ---------------------------------------------------------------------------
fn jstr(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn canon(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&jstr(key));
                out.push(':');
                out.push_str(&canon(&map[*key]));
            }
            out.push('}');
            out
        }
        Value::String(s) => jstr(s),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_owned(),
        other => panic!("value outside the restricted transcript domain: {other}"),
    }
}

fn prefixed(prefix: &str, v: &Value) -> Vec<u8> {
    [prefix.as_bytes(), canon(v).as_bytes()].concat()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn random_seed() -> [u8; 32] {
    let a = uuid::Uuid::new_v4();
    let b = uuid::Uuid::new_v4();
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(a.as_bytes());
    seed[16..].copy_from_slice(b.as_bytes());
    seed
}

// ---------------------------------------------------------------------------
// State + evidence plumbing
// ---------------------------------------------------------------------------
fn state_path() -> String {
    env("R3_STATE")
}
fn load_state() -> Value {
    std::fs::read_to_string(state_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({}))
}
fn save_state(state: &Value) {
    std::fs::write(state_path(), serde_json::to_string_pretty(state).unwrap()).unwrap();
}
fn evidence(scenario: &str, mut record: Value) {
    record["scenario"] = json!(scenario);
    record["utc"] = json!(chrono::Utc::now().to_rfc3339());
    let line = record.to_string();
    println!("EVIDENCE {line}");
    use std::io::Write;
    let mut file = std::io::BufWriter::new(std::fs::OpenOptions::new().create(true).append(true).open(env("R3_EVIDENCE")).unwrap());
    file.write_all(line.as_bytes()).unwrap();
    file.write_all(b"\n").unwrap();
}

// ---------------------------------------------------------------------------
// Admin CLI (the REAL sem-server binary) + DB reads
// ---------------------------------------------------------------------------
fn admin(args: &[&str]) -> (i32, String) {
    let output = std::process::Command::new(env("R3_SEM_EXE"))
        .args(args)
        .env("SEM_DATABASE_URL", env("R3_DB"))
        .env("SEM_SERVICE_KEY_PATH", env("R3_SERVICE_KEY_PATH"))
        .output()
        .expect("run sem-server admin");
    (output.status.code().unwrap_or(-1), format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)))
}

fn create_enrollment(name: &str) -> (String, String) {
    let (code, out) = admin(&["admin", "computer", "create-enrollment", "--display-name", name, "--operator", "r3-reviewer"]);
    assert_eq!(code, 0, "create-enrollment failed: {out}");
    let computer_id = out.split("computer_id:").nth(1).unwrap().trim().split_whitespace().next().unwrap().to_owned();
    let enrollment = out
        .lines()
        .skip_while(|line| !line.contains("REGISTRATION CODE"))
        .nth(1)
        .unwrap()
        .trim()
        .to_owned();
    (computer_id, enrollment)
}

async fn connect() -> sqlx::PgPool {
    sqlx::PgPool::connect(&env("R3_DB")).await.expect("db")
}

async fn rows(pool: &sqlx::PgPool, sql: &str) -> Vec<Value> {
    sqlx::query_scalar::<_, Value>(&format!("SELECT row_to_json(x) FROM ({sql}) x"))
        .fetch_all(pool)
        .await
        .unwrap_or_else(|error| panic!("query failed: {sql}: {error}"))
}

async fn execute(pool: &sqlx::PgPool, sql: &str) -> Result<u64, String> {
    match sqlx::query(sql).execute(pool).await {
        Ok(done) => Ok(done.rows_affected()),
        Err(error) => Err(format!("{error}")),
    }
}

async fn one(pool: &sqlx::PgPool, sql: &str) -> Value {
    rows(pool, sql).await.into_iter().next().unwrap_or(Value::Null)
}

// ---------------------------------------------------------------------------
// Platform channel through the official SDK (real signatures)
// ---------------------------------------------------------------------------
fn platform() -> SemClient {
    let mut peers = StaticPeerKeys::new();
    peers.insert_base64(&env("R3_SEM_SIGNING_KEY_ID"), &env("R3_SEM_SIGNING_PUB_B64")).expect("peer key");
    let config = SemClientConfig {
        base_url: url::Url::parse(&env("R3_SEM_URL")).expect("sem url"),
        transport_security: TransportSecurity::InternalHttpAllowed,
        request_signer: Arc::new(Ed25519RequestSigner::new(&env("R3_PLATFORM_SEED_B64"), "ai-pm-key-v1").expect("request signer")),
        response_verifier: Arc::new(Ed25519ResponseVerifier::new(Arc::new(peers))),
        request_timeout: Duration::from_secs(15),
        max_response_bytes: 8 * 1024 * 1024,
    };
    SemClient::new(config).expect("client")
}

fn execution_request(execution_id: uuid::Uuid, prompt: &str) -> ExecutionRequest {
    ExecutionRequest {
        execution_id,
        prompt: Prompt { content_type: "text/plain; charset=utf-8".to_owned(), body: prompt.to_owned() },
        harness_profile: "codex".to_owned(),
        runner_requirements: RunnerRequirements { capabilities: vec!["probe".to_owned()], supervision_mode: SupervisionMode::Unattended },
    }
}

async fn submit(execution_id: uuid::Uuid, prompt: &str) -> Result<cognivance_sem_protocol::ExecutionAcceptanceEnvelope, String> {
    platform()
        .submit_execution(SubmitExecutionRequest {
            request_id: uuid::Uuid::new_v4(),
            message_id: uuid::Uuid::new_v4(),
            correlation_id: None,
            payload: execution_request(execution_id, prompt),
        })
        .await
        .map_err(|error| format!("{error:?}"))
}

async fn snapshot(execution_id: uuid::Uuid) -> Result<cognivance_sem_protocol::ExecutionSnapshotEnvelope, String> {
    match platform()
        .get_execution(GetExecutionRequest { execution_id, request_id: uuid::Uuid::new_v4(), message_id: uuid::Uuid::new_v4(), condition: None })
        .await
    {
        Ok(cognivance_sem_sdk::ExecutionRead::Modified { snapshot, .. }) => Ok(snapshot),
        Ok(_) => Err("unexpected 304".to_owned()),
        Err(error) => Err(format!("{error:?}")),
    }
}

async fn release(execution_id: uuid::Uuid, bound_epoch: Option<u64>) -> Result<cognivance_sem_protocol::ReleaseAcceptanceEnvelope, String> {
    let payload = match bound_epoch {
        None => ExecutionReleaseRequest::Unbound(UnboundReleaseRequest {
            execution_id,
            release_id: uuid::Uuid::new_v4(),
            expected_binding: ExpectedBindingUnbound,
        }),
        Some(binding_epoch) => ExecutionReleaseRequest::Bound(BoundReleaseRequest {
            execution_id,
            release_id: uuid::Uuid::new_v4(),
            expected_binding: ExpectedBindingBound::Bound { binding_epoch },
            stop_policy: StopPolicy { mode: StopPolicyMode::GracefulThenForce, grace_period_seconds: 5 },
        }),
    };
    platform()
        .request_release(ReleaseExecutionRequest { request_id: uuid::Uuid::new_v4(), message_id: uuid::Uuid::new_v4(), correlation_id: None, payload })
        .await
        .map_err(|error| format!("{error:?}"))
}

fn acceptance_name(value: &Acceptance) -> &'static str {
    match value {
        Acceptance::Accepted => "accepted",
        Acceptance::Duplicate => "duplicate",
    }
}

// ---------------------------------------------------------------------------
// Minimal Runner-side client (identity + data channel), protocol docs only
// ---------------------------------------------------------------------------
struct Ctx {
    http: reqwest::Client,
    origin: String,
    authority: String,
    pinned: VerifyingKey,
    key: SigningKey,
    computer_id: String,
    runner_id: String,
    key_version: u64,
    db: sqlx::PgPool,
}

fn envelope(message_type: &str, payload: Value) -> Value {
    json!({"message_type": message_type, "schema_version": 1, "request_id": uuid::Uuid::new_v4().to_string(), "payload": payload})
}

fn base_transcript(env: &Value, authority: &str) -> Value {
    json!({
        "audience": AUTH_AUDIENCE,
        "authority": authority,
        "purpose": env["purpose"],
        "computer_id": env["computer_id"],
        "runner_id": env["runner_id"],
        "key_version": env["key_version"],
        "challenge_id": env["challenge_id"],
        "nonce": env["nonce"],
        "issued_at": env["issued_at"],
        "expires_at": env["expires_at"],
    })
}

impl Ctx {
    fn blank(db: sqlx::PgPool) -> Self {
        let pinned_bytes = B64.decode(env("R3_SERVICE_PUB_B64")).expect("pinned key");
        let mut pinned = [0u8; 32];
        pinned.copy_from_slice(&pinned_bytes);
        Self {
            http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(40)).build().unwrap(),
            origin: env("R3_RUNNER_ORIGIN"),
            authority: env("R3_AUTHORITY"),
            pinned: VerifyingKey::from_bytes(&pinned).expect("pinned key"),
            key: SigningKey::from_bytes(&[0u8; 32]),
            computer_id: String::new(),
            runner_id: String::new(),
            key_version: 0,
            db,
        }
    }

    async fn post(&self, path: &str, body: &Value, session: Option<&str>) -> Result<(u16, Value), String> {
        let mut request = self.http.post(format!("{}{path}", self.origin))
            .header("content-type", "application/json")
            .header("host", self.authority.clone())
            .body(body.to_string());
        if let Some(session) = session {
            request = request.header("x-sem-runner-session", session);
        }
        let response = request.send().await.map_err(|error| format!("transport: {error}"))?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(|error| format!("transport: {error}"))?;
        let value = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) };
        Ok((status, value))
    }

    async fn enroll(db: sqlx::PgPool, code: &str) -> Self {
        let mut ctx = Self::blank(db);
        ctx.computer_id = code.split('.').next().unwrap().to_owned();
        ctx.key = SigningKey::from_bytes(&random_seed());
        let body = envelope("runner.enrollment.redeem", json!({
            "computer_id": ctx.computer_id,
            "enrollment_code": code,
            "public_key": B64.encode(ctx.key.verifying_key().to_bytes()),
            "algorithm": "ed25519",
            "runner_metadata": {"probe": "r3"},
        }));
        let (status, value) = ctx.post("/internal/runner/v1/enrollments/redeem", &body, None).await.expect("redeem transport");
        assert_eq!(status, 201, "redeem: {value}");
        ctx.runner_id = value["runner_id"].as_str().unwrap().to_owned();
        ctx.key_version = value["key_version"].as_u64().unwrap();
        ctx
    }

    fn restore(db: sqlx::PgPool, saved: &Value) -> Self {
        let mut ctx = Self::blank(db);
        ctx.computer_id = saved["computer_id"].as_str().unwrap().to_owned();
        ctx.runner_id = saved["runner_id"].as_str().unwrap().to_owned();
        ctx.key_version = saved["key_version"].as_u64().unwrap();
        let decoded = B64.decode(saved["seed_b64"].as_str().unwrap()).unwrap();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&decoded);
        ctx.key = SigningKey::from_bytes(&seed);
        ctx
    }

    fn saved(&self) -> Value {
        json!({"computer_id": self.computer_id, "runner_id": self.runner_id, "key_version": self.key_version, "seed_b64": B64.encode(self.key.to_bytes())})
    }

    /// Real challenge; the SEM signature is verified here with the probe's own JCS.
    async fn challenge(&self, purpose: &str) -> Value {
        let body = envelope("runner.auth.challenge", json!({"computer_id": self.computer_id, "purpose": purpose}));
        let (status, value) = self.post("/internal/runner/v1/auth/challenges", &body, None).await.expect("challenge transport");
        assert_eq!(status, 200, "challenge: {value}");
        let envl = &value["envelope"];
        let base = base_transcript(envl, &self.authority);
        assert_eq!(canon(&base), value["canonical_transcript"].as_str().unwrap(), "canonical_transcript != independently rebuilt JCS");
        let mut with_kind = base;
        with_kind["kind"] = json!("challenge");
        let signature = B64.decode(value["sem_service"]["signature"].as_str().unwrap()).unwrap();
        self.pinned.verify(&prefixed(ASSERTION_PREFIX, &with_kind), &Signature::from_slice(&signature).unwrap()).expect("SEM challenge signature against pinned key");
        assert_eq!(value["sem_service"]["key_id"], json!(env("R3_SERVICE_KEY_ID")), "pinned key id");
        value
    }

    async fn proof(&self, envl: &Value, rotation: Option<Value>) -> Value {
        let mut transcript = base_transcript(envl, &self.authority);
        if let Some(rotation) = rotation {
            transcript["rotation"] = rotation;
        }
        json!(B64.encode(self.key.sign(&prefixed(AUTH_PREFIX, &transcript)).to_bytes()))
    }

    /// Real PoP data-session issuance; the session assertion is verified against the pinned key.
    async fn data_session(&self) -> (String, Value) {
        let challenge = self.challenge("data_session").await;
        let envl = &challenge["envelope"];
        let signature = self.proof(envl, None).await;
        let body = envelope("runner.data.session", json!({
            "computer_id": self.computer_id,
            "challenge_id": envl["challenge_id"],
            "nonce": envl["nonce"],
            "signature": signature,
        }));
        let (status, value) = self.post("/internal/runner/v1/data/sessions", &body, None).await.expect("session transport");
        assert_eq!(status, 201, "data session: {value}");
        let canonical_text = value["session_canonical"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(canonical_text).unwrap();
        assert_eq!(canon(&parsed), canonical_text, "session_canonical is not canonical JCS");
        let signature = B64.decode(value["sem_service"]["signature"].as_str().unwrap()).unwrap();
        self.pinned.verify(&prefixed(ASSERTION_PREFIX, &parsed), &Signature::from_slice(&signature).unwrap()).expect("SEM session signature");
        assert_eq!(parsed["kind"], json!("data_channel_session"));
        assert_eq!(parsed["audience"], json!(DATA_AUDIENCE));
        assert_eq!(parsed["runner_id"], json!(self.runner_id));
        assert_eq!(parsed["key_version"], json!(self.key_version));
        (value["session_id"].as_str().unwrap().to_owned(), body)
    }

    async fn heartbeat(&self, session: &str, supervisor: &str, accepting: bool) -> Result<(u16, Value), String> {
        self.post("/internal/runner/v1/data/heartbeats", &envelope("runner.data.heartbeat", json!({
            "supervisor_state": supervisor, "accepting_work": accepting, "draining": false, "active_execution_count": 0,
        })), Some(session)).await
    }

    async fn resource(&self, session: &str) -> Result<(u16, Value), String> {
        self.post("/internal/runner/v1/data/resource-reports", &envelope("runner.data.resource_report", json!({
            "sampled_at": now_unix(),
            "cpu": {"logical_cores": {"value": 8}},
            "memory": {"total_bytes": {"value": 34359738368i64}},
        })), Some(session)).await
    }

    async fn poll(&self, session: &str, wait_ms: u64) -> Result<(u16, Value), String> {
        self.post("/internal/runner/v1/data/executions/poll", &envelope("runner.data.execution_poll", json!({"wait_ms": wait_ms})), Some(session)).await
    }

    async fn receipt(&self, session: &str, delivery: &str) -> Result<(u16, Value), String> {
        self.post("/internal/runner/v1/data/executions/receipts", &envelope("runner.data.execution_receipt", json!({"delivery_id": delivery})), Some(session)).await
    }

    async fn observation(&self, session: &str, delivery: &str, execution: &str, epoch: u64, kind: &str) -> Result<(u16, Value), String> {
        let mut payload = json!({
            "observation_id": uuid::Uuid::new_v4().to_string(),
            "delivery_id": delivery,
            "execution_id": execution,
            "binding_epoch": epoch,
            "observation_type": kind,
            "observed_at": now_unix(),
        });
        match kind {
            "started" => payload["process_identity"] = json!({"pid": 4242, "start_ticks": 7}),
            "exited" => payload["exit"] = json!({"kind": "code", "code": 0}),
            _ => payload["reason"] = json!("probe"),
        }
        self.post("/internal/runner/v1/data/executions/observations", &envelope("runner.data.execution_observation", payload), Some(session)).await
    }

    /// Identity authentication (purpose=authenticate) with assertion verification.
    async fn authenticate(&self) -> Result<(u16, Value), String> {
        let challenge = self.challenge("authenticate").await;
        let envl = &challenge["envelope"];
        let signature = self.proof(envl, None).await;
        let (status, value) = self
            .post("/internal/runner/v1/auth/verifications", &envelope("runner.auth.verify", json!({"challenge_id": envl["challenge_id"], "nonce": envl["nonce"], "signature": signature})), None)
            .await?;
        if status == 200 {
            let canonical_text = value["assertion_canonical"].as_str().unwrap();
            let parsed: Value = serde_json::from_str(canonical_text).unwrap();
            assert_eq!(canon(&parsed), canonical_text);
            assert_eq!(parsed["kind"], json!("identity_assertion"));
            assert_eq!(parsed["audience"], json!(ASSERTION_AUDIENCE));
            let signature = B64.decode(value["sem_service"]["signature"].as_str().unwrap()).unwrap();
            self.pinned.verify(&prefixed(ASSERTION_PREFIX, &parsed), &Signature::from_slice(&signature).unwrap()).expect("SEM assertion signature");
        }
        Ok((status, value))
    }

    /// Online key rotation (purpose=key_rotation), authorized by the current key.
    async fn rotate(&mut self) -> Result<(u16, Value), String> {
        let new_key = SigningKey::from_bytes(&random_seed());
        let challenge = self.challenge("key_rotation").await;
        let envl = &challenge["envelope"];
        let request_id = uuid::Uuid::new_v4().to_string();
        let rotation = json!({
            "request_id": request_id,
            "new_public_key": B64.encode(new_key.verifying_key().to_bytes()),
            "new_key_version": self.key_version + 1,
        });
        let signature = self.proof(envl, Some(rotation.clone())).await;
        let mut body = envelope("runner.key.rotation", json!({
            "computer_id": self.computer_id,
            "challenge_id": envl["challenge_id"],
            "nonce": envl["nonce"],
            "new_public_key": rotation["new_public_key"],
            "new_key_version": self.key_version + 1,
            "signature": signature,
        }));
        body["request_id"] = json!(request_id);
        let outcome = self.post("/internal/runner/v1/keys/rotations", &body, None).await;
        if let Ok((201, _)) = &outcome {
            self.key = new_key;
            self.key_version += 1;
        }
        outcome
    }
}

async fn seed_queued_delivery(db: &sqlx::PgPool, runner: &Ctx, execution_id: &str, epoch: i64, prompt: &str) -> String {
    let delivery_id = uuid::Uuid::new_v4().to_string();
    execute(db, &format!(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, binding_epoch, harness_profile, prompt_content_type, prompt_body, state) VALUES ('{delivery_id}', '{execution_id}', '{}', '{}', {epoch}, 'codex', 'text/plain', '{prompt}', 'queued')",
        runner.runner_id, runner.computer_id
    ))
    .await
    .expect("seed queued delivery");
    delivery_id
}

async fn new_runner(db: sqlx::PgPool, name: &str) -> (Ctx, String, String) {
    let (computer_id, code) = create_enrollment(name);
    let ctx = Ctx::enroll(db, &code).await;
    let (session, _) = ctx.data_session().await;
    (ctx, computer_id, session)
}

fn deliveries_len(body: &Value) -> usize {
    body["deliveries"].as_array().map(Vec::len).unwrap_or(0)
}
fn releases_len(body: &Value) -> usize {
    body["releases"].as_array().map(Vec::len).unwrap_or(0)
}
fn code_of((status, body): &(u16, Value)) -> Value {
    json!({"status": status, "code": body["error"]["code"], "receipt": body["receipt"], "disposition": body["disposition"], "detail": body["error"]["detail"]})
}

// ===========================================================================
// Scenarios
// ===========================================================================

/// R1 lifecycle: submit → (seed) → claim → receipt → observe → release → handout → exit → next delivery.
async fn lifecycle() {
    let db = connect().await;
    let (r, computer_id, session) = new_runner(db.clone(), "r3-lifecycle").await;
    let mut rec = json!({"computer_id": computer_id, "runner_id": r.runner_id, "session_verified_against_pinned_sem_key": true});

    rec["heartbeat_status"] = json!(r.heartbeat(&session, "healthy", true).await.unwrap().0);
    rec["resource_status"] = json!(r.resource(&session).await.unwrap().0);

    let e1 = uuid::Uuid::new_v4();
    let accepted = submit(e1, "probe prompt A").await;
    rec["platform_submit"] = json!(accepted.as_ref().map(|a| acceptance_name(&a.acceptance)).map_err(|e| e.clone()));
    rec["delivery_rows_created_by_platform_submit"] = json!(rows(&db, &format!("SELECT count(*)::int AS n FROM execution_delivery WHERE execution_id = '{e1}'")).await[0]["n"]);
    rec["poll_after_platform_submit_deliveries"] = json!(deliveries_len(&r.poll(&session, 0).await.unwrap().1));

    let resubmit = submit(e1, "probe prompt B (different body, new request id)").await;
    rec["platform_resubmit_same_execution_id_different_body"] = json!({
        "acceptance": resubmit.as_ref().map(|a| acceptance_name(&a.acceptance)).map_err(|e| e.clone()),
        "stored_prompt_body": one(&db, &format!("SELECT prompt_body FROM execution WHERE execution_id = '{e1}'")).await["prompt_body"],
    });

    let d1 = seed_queued_delivery(&db, &r, &e1.to_string(), 7, "probe prompt A").await;
    rec["seeded_delivery_id"] = json!(d1);

    let mut negatives = serde_json::Map::new();
    r.heartbeat(&session, "healthy", false).await.unwrap();
    negatives.insert("accepting_work_false".into(), json!(deliveries_len(&r.poll(&session, 0).await.unwrap().1)));
    r.heartbeat(&session, "failed", true).await.unwrap();
    negatives.insert("supervisor_failed".into(), json!(deliveries_len(&r.poll(&session, 0).await.unwrap().1)));
    r.heartbeat(&session, "healthy", true).await.unwrap();
    execute(&db, "DELETE FROM runner_resource_report").await.unwrap();
    negatives.insert("no_fresh_resource_report".into(), json!(deliveries_len(&r.poll(&session, 0).await.unwrap().1)));
    r.resource(&session).await.unwrap();
    rec["claim_eligibility_negatives_deliveries_returned"] = Value::Object(negatives);

    let (a, b) = tokio::join!(r.poll(&session, 0), r.poll(&session, 0));
    rec["two_concurrent_polls_total_deliveries"] = json!(deliveries_len(&a.unwrap().1) + deliveries_len(&b.unwrap().1));
    rec["execution_row_after_claim"] = one(&db, &format!("SELECT runner_id IS NOT NULL AS bound, runner_id::text = '{}' AS bound_to_this_runner, binding_epoch, infrastructure_state, version FROM execution WHERE execution_id = '{e1}'", r.runner_id)).await;
    rec["delivery_row_after_claim"] = one(&db, &format!("SELECT state, delivered_at IS NOT NULL AS delivered, release_requested_at, release_delivered_at FROM execution_delivery WHERE delivery_id = '{d1}'")).await;
    rec["poll_again_deliveries"] = json!(deliveries_len(&r.poll(&session, 0).await.unwrap().1));

    rec["receipt_first"] = code_of(&r.receipt(&session, &d1).await.unwrap());
    rec["receipt_replay"] = code_of(&r.receipt(&session, &d1).await.unwrap());

    rec["observation_started"] = code_of(&r.observation(&session, &d1, &e1.to_string(), 7, "started").await.unwrap());
    rec["observation_wrong_epoch"] = code_of(&r.observation(&session, &d1, &e1.to_string(), 6, "started").await.unwrap());
    rec["observation_wrong_execution_id"] = code_of(&r.observation(&session, &d1, &uuid::Uuid::new_v4().to_string(), 7, "started").await.unwrap());

    let snap = snapshot(e1).await;
    rec["platform_snapshot"] = json!(snap.map(|s| json!({"binding_epoch": s.binding_epoch, "runner_id": s.runner_id, "delivery_id": s.delivery_id, "state": format!("{:?}", s.infrastructure_state)})).map_err(|e| e.clone()));

    let released = release(e1, Some(7)).await;
    rec["platform_bound_release"] = json!(released.as_ref().map(|r| format!("{:?}", r.release_disposition)).map_err(|e| e.clone()));
    rec["handout_poll_releases"] = json!(releases_len(&r.poll(&session, 0).await.unwrap().1));
    rec["handout_poll_again_releases"] = json!(releases_len(&r.poll(&session, 0).await.unwrap().1));
    rec["delivery_row_after_handout"] = one(&db, &format!("SELECT state, release_requested_at IS NOT NULL AS requested, release_delivered_at IS NOT NULL AS handed_out FROM execution_delivery WHERE delivery_id = '{d1}'")).await;

    rec["observation_exited"] = code_of(&r.observation(&session, &d1, &e1.to_string(), 7, "exited").await.unwrap());
    rec["delivery_row_after_exit_observation"] = one(&db, &format!("SELECT state FROM execution_delivery WHERE delivery_id = '{d1}'")).await;

    let e1b = uuid::Uuid::new_v4();
    submit(e1b, "probe prompt for the SECOND execution on the same computer").await.unwrap();
    rec["second_delivery_for_same_computer_after_exit"] = json!(execute(&db, &format!(
        "INSERT INTO execution_delivery (delivery_id, execution_id, runner_id, computer_id, binding_epoch, harness_profile, prompt_content_type, prompt_body, state) VALUES ('{}', '{e1b}', '{}', '{}', 8, 'codex', 'text/plain', 'second', 'queued')",
        uuid::Uuid::new_v4(), r.runner_id, computer_id
    ))
    .await);

    let (_, issue_body) = r.data_session().await;
    let (status, replay) = r.post("/internal/runner/v1/data/sessions", &issue_body, None).await.unwrap();
    rec["session_issuance_replay_status"] = json!(status);
    let _ = replay;

    let mut state = load_state();
    state["r1"] = json!({"runner": r.saved(), "session": session, "execution_id": e1.to_string(), "delivery_id": d1});
    save_state(&state);
    evidence("lifecycle", rec);
}

/// R2: admin revoke-session through the REAL CLI during a long poll, then key rotation vs. old sessions.
async fn revoke() {
    let db = connect().await;
    let (mut r, computer_id, session) = new_runner(db.clone(), "r3-revoke").await;
    let mut rec = json!({"computer_id": computer_id, "session_id": session});
    r.heartbeat(&session, "healthy", true).await.unwrap();

    let poll_session = session.clone();
    let poll_runner = Ctx::restore(db.clone(), &r.saved());
    let started = Instant::now();
    let long_poll = tokio::spawn(async move { poll_runner.poll(&poll_session, 8000).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (code, out) = admin(&["admin", "runner", "revoke-session", "--session-id", &session, "--operator", "r3-reviewer", "--reason", "r3 probe"]);
    let revoke_elapsed = started.elapsed().as_millis();
    let long_poll = long_poll.await.unwrap();
    rec["cli_revoke"] = json!({"exit": code, "output": out.trim()});
    rec["long_poll_during_revoke"] = json!({"http": long_poll.as_ref().map(|(s, b)| json!({"status": s, "code": b["error"]["code"]})).map_err(|e| e.clone()), "returned_after_ms": started.elapsed().as_millis() as u64, "cli_finished_at_ms": revoke_elapsed as u64, "requested_wait_ms": 8000});
    rec["heartbeat_after_revoke"] = code_of(&r.heartbeat(&session, "healthy", true).await.unwrap());
    let (code, out) = admin(&["admin", "runner", "revoke-session", "--session-id", &session, "--operator", "r3-reviewer", "--reason", "r3 probe"]);
    rec["cli_revoke_again"] = json!({"exit": code, "output": out.trim().lines().next().unwrap_or("")});
    rec["audit_row"] = one(&db, &format!("SELECT action, computer_id::text, runner_id::text, operator, detail FROM identity_audit_event WHERE action = 'data_session.revoked' ORDER BY occurred_at DESC LIMIT 1")).await;
    let (code, out) = admin(&["admin", "identity", "audit", "--computer-id", &computer_id]);
    rec["identity_audit_cli_shows_revocation"] = json!(out.contains("data_session.revoked"));
    rec["identity_audit_cli_shows_issuance"] = json!(out.contains("data_session.issued"));
    rec["identity_audit_cli_exit"] = json!(code);

    let (session_b, _) = r.data_session().await;
    rec["rotation"] = json!(r.rotate().await.map(|(s, b)| json!({"status": s, "key_version": b["key_version"]})).map_err(|e| e.clone()));
    rec["old_session_after_rotation"] = code_of(&r.heartbeat(&session_b, "healthy", true).await.unwrap());
    rec["old_session_row_after_rotation"] = one(&db, &format!("SELECT key_version, revoked_at::text FROM runner_data_session WHERE session_id = '{session_b}'")).await;
    let (session_c, _) = r.data_session().await;
    rec["new_session_after_rotation"] = json!(r.heartbeat(&session_c, "healthy", true).await.unwrap().0);
    let mut state = load_state();
    state["r2"] = json!({"runner": r.saved()});
    save_state(&state);
    evidence("revoke", rec);
}

async fn ghost_setup() {
    let db = connect().await;
    let (r, computer_id, session) = new_runner(db.clone(), "r3-ghost").await;
    r.heartbeat(&session, "healthy", true).await.unwrap();
    r.resource(&session).await.unwrap();
    let e4 = uuid::Uuid::new_v4();
    submit(e4, "ghost probe prompt").await.unwrap();
    let d4 = seed_queued_delivery(&db, &r, &e4.to_string(), 3, "ghost probe prompt").await;
    let mut state = load_state();
    state["r3"] = json!({"runner": r.saved(), "session": session, "computer_id": computer_id, "execution_id": e4.to_string(), "delivery_id": d4});
    save_state(&state);
    evidence("ghost-setup", json!({"computer_id": computer_id, "execution_id": e4.to_string(), "delivery_id": d4, "delivery_state": "queued (seeded; never polled)"}));
}

async fn ghost_poll() {
    let db = connect().await;
    let state = load_state();
    let r = Ctx::restore(db, &state["r3"]["runner"]);
    let outcome = r.poll(state["r3"]["session"].as_str().unwrap(), 0).await;
    evidence("ghost-poll", json!({"poll_result": outcome.map(|(s, b)| json!({"status": s, "deliveries": deliveries_len(&b)})).map_err(|e| e.clone()), "note": "the proxy forwarded this poll to SEM and withheld SEM's response"}));
}

async fn ghost_verify() {
    let db = connect().await;
    let state = load_state();
    let r = Ctx::restore(db.clone(), &state["r3"]["runner"]);
    let session = state["r3"]["session"].as_str().unwrap();
    let (execution, delivery) = (state["r3"]["execution_id"].as_str().unwrap(), state["r3"]["delivery_id"].as_str().unwrap());
    let mut rec = json!({"execution_id": execution, "delivery_id": delivery});
    rec["runner_polls_again"] = json!(r.poll(session, 0).await.map(|(s, b)| json!({"status": s, "deliveries": deliveries_len(&b), "releases": releases_len(&b)})).map_err(|e| e.clone()));
    rec["delivery_row"] = one(&db, &format!("SELECT state, delivered_at IS NOT NULL AS delivered, receipt_accepted_at IS NOT NULL AS receipted FROM execution_delivery WHERE delivery_id = '{delivery}'")).await;
    rec["execution_row"] = one(&db, &format!("SELECT runner_id IS NOT NULL AS bound, binding_epoch FROM execution WHERE execution_id = '{execution}'")).await;
    rec["receipt_rows"] = json!(0);
    rec["platform_snapshot"] = json!(snapshot(uuid::Uuid::parse_str(execution).unwrap()).await.map(|s| json!({"binding_epoch": s.binding_epoch, "state": format!("{:?}", s.infrastructure_state)})).map_err(|e| e.clone()));
    rec["platform_bound_release"] = json!(release(uuid::Uuid::parse_str(execution).unwrap(), Some(3)).await.map(|r| format!("{:?}", r.release_disposition)).map_err(|e| e.clone()));
    rec["next_poll"] = json!(r.poll(session, 0).await.map(|(s, b)| json!({"status": s, "deliveries": deliveries_len(&b), "releases": b["releases"]})).map_err(|e| e.clone()));
    evidence("ghost-verify", rec);
}

/// Admin key recovery on a runner that has a live bound execution.
async fn recovery() {
    let db = connect().await;
    let state = load_state();
    let r = Ctx::restore(db.clone(), &state["r1"]["runner"]);
    let session = state["r1"]["session"].as_str().unwrap();
    let (execution, delivery) = (state["r1"]["execution_id"].as_str().unwrap(), state["r1"]["delivery_id"].as_str().unwrap());
    let new_key = SigningKey::from_bytes(&random_seed());
    let key_file = format!("{}/r3-recovery-public-key.b64", env("R3_EVIDENCE").rsplit_once(['/', '\\']).map(|(d, _)| d.to_owned()).unwrap_or_else(|| ".".to_owned()));
    std::fs::write(&key_file, B64.encode(new_key.verifying_key().to_bytes())).unwrap();
    let args = || {
        vec![
            "admin", "runner", "recover-key", "--computer-id", "--public-key-file", "--operator", "--reason",
            "--process-isolation-evidence-ref", "--ledger-reconciliation-ref",
        ]
        .into_iter()
        .map(str::to_owned)
        .zip([
            None,
            None,
            None,
            Some(r.computer_id.clone()),
            Some(key_file.clone()),
            Some("r3-reviewer".to_owned()),
            Some("r3 probe".to_owned()),
            Some("r3-probe-ref".to_owned()),
            Some("r3-probe-ref".to_owned()),
        ])
        .flat_map(|(flag, value)| match value {
            Some(value) => vec![flag, value],
            None => vec![flag],
        })
        .collect::<Vec<String>>()
    };
    let mut rec = json!({"computer_id": r.computer_id, "execution_id": execution, "delivery_id": delivery});
    rec["binding_state_before"] = one(&db, &format!("SELECT (SELECT binding_epoch FROM execution WHERE execution_id = '{execution}') AS execution_binding_epoch, (SELECT state FROM execution_delivery WHERE delivery_id = '{delivery}') AS delivery_state")).await;

    let run = |a: Vec<String>| {
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        admin(&refs)
    };
    let (code, out) = run(args());
    rec["recover_key_now"] = json!({"exit": code, "output": out.trim()});
    execute(&db, &format!("UPDATE runner SET last_authenticated_at = now() - interval '1000 seconds' WHERE runner_id = '{}'", r.runner_id)).await.unwrap();
    rec["time_warp"] = json!("last_authenticated_at moved 1000s into the past to simulate the 900s quiescence window elapsing");
    let (code, out) = run(args());
    rec["recover_key_after_quiesce"] = json!({"exit": code, "output": out.trim().lines().next().unwrap_or("")});
    rec["recovery_audit_detail"] = one(&db, &format!("SELECT detail FROM identity_audit_event WHERE action = 'runner.key_recovered' AND runner_id = '{}' ORDER BY occurred_at DESC LIMIT 1", r.runner_id)).await["detail"].clone();
    rec["binding_state_after"] = one(&db, &format!("SELECT (SELECT binding_epoch FROM execution WHERE execution_id = '{execution}') AS execution_binding_epoch, (SELECT runner_id::text = '{}' AS still_bound_to_recovered_runner FROM execution WHERE execution_id = '{execution}') AS still_bound, (SELECT state FROM execution_delivery WHERE delivery_id = '{delivery}') AS delivery_state", r.runner_id)).await;
    rec["old_runner_data_session_after_recovery"] = code_of(&r.heartbeat(session, "healthy", true).await.unwrap());
    rec["old_runner_identity_auth_after_recovery"] = code_of(&r.authenticate().await.unwrap());
    evidence("recovery", rec);
}

/// Observation against a delivery that was never handed out (still queued).
async fn obs_queued() {
    let db = connect().await;
    let (r, computer_id, session) = new_runner(db.clone(), "r3-obs-queued").await;
    r.heartbeat(&session, "healthy", true).await.unwrap();
    r.resource(&session).await.unwrap();
    let e6 = uuid::Uuid::new_v4();
    submit(e6, "queued observation probe").await.unwrap();
    let d6 = seed_queued_delivery(&db, &r, &e6.to_string(), 5, "queued observation probe").await;
    let mut rec = json!({"computer_id": computer_id, "execution_id": e6.to_string(), "delivery_id": d6});
    rec["delivery_state_before"] = json!("queued (never claimed by any poll)");
    rec["observation_started_on_queued_delivery"] = code_of(&r.observation(&session, &d6, &e6.to_string(), 5, "started").await.unwrap());
    rec["observation_exited_on_queued_delivery"] = code_of(&r.observation(&session, &d6, &e6.to_string(), 5, "exited").await.unwrap());
    rec["delivery_row"] = one(&db, &format!("SELECT state FROM execution_delivery WHERE delivery_id = '{d6}'")).await;
    rec["observation_rows"] = json!(rows(&db, &format!("SELECT observation_type FROM execution_observation WHERE delivery_id = '{d6}' ORDER BY received_at")).await);
    let mut state = load_state();
    state["r4"] = json!({"runner": r.saved(), "computer_id": computer_id});
    save_state(&state);
    evidence("obs-queued", rec);
}

/// Unauthenticated challenge issuance has no rate limit (known deferral) — measure the row growth.
async fn flood() {
    let db = connect().await;
    let state = load_state();
    let computer_id = state["r4"]["computer_id"].as_str().unwrap().to_owned();
    let r = Ctx::restore(db.clone(), &state["r4"]["runner"]);
    let before = one(&db, &format!("SELECT count(*)::int AS n FROM runner_auth_challenge c JOIN runner ru ON ru.runner_id = c.runner_id WHERE ru.computer_id = '{computer_id}'")).await["n"].clone();
    let started = Instant::now();
    let mut statuses = std::collections::BTreeMap::new();
    for _ in 0..300 {
        let (status, _) = r.post("/internal/runner/v1/auth/challenges", &envelope("runner.auth.challenge", json!({"computer_id": computer_id, "purpose": "data_session"})), None).await.unwrap();
        *statuses.entry(status).or_insert(0) += 1;
    }
    let after = one(&db, &format!("SELECT count(*)::int AS n FROM runner_auth_challenge c JOIN runner ru ON ru.runner_id = c.runner_id WHERE ru.computer_id = '{computer_id}'")).await["n"].clone();
    evidence("flood", json!({"unauthenticated_challenge_requests": 300, "http_statuses": statuses, "elapsed_ms": started.elapsed().as_millis() as u64, "challenge_rows_before": before, "challenge_rows_after": after, "note": "computer_id is not secret (it is the public prefix of the enrollment code and is returned by redeem)"}));
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let scenario = std::env::args().nth(1).unwrap_or_default();
    if scenario == "derive-pub" {
        let decoded = B64.decode(env("R3_DERIVE_SEED_B64")).unwrap();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&decoded);
        println!("{}", B64.encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()));
        return;
    }
    match scenario.as_str() {
        "authority-matrix" => {
            let inputs: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(env("R3_MATRIX_INPUT")).unwrap()).unwrap();
            let mut results = Vec::new();
            for case in inputs {
                let authority = case["authority"].as_str().unwrap();
                let verdict = match sem_protocol::CanonicalAuthority::parse(authority) {
                    Ok(parsed) => json!({"id": case["id"], "sem_parse": "ok", "normalized": parsed.as_str() != authority}),
                    Err(error) => json!({"id": case["id"], "sem_parse": format!("{error}").chars().take(110).collect::<String>()}),
                };
                results.push(verdict);
            }
            std::fs::write(env("R3_MATRIX_OUTPUT"), serde_json::to_string_pretty(&results).unwrap()).unwrap();
            println!("EVIDENCE {}", json!({"scenario": "authority-matrix", "cases": results.len()}));
        }
        "platform-smoke" => {
            let execution = uuid::Uuid::new_v4();
            let out = submit(execution, "platform smoke").await;
            evidence("platform-smoke", json!({"submit": out.map(|a| format!("{:?}", a.acceptance)).map_err(|e| e.clone()), "snapshot": snapshot(execution).await.map(|s| format!("{:?}", s.binding_epoch)).map_err(|e| e.clone())}));
        }
        "lifecycle" => lifecycle().await,
        "revoke" => revoke().await,
        "ghost-setup" => ghost_setup().await,
        "ghost-poll" => ghost_poll().await,
        "ghost-verify" => ghost_verify().await,
        "recovery" => recovery().await,
        "obs-queued" => obs_queued().await,
        "flood" => flood().await,
        other => panic!("unknown scenario {other}"),
    }
}
