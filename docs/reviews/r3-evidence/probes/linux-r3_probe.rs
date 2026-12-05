//! R3 INDEPENDENT REVIEW PROBE (reviewer scaffolding).
//!
//! Lives only in the reviewer's scratch copy of 7d90146; it is NOT part of the
//! repository. Inert unless the R3_* environment switches are set.

use smark_linux_process_core::sem_identity::{
    IdentityClientError, IdentityStore, RunnerSemConfig, SemIdentityClient, SemTrustConfig,
};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn config(origin: &str, authority: &str, key_path: &str, identity_dir: &str) -> RunnerSemConfig {
    let key: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(key_path).unwrap()).unwrap();
    RunnerSemConfig {
        schema_version: 1,
        sem_origin: origin.to_owned(),
        authority: authority.to_owned(),
        trust: SemTrustConfig {
            key_id: key["key_id"].as_str().unwrap().to_owned(),
            public_key: key["public_key"].as_str().unwrap().to_owned(),
            public_key_sha256: key["public_key_sha256"].as_str().map(str::to_owned),
        },
        identity_dir: identity_dir.to_owned(),
        max_clock_skew_seconds: 30,
        runner_metadata: None,
        allow_insecure_transport: true,
    }
}

fn identity_files(dir: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn fresh_dir(path: &str) {
    let _ = std::fs::remove_dir_all(path);
    std::fs::create_dir_all(path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Control: enroll → authenticate → rotate → re-authenticate against a REAL
/// sem-server with the proxy in pass-through mode.
#[tokio::test(flavor = "current_thread")]
async fn r3_rotation_control_without_fault() {
    if env("R3_LIVE_CONTROL").is_none() {
        return; // inert
    }
    let identity_dir = env("R3_IDENTITY_DIR").unwrap();
    fresh_dir(&identity_dir);
    let cfg = config(
        &env("R3_ORIGIN").unwrap(),
        &env("R3_AUTHORITY").unwrap(),
        &env("R3_SERVICE_KEY_PATH").unwrap(),
        &identity_dir,
    );
    let store = IdentityStore::open(&identity_dir).unwrap();
    let client = SemIdentityClient::new(cfg, store).unwrap();

    let enrolled = client
        .enroll(&env("R3_ENROLLMENT_CODE").unwrap())
        .await
        .unwrap();
    client.authenticate(3).await.unwrap();
    let before = client.stored_identity().unwrap().unwrap().key_version;
    let rotated = client.rotate(3).await.unwrap();
    let after = client.stored_identity().unwrap().unwrap().key_version;
    let reauth = client.authenticate(3).await.unwrap();
    let evidence = serde_json::json!({
        "step": "control_enroll_auth_rotate_reauth",
        "enrolled_key_version": enrolled.key_version,
        "key_version_before_rotation": before,
        "rotated_to": rotated.key_version,
        "local_key_version_after": after,
        "reauth_assertion": reauth.assertion_id,
        "rotation_pending_after": format!("{:?}", client.status().unwrap()),
        "files": identity_files(&identity_dir),
    });
    let out = format!("{}/lnx-rotation-control.json", env("R3_EVIDENCE_DIR").unwrap());
    std::fs::write(out, serde_json::to_string_pretty(&evidence).unwrap()).unwrap();
    println!("[R3] {evidence}");
}

/// Fault: SEM commits the rotation but the response is lost. The client must
/// recover with the same idempotency anchor without losing key material.
#[tokio::test(flavor = "current_thread")]
async fn r3_rotation_lost_response_against_real_sem() {
    if env("R3_LIVE").is_none() {
        return; // inert
    }
    let identity_dir = env("R3_IDENTITY_DIR").unwrap();
    fresh_dir(&identity_dir);
    let cfg = config(
        &env("R3_ORIGIN").unwrap(),
        &env("R3_AUTHORITY").unwrap(),
        &env("R3_SERVICE_KEY_PATH").unwrap(),
        &identity_dir,
    );
    let store = IdentityStore::open(&identity_dir).unwrap();
    let client = SemIdentityClient::new(cfg, store).unwrap();
    let mut steps = Vec::new();

    let enrolled = client
        .enroll(&env("R3_ENROLLMENT_CODE").unwrap())
        .await
        .unwrap();
    steps.push(serde_json::json!({"step": "enroll", "key_version": enrolled.key_version,
        "files": identity_files(&identity_dir)}));

    let first = client.authenticate(3).await.unwrap();
    steps.push(serde_json::json!({"step": "authenticate_before_rotation",
        "assertion_id": first.assertion_id,
        "local_key_version": client.stored_identity().unwrap().unwrap().key_version}));

    let rotation_error = match client.rotate(3).await {
        Ok(outcome) => format!("NO ERROR (key_version={}, replay={})", outcome.key_version, outcome.replay),
        Err(error) => error.to_string(),
    };
    steps.push(serde_json::json!({"step": "rotate_with_lost_response", "error": rotation_error,
        "local_key_version_after": client.stored_identity().unwrap().unwrap().key_version,
        "status_after": format!("{:?}", client.status().unwrap()),
        "files_after": identity_files(&identity_dir)}));

    let auth_after = match client.authenticate(3).await {
        Ok(assertion) => format!("NO ERROR (assertion {})", assertion.assertion_id),
        Err(error) => error.to_string(),
    };
    steps.push(serde_json::json!({"step": "authenticate_after_failed_rotation", "error": auth_after}));

    let rerun = match client.rotate(3).await {
        Ok(outcome) => format!("NO ERROR (key_version={}, replay={})", outcome.key_version, outcome.replay),
        Err(error) => error.to_string(),
    };
    steps.push(serde_json::json!({"step": "rotate_rerun_after_failure", "error": rerun,
        "local_key_version_final": client.stored_identity().unwrap().unwrap().key_version}));

    let evidence = serde_json::json!({"origin": env("R3_ORIGIN"), "steps": steps});
    let out = format!("{}/lnx-rotation-lost-response.json", env("R3_EVIDENCE_DIR").unwrap());
    std::fs::write(out, serde_json::to_string_pretty(&evidence).unwrap()).unwrap();
    for step in evidence["steps"].as_array().unwrap() {
        println!("[R3] {step}");
    }
    let _ = IdentityClientError::AlreadyEnrolled; // silence unused import when probes are inert
}

/// Error `detail`/`code` text reaches the error Display verbatim (log forgery probe).
#[tokio::test(flavor = "current_thread")]
async fn r3_error_detail_forgery_in_process() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let forger = "\r\n[FAKE] enrolled: computer_id=deadbeef runner_id=cafe key_version=99\u{1b}[31m";
    let body = format!(
        "{{\"message_id\":null,\"in_reply_to\":null,\"error\":{{\"code\":\"X{forger}\",\"class\":\"protocol\",\"retryable\":false,\"retry_after_ms\":null,\"detail\":\"line1{forger}\",\"execution_id\":null,\"expected_sequence\":null,\"binding_epoch\":null}}}}"
    );
    let body = body.replace('\n', "\\n").replace('\r', "\\r").replace('\u{1b}', "\\u001b");
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut buffer = [0u8; 8192];
        let _ = socket.read(&mut buffer);
        let response = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket.write_all(response.as_bytes()).unwrap();
    });

    let dir = std::env::temp_dir().join(format!("r3-identity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let trust = SemTrustConfig {
        key_id: "k".into(),
        public_key: smark_linux_process_core::sem_identity::wire::encode_b64_std(&[7u8; 32]),
        public_key_sha256: None,
    };
    let cfg = RunnerSemConfig {
        schema_version: 1,
        sem_origin: format!("http://127.0.0.1:{port}"),
        authority: format!("127.0.0.1:{port}"),
        trust,
        identity_dir: dir.to_string_lossy().to_string(),
        max_clock_skew_seconds: 30,
        runner_metadata: None,
        allow_insecure_transport: true,
    };
    let store = IdentityStore::open(&dir).unwrap();
    // A registration must exist locally, otherwise no request is sent at all.
    let seed = smark_linux_process_core::sem_identity::crypto::generate_signing_key();
    store
        .save_identity(&smark_linux_process_core::sem_identity::StoredIdentity {
            schema_version: 1,
            sem_origin: cfg.sem_origin.clone(),
            authority: cfg.authority.clone(),
            trust: cfg.trust.clone(),
            computer_id: uuid::Uuid::new_v4(),
            runner_id: uuid::Uuid::new_v4(),
            key_version: 1,
            private_seed_b64: smark_linux_process_core::sem_identity::wire::encode_b64_std(
                &seed.to_bytes(),
            ),
        })
        .unwrap();
    let client = SemIdentityClient::new(cfg, store).unwrap();
    let error = client.authenticate(3).await.unwrap_err().to_string();
    let evidence = serde_json::json!({
        "error_display_json": serde_json::to_string(&error).unwrap(),
        "has_crlf": error.contains('\r') || error.contains('\n'),
        "has_escape": error.contains('\u{1b}'),
    });
    println!("[R3] {evidence}");
    if let Some(dir_out) = env("R3_EVIDENCE_DIR") {
        let _ = std::fs::write(
            format!("{dir_out}/lnx-error-forgery.json"),
            serde_json::to_string_pretty(&evidence).unwrap(),
        );
    }
}

/// Authority/origin acceptance matrix (same input file for every implementation).
#[test]
fn r3_authority_origin_matrix() {
    let Some(input) = env("R3_MATRIX_INPUT") else {
        return; // inert
    };
    let inputs: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(input).unwrap()).unwrap();
    let dir = std::env::temp_dir().join(format!("r3-matrix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut results = Vec::new();
    for case in inputs.as_array().unwrap() {
        let origin = case["origin"].as_str().unwrap();
        let authority = case["authority"].as_str().unwrap();
        let cfg = RunnerSemConfig {
            schema_version: 1,
            sem_origin: origin.to_owned(),
            authority: authority.to_owned(),
            trust: SemTrustConfig {
                key_id: "k".into(),
                public_key: smark_linux_process_core::sem_identity::wire::encode_b64_std(&[7u8; 32]),
                public_key_sha256: None,
            },
            identity_dir: dir.to_string_lossy().to_string(),
            max_clock_skew_seconds: 30,
            runner_metadata: None,
            allow_insecure_transport: true,
        };
        let validate = match cfg.validate() {
            Ok(()) => "ok".to_owned(),
            Err(error) => first_line(&error.to_string()),
        };
        let client_new = if validate == "ok" {
            match SemIdentityClient::new(cfg, IdentityStore::open(&dir).unwrap()) {
                Ok(_) => "ok".to_owned(),
                Err(error) => first_line(&error.to_string()),
            }
        } else {
            "n/a (validate rejected)".to_owned()
        };
        results.push(serde_json::json!({
            "id": case["id"], "origin": origin, "authority": authority,
            "validate": validate, "client_new": client_new,
        }));
    }
    std::fs::write(
        env("R3_MATRIX_OUTPUT").unwrap(),
        serde_json::to_string_pretty(&results).unwrap(),
    )
    .unwrap();

    fn first_line(message: &str) -> String {
        let text = message.replace('\r', "\\r").replace('\n', "\\n");
        text.chars().take(160).collect()
    }
}

/// Restart recovery: a NEW runner process loads the persisted identity and
/// authenticates against a RESTARTED real sem-server.
#[tokio::test(flavor = "current_thread")]
async fn r3_recovery_after_sem_restart() {
    let Some(identity_dir) = env("R3_IDENTITY_DIR") else {
        return; // inert
    };
    let cfg = config(
        &env("R3_ORIGIN").unwrap(),
        &env("R3_AUTHORITY").unwrap(),
        &env("R3_SERVICE_KEY_PATH").unwrap(),
        &identity_dir,
    );
    let store = IdentityStore::open(&identity_dir).unwrap();
    let before = store.load_identity().unwrap().unwrap();
    let client = SemIdentityClient::new(cfg, store).unwrap();
    let assertion = client.authenticate(3).await.unwrap();
    let evidence = serde_json::json!({
        "step": "new_process_loads_persisted_identity_and_authenticates_after_sem_restart",
        "stored_key_version": before.key_version,
        "assertion_id": assertion.assertion_id,
        "identity_files": identity_files(&identity_dir),
    });
    println!("[R3] {evidence}");
    if let Some(dir_out) = env("R3_EVIDENCE_DIR") {
        let _ = std::fs::write(
            format!("{dir_out}/lnx-recovery-after-sem-restart.json"),
            serde_json::to_string_pretty(&evidence).unwrap(),
        );
    }
}
