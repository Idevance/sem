#!/usr/bin/env python3
"""R3 review probe: lock-order inversion between the claim transaction and the
release transaction (reviewer scaffolding; not part of any repository).

The statements below are the exact statement shapes of the baseline code:
  claim  (data_api.rs claim_once):        lock delivery row (UPDATE ... SKIP LOCKED) -> UPDATE execution
  release (execution_api.rs request_release): SELECT execution ... FOR UPDATE -> UPDATE execution_delivery
Two real psql sessions interleave the two orders; PostgreSQL must resolve the
cycle by aborting one transaction (SQLSTATE 40P01).
"""
import json
import subprocess
import sys
import time

DB = sys.argv[1]
EXECUTION = sys.argv[2]
DELIVERY = sys.argv[3]
RUNNER = sys.argv[4]
SESSION = sys.argv[5]


def psql():
    return subprocess.Popen(
        ["docker", "exec", "-i", "sem-ci-postgres", "psql", "-U", "postgres", "-d", DB, "-q", "-At"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )


def send(proc, sql, wait=0.0):
    proc.stdin.write(sql + "\n")
    proc.stdin.flush()
    if wait:
        time.sleep(wait)


def drain(proc, wait=3.0):
    time.sleep(wait)
    proc.stdin.close()
    return proc.stdout.read()


release = psql()
claim = psql()
log = []

send(release, "BEGIN;", 0.2)
# release step 1: lock the execution row (execution_api.rs:325-332)
send(release, f"SELECT 'release: execution locked' FROM execution WHERE execution_id = '{EXECUTION}' FOR UPDATE;", 0.3)

send(claim, "BEGIN;", 0.2)
# claim step 1: revalidate the session/runner rows (data_api.rs:858-876)
send(claim, f"SELECT 'claim: session revalidated' FROM runner_data_session s JOIN runner r ON r.runner_id = s.runner_id WHERE s.session_id = '{SESSION}' FOR SHARE OF s FOR SHARE OF r;", 0.3)
# claim step 2: lock + update the delivery row (data_api.rs:928-974, trimmed to the shape under test)
send(claim, f"UPDATE execution_delivery SET state = 'delivered', delivered_at = now() WHERE delivery_id = '{DELIVERY}' RETURNING 'claim: delivery locked';", 0.3)
# claim step 3: bind the execution (data_api.rs:978-987) -> blocks on the release transaction
send(claim, f"UPDATE execution SET runner_id = '{RUNNER}', binding_epoch = binding_epoch + 0, observed_at = now(), version = version + 1 WHERE execution_id = (SELECT execution_id FROM execution_delivery WHERE delivery_id = '{DELIVERY}') AND binding_epoch IS NULL RETURNING 'claim: execution bound';", 1.5)

# release step 2: retract/flag the delivery row (execution_api.rs:399-415) -> blocks on the claim transaction
send(release, f"UPDATE execution_delivery SET release_requested_at = now() WHERE execution_id = '{EXECUTION}' AND release_requested_at IS NULL AND state IN ('delivered', 'queued') RETURNING 'release: delivery updated';", 3.0)

send(release, "ROLLBACK;", 0.3)
send(claim, "ROLLBACK;", 0.3)
out_release = drain(release)
out_claim = drain(claim)

record = {
    "probe": "claim_release_lock_order",
    "execution_id": EXECUTION,
    "delivery_id": DELIVERY,
    "release_session_output": out_release.strip().splitlines(),
    "claim_session_output": out_claim.strip().splitlines(),
    "deadlock_detected": "deadlock detected" in out_release or "deadlock detected" in out_claim,
    "victim": "release" if "deadlock detected" in out_release else ("claim" if "deadlock detected" in out_claim else None),
}
print(json.dumps(record, indent=1))
