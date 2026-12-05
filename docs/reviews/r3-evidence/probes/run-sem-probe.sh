#!/usr/bin/env bash
# R3 review driver for the cross-process SEM probe (reviewer scaffolding; not part of any repository).
# usage: run-sem-probe.sh <scenario> [more scenarios...]
set -u
ROOT=/c/projects/_r3_review
cd "$ROOT/sem-probe" || exit 2
KEY_JSON="$ROOT/sem-live/keys/sem-service-key.json" python - > "$ROOT/sem-live/service-pub.txt" <<'PY'
import base64, hashlib, json, os
doc = json.load(open(os.environ["KEY_JSON"], encoding="utf-8"))
print(doc["key_id"])
print(doc["public_key"])
print(doc.get("public_key_sha256") or hashlib.sha256(base64.b64decode(doc["public_key"])).hexdigest())
PY
SERVICE_KEY_ID=$(sed -n '1p' "$ROOT/sem-live/service-pub.txt")
SERVICE_PUB=$(sed -n '2p' "$ROOT/sem-live/service-pub.txt")
SIGN_SEED=$(sed -n 's/^SIGN=//p' "$ROOT/sem-live/envkeys.txt")
export R3_SEM_URL=http://127.0.0.1:18190
export R3_RUNNER_ORIGIN=http://127.0.0.1:18191
export R3_AUTHORITY=127.0.0.1:18191
export R3_DB='postgres://postgres:postgres@127.0.0.1:5432/sem_r3w'
export R3_SEM_EXE='C:/projects/smark-sem/target/debug/sem-server.exe'
export R3_SEM_SIGNING_KEY_ID=sem-r3-review
export R3_DERIVE_SEED_B64="$SIGN_SEED"
export R3_SEM_SIGNING_PUB_B64=$(./target/debug/r3-sem-probe.exe derive-pub)
export R3_PLATFORM_SEED_B64=$(sed -n 's/^SIGNER_SEED=//p' "$ROOT/sem-live/envkeys.txt")
export R3_SERVICE_KEY_PATH='C:/projects/_r3_review/sem-live/keys/sem-service-key.json'
export R3_SERVICE_PUB_B64="$SERVICE_PUB"
export R3_SERVICE_KEY_ID="$SERVICE_KEY_ID"
export R3_STATE='C:/projects/_r3_review/evidence/sem-probe-state.json'
export R3_EVIDENCE='C:/projects/_r3_review/evidence/sem-probe.jsonl'
for scenario in "$@"; do
  if [ "${R3_RAW:-0}" = 1 ]; then
    ./target/debug/r3-sem-probe.exe "$scenario" 2>&1
  else
    ./target/debug/r3-sem-probe.exe "$scenario" 2>&1 | grep -E '^EVIDENCE |panicked at|^[0-9]+ \|' -A6 | cut -c1-8000
  fi
done
