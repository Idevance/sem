#!/usr/bin/env bash
# R3 review scaffolding (runs INSIDE the Linux container; not part of any repository).
# Everything is loopback-only inside the container:
#   runner probe -> 127.0.0.1:18194 (drop proxy) -> 127.0.0.1:18193 (real sem-server, Linux build of a62e728)
#   sem-server   -> host.docker.internal:5432 (the local CI postgres container, database sem_r3l)
set -u
SEM=/target-sem/debug/sem-server
export SEM_DATABASE_URL='postgres://postgres:postgres@host.docker.internal:5432/sem_r3l'
export SEM_BIND_ADDR=127.0.0.1:18193
export SEM_RUNNER_CHANNEL_MODE=internal-http
export SEM_RUNNER_PUBLIC_AUTHORITY=127.0.0.1:18194
export SEM_PLATFORM_PEER_KEY_B64="$(sed -n 's/^PEER=//p' /r3/envkeys.txt)"
export SEM_SIGNING_KEY_B64="$(sed -n 's/^SIGN=//p' /r3/envkeys.txt)"
export SEM_SIGNING_KEY_ID=sem-r3-review
export SEM_SERVICE_KEY_PATH=/r3/keys/sem-service-key.json
export SEM_MIGRATE_ON_START=true

export R3_ORIGIN=http://127.0.0.1:18194
export R3_AUTHORITY=127.0.0.1:18194
export R3_SERVICE_KEY_PATH=/r3/keys/sem-service-key.json
export R3_EVIDENCE_DIR=/r3/evidence

case "${1:-}" in
  start-sem)
    nohup "$SEM" serve > /r3/sem-l.log 2>&1 &
    echo "sem pid $!"
    ;;
  start-proxy)
    MODE="${2:-pass}"
    rm -f /r3/proxy.pid
    pkill -f 'drop_proxy.py' 2>/dev/null
    sleep 0.5
    if [ "$MODE" = drop ]; then
      nohup python3 /r3/drop_proxy.py --listen 127.0.0.1:18194 --upstream 127.0.0.1:18193 \
        --log /r3/proxy-l-drop.jsonl --drop-match '"runner.key.rotation"' --drop-count 1 \
        > /r3/proxy-l-drop.stdout 2>&1 &
    else
      nohup python3 /r3/drop_proxy.py --listen 127.0.0.1:18194 --upstream 127.0.0.1:18193 \
        --log /r3/proxy-l-pass.jsonl > /r3/proxy-l-pass.stdout 2>&1 &
    fi
    echo "proxy($MODE) pid $!"
    ;;
  enroll)
    "$SEM" admin computer create-enrollment --display-name "r3l-${2:-x}" --operator r3-reviewer > "/r3/enroll-l-${2:-x}.txt" 2>&1
    echo "exit=$?"
    grep -E 'computer_id|expires_at' "/r3/enroll-l-${2:-x}.txt"
    ;;
  control|drop)
    export R3_IDENTITY_DIR=/r3/identity-"$1"
    export R3_ENROLLMENT_CODE
    R3_ENROLLMENT_CODE="$(grep -A1 'REGISTRATION CODE' "/r3/enroll-l-$1.txt" | tail -1 | tr -d '\r')"
    if [ "$1" = control ]; then export R3_LIVE_CONTROL=1; FILTER=r3_rotation_control; else export R3_LIVE=1; FILTER=r3_rotation_lost_response; fi
    cd /lnx-src
    CARGO_TARGET_DIR=/target-lnx cargo test --test r3_probe -- --nocapture "$FILTER" 2>&1 | grep -E '\[R3\]|test result|panicked|FAILED' | cut -c1-700
    ;;
  forgery)
    cd /lnx-src
    CARGO_TARGET_DIR=/target-lnx cargo test --test r3_probe -- --nocapture r3_error_detail_forgery 2>&1 | grep -E '\[R3\]|test result|panicked' | cut -c1-700
    ;;
  status)
    "$SEM" admin computer list
    ;;
  restart-recovery)
    export R3_IDENTITY_DIR=/r3/identity-control
    cd /lnx-src
    CARGO_TARGET_DIR=/target-lnx cargo test --test r3_probe -- --nocapture r3_recovery_after_sem_restart 2>&1 | grep -E '\[R3\]|test result|panicked' | cut -c1-700
    ;;
  *)
    echo "usage: run-lnx.sh start-sem|start-proxy [pass|drop]|enroll <name>|control|drop|forgery|restart-recovery|status"
    ;;
esac
