#!/usr/bin/env bash
# R3 review scaffolding: start a baseline sem-server instance (NOT part of any repo).
# usage: start-sem.sh <db> <bind> <authority>
set -u
cd /c/projects/_r3_review/sem-live
PEER=$(sed -n 's/^PEER=//p' envkeys.txt)
SIGN=$(sed -n 's/^SIGN=//p' envkeys.txt)
export SEM_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/$1"
export SEM_BIND_ADDR="$2"
export SEM_RUNNER_CHANNEL_MODE=internal-http
export SEM_RUNNER_PUBLIC_AUTHORITY="$3"
export SEM_PLATFORM_PEER_KEY_B64="$PEER"
export SEM_SIGNING_KEY_B64="$SIGN"
export SEM_SIGNING_KEY_ID=sem-r3-review
export SEM_SERVICE_KEY_PATH='C:/projects/_r3_review/sem-live/keys/sem-service-key.json'
export SEM_MIGRATE_ON_START=true
export RUST_LOG=info
exec /c/projects/smark-sem/target/debug/sem-server.exe serve
