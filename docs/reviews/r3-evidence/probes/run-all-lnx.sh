#!/usr/bin/env bash
# R3 review driver (inside the Linux container): control run, then fault run.
set -u
stop_proxy() {
  # Kill only real proxy processes (never the calling shell).
  for pid in $(pgrep -f 'python3 /r3/drop_proxy' || true); do
    kill "$pid" 2>/dev/null || true
  done
  sleep 0.5
}
echo "##### CONTROL (proxy pass-through) #####"
stop_proxy
/r3/run-lnx.sh start-proxy pass
sleep 1
/r3/run-lnx.sh control
echo "##### DROP (first rotation response withheld) #####"
stop_proxy
/r3/run-lnx.sh start-proxy drop
sleep 1
/r3/run-lnx.sh drop
echo "##### proxy log (drop run) #####"
python3 - <<'PY'
import json
for name in ("pass", "drop"):
    print("--", name)
    for line in open(f"/r3/proxy-l-{name}.jsonl", encoding="utf-8"):
        r = json.loads(line)
        s = r.get("summary", {})
        print(r.get("seq"), r.get("conn"), r.get("action"), r.get("sem_status"),
              r["path"].rsplit("/", 1)[-1], s.get("message_type"),
              "req=" + str(s.get("request_id"))[:8], "chal=" + str(s.get("challenge_id"))[:8],
              "newkv=" + str(s.get("new_key_version")))
PY
echo "##### identity dirs #####"
ls -la /r3/identity-control /r3/identity-drop
