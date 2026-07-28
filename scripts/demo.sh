#!/usr/bin/env bash
# Two real MneLINK nodes on one macOS host. Everything lives in a disposable
# scratch directory; no user data directory is read or written.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/mnemonic-link-demo.XXXXXX")
DAEMON="$ROOT/target/debug/link-daemon"
NODE_A_PID=""
NODE_B_PID=""
CLEANUP_RUNNING=0

cleanup() {
  [ "$CLEANUP_RUNNING" -eq 0 ] || return
  CLEANUP_RUNNING=1

  # A terminal Ctrl-C reaches the shell and both daemon children. Ignore any
  # later INT/TERM while cleanup is waiting for or reaping those children.
  trap - EXIT
  trap '' INT TERM
  set +e
  for pid in "$NODE_A_PID" "$NODE_B_PID"; do
    [ -n "$pid" ] || continue
    kill -0 "$pid" 2>/dev/null || continue
    kill -TERM "$pid" 2>/dev/null || true
  done

  # ADR-9 documents a rare iroh-blobs graceful-shutdown hang. Do not leave a
  # demo process behind if it happens: give it five seconds, then force-stop.
  local deadline=$(( $(date +%s) + 5 ))
  for pid in "$NODE_A_PID" "$NODE_B_PID"; do
    [ -n "$pid" ] || continue
    while kill -0 "$pid" 2>/dev/null && [ "$(date +%s)" -lt "$deadline" ]; do
      sleep 1
    done
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$WORK"
}

on_signal() {
  exit 130
}

trap cleanup EXIT
trap on_signal INT TERM

wait_for_http() {
  local port=$1
  local attempts=0
  until curl --silent --fail "http://127.0.0.1:${port}/v1/ui/get_identity" >/dev/null; do
    attempts=$((attempts + 1))
    if [ "$attempts" -ge 100 ]; then
      echo "The daemon on port ${port} did not become ready. Logs: $WORK" >&2
      exit 1
    fi
    sleep 0.1
  done
}

json_field() {
  python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2" <<<"$1"
}

echo "Building the local demo binaries (offline; later runs are incremental)…"
(cd "$ROOT" && cargo build --offline -p link-daemon -p link-cli)

mkdir -p "$WORK/node-a" "$WORK/node-b"
"$DAEMON" --data-dir "$WORK/node-a" --api-port 9482 --alias "Node A" >"$WORK/node-a.log" 2>&1 &
NODE_A_PID=$!
"$DAEMON" --data-dir "$WORK/node-b" --api-port 9483 --alias "Node B" --insecure-auto-accept-pairing >"$WORK/node-b.log" 2>&1 &
NODE_B_PID=$!

wait_for_http 9482
wait_for_http 9483
A_IDENTITY=$(curl --silent --fail http://127.0.0.1:9482/v1/ui/get_identity)
B_IDENTITY=$(curl --silent --fail http://127.0.0.1:9483/v1/ui/get_identity)
A_NODE=$(json_field "$A_IDENTITY" node_id)
B_NODE=$(json_field "$B_IDENTITY" node_id)
A_FP=$(json_field "$A_IDENTITY" fingerprint)
B_FP=$(json_field "$B_IDENTITY" fingerprint)

printf '%s\n' "

MneLINK v0.1 two-node demo is running.

1. Open the daemon UI:
   http://127.0.0.1:9482/

2. Compare these fingerprints before pairing:
   Node A  $A_FP
   Node B  $B_FP

   The first macOS run may show a Firewall prompt for incoming local-network
   connections. Allow it; this is expected for the mesh transport.

3. Pair A with B after you have compared those fingerprints. Node B's
   disposable demo daemon is explicitly configured to accept this request:
   curl -sS -X POST http://127.0.0.1:9482/v1/ui/pair_device \\
     -H 'content-type: application/json' \\
     --data '{"nodeId":"$B_NODE","alias":"Node B"}'

4. Send a real text file from A to B through the daemon bridge:
   curl -sS -X POST http://127.0.0.1:9482/v1/ui/send_payload \\
     -H 'content-type: application/json' \\
     --data '{"payload":{"name":"demo-file.txt","text":"hello from Node A"},"targets":["$B_NODE"]}'
   The received file is: $WORK/node-b/received/demo-file.txt

5. Push catalog context on A (it syncs to trusted online peers):
   curl -sS -X POST http://127.0.0.1:9482/v1/context/push \\
     -H 'content-type: application/json' \\
     --data '{"scope":"mace/agent/demo","key":"handoff.md","text":"context from Node A"}'
   Check B's catalog:
   curl -sS 'http://127.0.0.1:9483/v1/ui/query_catalog?scope=*'

Logs and received files live only until this script exits: $WORK
Press Ctrl-C when you are done. Both daemons will be stopped; a rare forced
stop after five seconds is the known upstream shutdown issue in ADR-9.
"

while true; do sleep 1; done
