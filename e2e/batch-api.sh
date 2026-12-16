#!/usr/bin/env bash
# Tests the web UI's batch-run API (run all, run folder, run by tag, stop) against a running
# e2e server (http://localhost:3000, started by e2e/run.sh). Needs python3.
#   e2e/batch-api.sh [path to grantcentral]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bin="${1:-${GRANTCENTRAL:-$here/../target/debug/grantcentral}}"
out="$(mktemp)"
"$bin" -C "$here/project" serve --no-open > "$out" 2>&1 &
ui=$!
trap 'kill $ui 2>/dev/null || true; rm -f "$out"' EXIT
url=""
for _ in $(seq 50); do
  url="$(grep -o 'http://[^ ]*#token=[^ ]*' "$out" | head -1 || true)"
  [ -n "$url" ] && break
  sleep 0.2
done
[ -n "$url" ] || { echo "serve printed no URL:"; cat "$out"; exit 1; }
base="${url%%#*}"
python3 -I "$here/batch_api.py" "${base%/}" "${url##*token=}" "$here/project"
