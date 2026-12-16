#!/usr/bin/env bash
set -euo pipefail

NO_PAUSE=0
for arg in "$@"; do
  if [[ "$arg" == "--no-pause" ]]; then
    NO_PAUSE=1
  fi
done

if [[ -z "${RECON_AUTH_TOKEN:-}" ]]; then
  echo "RECON_AUTH_TOKEN environment variable must be set before running active lab demo." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if [[ -x "./venv/bin/python" ]]; then
  PY="./venv/bin/python"
elif [[ -x "./venv/Scripts/python.exe" ]]; then
  PY="./venv/Scripts/python.exe"
elif command -v python3 >/dev/null 2>&1; then
  PY="python3"
else
  PY="python"
fi

SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" >/dev/null 2>&1; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    wait "$SERVER_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

"$PY" -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
SERVER_PID="$!"
sleep 1

"$PY" -m recon_demo active portscan --target 127.0.0.1 --ports 22,80,443,8080 --authorized --format html --out reports/demo_active_portscan.html
"$PY" -m recon_demo active traceroute --target 127.0.0.1 --authorized --format html --out reports/demo_active_traceroute.html

if [[ "$NO_PAUSE" -eq 0 ]]; then
  read -r -p "Press Enter to exit..."
fi
