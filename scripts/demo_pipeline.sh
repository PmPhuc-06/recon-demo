#!/usr/bin/env bash
set -euo pipefail

NO_PAUSE=0
for arg in "$@"; do
  if [[ "$arg" == "--no-pause" ]]; then
    NO_PAUSE=1
  fi
done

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

OFFLINE_FLAG=()
if ! command -v dig >/dev/null 2>&1 || ! command -v whois >/dev/null 2>&1 || { ! command -v theHarvester >/dev/null 2>&1 && ! command -v theharvester >/dev/null 2>&1; }; then
  OFFLINE_FLAG=("--offline")
fi

"$PY" -m recon_demo pipeline --domain example.com "${OFFLINE_FLAG[@]}" --format html --out reports/demo_pipeline.html

if [[ "$NO_PAUSE" -eq 0 ]]; then
  read -r -p "Press Enter to exit..."
fi
