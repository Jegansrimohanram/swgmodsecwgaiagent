#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"
mkdir -p reports logs

# Prevent overlapping runs if MongoDB or report generation is slow.
exec 9>"$ROOT_DIR/.security-agent.lock"
if ! flock -n 9; then
  echo "$(date -Is) another security-agent run is already active" >&2
  exit 75
fi

exec >>"$ROOT_DIR/logs/cron.log" 2>&1
echo "$(date -Is) run started"
"$ROOT_DIR/.venv/bin/python" -m security_workflow_agent.cli --hours "${ANALYSIS_HOURS:-24}"
echo "$(date -Is) run completed"
