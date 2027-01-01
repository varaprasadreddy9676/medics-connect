#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ "${1:-}" == --standalone ]]; then
    python3 -B ops/capture/seed-identities.py | ./ops/compose.sh exec -T postgres         psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
elif (($#)); then
    printf 'Usage: %s [--standalone]\n' "$0" >&2
    exit 2
fi
python3 -B ops/capture/seed.py | ./ops/compose.sh exec -T postgres \
    psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
