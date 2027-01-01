#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 ops/migration-batch.py "$@" | ./ops/compose.sh exec -T postgres \
    psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
