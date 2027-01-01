#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ -f .dev/recovery/role.sql ]] || { printf '%s\n' 'Generate the optional synthetic recovery configuration first.' >&2; exit 1; }
python3 -B ops/recovery/migration.py | ./ops/compose.sh -f compose.yaml -f ops/compose.recovery.yaml \
    exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
