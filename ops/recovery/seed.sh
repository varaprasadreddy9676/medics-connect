#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
input=$(mktemp .dev/recovery/.seed.XXXXXX)
trap 'rm -f "$input"' EXIT
python3 -B ops/recovery/seed.py > "$input"
./ops/compose.sh -f compose.yaml -f ops/compose.recovery.yaml exec -T postgres \
    psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect < "$input"
printf '%s\n' 'Scoped synthetic recovery identities, fenced original assignment, and approved recipient seeded.'
