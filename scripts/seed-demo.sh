#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ -f .dev/plugin/.packaged ]] || { printf '%s\n' 'Run ./scripts/package-parser.sh first.' >&2; exit 1; }
scratch=$(mktemp .dev/.demo-seed.XXXXXX)
trap 'rm -f "$scratch"' EXIT
python3 ops/seed-demo.py > "$scratch"
./ops/compose.sh exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect < "$scratch"
printf '%s\n' 'Synthetic reference identities, assignments, and approved route seeded.'
