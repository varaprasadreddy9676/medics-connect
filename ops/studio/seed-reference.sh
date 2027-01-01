#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$#" -eq 0 && test -f .dev/.bootstrap-complete && test -f .dev/studio/seed.sql
./ops/compose.sh exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect < .dev/studio/seed.sql
