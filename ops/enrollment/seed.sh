#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
[[ -f .dev/enrollment/role.sql && ! -L .dev/enrollment ]] ||
    { echo 'Generate the disposable enrollment setup first.' >&2; exit 2; }

# Extra compose overlays may be supplied as -f pairs when the same project includes other Build 02 services.
compose=(./ops/compose.sh -f compose.yaml -f ops/compose.enrollment.yaml)
while (($#)); do
    if [[ $# -lt 2 || $1 != -f || ! $2 =~ ^ops/compose\.[a-z0-9-]+\.yaml$ || ! -f $2 ]]; then
        echo 'Optional overlays must be supplied as -f ops/compose.<name>.yaml pairs.' >&2
        exit 2
    fi
    compose+=("$1" "$2")
    shift 2
done
input=$(mktemp .dev/enrollment/.seed.XXXXXX)
trap 'rm -f "$input"' EXIT
python3 -B ops/enrollment/seed.py > "$input"
"${compose[@]}" exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect \
    < .dev/enrollment/role.sql
"${compose[@]}" exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect < "$input"
printf '%s\n' 'Scoped synthetic enrollment identities and independent legacy renewal fixture seeded.'
