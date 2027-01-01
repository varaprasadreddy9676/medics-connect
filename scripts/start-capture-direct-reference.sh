#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

if [[ ${COMPOSE_PROJECT_NAME:-} != device-connect-capture-smoke || ${DC_HIS_CAPTURE_DIRECT_FIXTURE:-} != 1 ]]; then
    printf 'Use the isolated device-connect-capture-smoke project and opt in to the synthetic direct fixture.\n' >&2
    exit 2
fi

if [[ ! -f .dev/.bootstrap-complete || ! -f .dev/capture/fixture.json || -e .dev/capture/direct ]]; then
    printf 'Prepare the synthetic HIS capture assets and use a fresh direct fixture.\n' >&2
    exit 2
fi

capture=(./ops/compose.sh -f compose.yaml -f ops/compose.capture.yaml -f ops/compose.capture-parser.yaml
    -f ops/compose.web.yaml -f ops/compose.his-capture.yaml)
"${capture[@]}" up -d --wait postgres keycloak
python3 ops/migration-batch.py --build-04-his-direct | "${capture[@]}" exec -T postgres \
    psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
./ops/capture/seed.sh --standalone
"${capture[@]}" up -d --build ingress control capture-parser capture-worker web
curl --ipv4 --fail --silent --show-error --retry 20 --retry-delay 2 --retry-all-errors --max-time 4 \
    --cacert .dev/pki/tls-ca.pem https://localhost:8444/health/live >/dev/null
python3 -B ops/capture/setup-direct.py
"${capture[@]}" -f ops/compose.capture-direct.yaml up -d --build --no-deps control consumer dispatcher
