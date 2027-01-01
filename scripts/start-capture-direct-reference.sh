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
services=(ingress control capture-parser capture-worker web)
migrations=(--build-04-his-direct)
if [[ ${DC_HIS_CAPTURE_LINKED_ARTIFACT_FIXTURE:-} == 1 ]]; then
    for role in ingress control worker; do
        if [[ ! -f .dev/artifacts/$role.env ]]; then
            printf 'Prepare the isolated artifact reference backend for %s first.\n' "$role" >&2
            exit 2
        fi
    done
    capture+=(-f ops/compose.artifact-reference.yaml -f ops/compose.capture-artifact.yaml)
    services+=(artifact-worker)
    migrations+=(--build-04-his-artifact)
fi

"${capture[@]}" up -d --wait postgres keycloak
for migration in "${migrations[@]}"; do
    python3 ops/migration-batch.py "$migration" | "${capture[@]}" exec -T postgres \
        psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
done
./ops/capture/seed.sh --standalone
"${capture[@]}" up -d --build "${services[@]}"
curl --ipv4 --fail --silent --show-error --retry 20 --retry-delay 2 --retry-all-errors --max-time 4 \
    --cacert .dev/pki/tls-ca.pem https://localhost:8444/health/live >/dev/null
python3 -B ops/capture/setup-direct.py
"${capture[@]}" -f ops/compose.capture-direct.yaml up -d --build --no-deps control consumer dispatcher
