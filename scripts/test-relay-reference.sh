#!/usr/bin/env bash
set -euo pipefail
set +x
cd "$(dirname "$0")/.."
umask 077

if [[ "$(uname -s)" != Linux || "$(id -u)" == 0 ]]; then
    printf '%s\n' 'Run the private relay reference probe on a disposable non-root Linux Docker host.' >&2
    exit 2
fi
for command in docker openssl python3 timeout; do
    command -v "$command" >/dev/null || { printf 'Required command missing %s\n' "$command" >&2; exit 2; }
done
endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
[[ "$endpoint" == unix://* ]] || { printf '%s\n' 'The relay probe requires a local Docker daemon.' >&2; exit 2; }
docker info >/dev/null

scratch=$(mktemp -d /tmp/dc-relay-reference.XXXXXX)
project="dc-relay-proof-${scratch##*.}"
project=${project,,}
export DC_RELAY_FIXTURE_DIR="$scratch" DC_RELAY_FIXTURE_REPO="$PWD"
export DC_RELAY_FIXTURE_UID=$(id -u) DC_RELAY_FIXTURE_GID=$(id -g)
compose=(docker compose -p "$project" -f ops/compose.relay-reference.yaml)
step=prepare

cleanup() {
    local result=$?
    trap - EXIT
    timeout 25 "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf -- "$scratch"
    if (( result != 0 )); then
        printf 'Relay reference failed during %s (exit %s).\n' "$step" "$result" >&2
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

timeout 60 python3 ops/relay-reference/prepare.py "$scratch"
step=database
timeout 120 "${compose[@]}" up -d --wait --wait-timeout 60 relay-fixture-postgres
db=( "${compose[@]}" exec -T relay-fixture-postgres psql -X -qAt -v ON_ERROR_STOP=1 -U fixture_admin -d device_connect )
timeout 45 "${db[@]}" < "$scratch/database.sql" > "$scratch/database.log" 2>&1

step=services
timeout 600 "${compose[@]}" up -d --build --no-deps relay-fixture-cloud relay-fixture-receiver
cloud=$("${compose[@]}" ps -q relay-fixture-cloud)
receiver=$("${compose[@]}" ps -q relay-fixture-receiver)
[[ -n "$cloud" && -n "$receiver" ]]
receiver_image=$(docker inspect -f '{{.Image}}' "$receiver")
target_network=$(docker inspect -f '{{range $name, $value := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$receiver" | grep '_fixture_private_target$')
operator=(docker run --rm --network "$target_network" --read-only --tmpfs /tmp --cap-drop ALL
    --security-opt no-new-privileges --user "$DC_RELAY_FIXTURE_UID:$DC_RELAY_FIXTURE_GID"
    --mount "type=bind,src=$scratch/operator,dst=/operator,readonly" --entrypoint dotnet "$receiver_image"
    /app/DeviceConnect.Consumer.RelayReference.dll)
receiver_ready() {
    local until=$((SECONDS + 45))
    while (( SECONDS < until )); do
        if timeout 10 "${operator[@]}" --probe /operator >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}
step=receiver-readiness
receiver_ready
timeout 600 "${compose[@]}" up -d --build --no-deps relay-fixture-runner


wait_for_sqlite() {
    local assertion=$1
    local until=$((SECONDS + 60))
    while (( SECONDS < until )); do
        if python3 ops/relay-reference/check.py "$assertion" "$scratch" > "$scratch/assertion"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

step=transport-only
wait_for_sqlite staged
[[ "$(timeout 10 "${db[@]}" -c 'SELECT count(*) FROM dc.relay_handoff')" == "1" ]]
[[ "$(timeout 10 "${db[@]}" -c 'SELECT count(*) FROM dc.relay_application_receipt')" == "0" ]]

step=network-isolation
docker inspect -f '{{range $name, $value := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$cloud" > "$scratch/cloud-networks"
docker inspect -f '{{range $name, $value := .NetworkSettings.Networks}}{{println $name}}{{end}}' "$receiver" > "$scratch/target-networks"
[[ -s "$scratch/cloud-networks" && -s "$scratch/target-networks" ]]
if grep -Fxf "$scratch/cloud-networks" "$scratch/target-networks" >/dev/null; then
    printf '%s\n' 'Cloud and receiver share a network.' >&2
    exit 1
fi
timeout 15 docker run --rm --network "container:$cloud" --cap-drop ALL --security-opt no-new-privileges \
    --user "$DC_RELAY_FIXTURE_UID:$DC_RELAY_FIXTURE_GID" --entrypoint dotnet "$receiver_image" \
    /app/DeviceConnect.Consumer.RelayReference.dll --assert-isolated 172.29.246.10

step=application-commit
timeout 20 "${compose[@]}" kill -s SIGKILL relay-fixture-runner
timeout 15 "${operator[@]}" --save /operator
wait_for_sqlite committed
[[ "$(timeout 10 "${db[@]}" -c 'SELECT count(*) FROM dc.relay_application_receipt')" == "0" ]]

step=restart-and-exact-receipt
timeout 25 "${compose[@]}" restart relay-fixture-receiver
receiver_ready
timeout 25 "${compose[@]}" start relay-fixture-runner
wait_for_sqlite reported
cloud_receipt=$(timeout 10 "${db[@]}" -c \
    "SELECT event_id::text||'|'||application_receipt_id::text||'|'||evidence_sha256 FROM dc.relay_application_receipt WHERE outcome='APPLICATION_CONFIRMED'")
[[ "$cloud_receipt" == "$(cat "$scratch/assertion")" ]]
[[ "$(timeout 10 "${db[@]}" -c 'SELECT count(*) FROM dc.relay_application_receipt')" == "1" ]]
[[ "$(timeout 10 "${db[@]}" -c 'SELECT count(*) FROM dc.relay_handoff')" == "1" ]]
printf '%s\n' 'PASS real private relay mTLS, cloud network isolation, separate durable receiving Save, restart and exact application receipt with no duplicate send.'
