#!/usr/bin/env bash
set -euo pipefail
set +x
cd "$(dirname "$0")/.."
umask 077

browser=false
restore=false
publication=
while (($#)); do
    case "$1" in
        --browser) if "$browser"; then exit 2; fi; browser=true ;;
        --restore) if "$restore"; then exit 2; fi; restore=true ;;
        --capture-publication)
            if [[ -n "$publication" || $# -lt 2 || "$2" != /* || ! -f "$2" || -L "$2" ]]; then exit 2; fi
            publication=$2
            shift ;;
        *) printf 'Usage: %s [--browser] [--restore] [--capture-publication <disposable manifest>]\n' "$0" >&2; exit 2 ;;
    esac
    shift
done
if [[ -n "$publication" ]] && { ! "$browser" || [[ "${COMPOSE_PROJECT_NAME:-}" != device-connect-capture-smoke ||
        "${DC_HIS_CAPTURE_RELAY_FIXTURE:-}" != 1 ]]; }; then
    printf '%s\n' 'A live publication is accepted only from the explicitly selected disposable capture stack.' >&2
    exit 2
fi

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
browser_image="$project-private-browser"
step=prepare
capture_postgres=

cleanup() {
    local result=$?
    trap - EXIT
    if [[ -n "$capture_postgres" ]]; then
        timeout 15 docker network disconnect "${project}_fixture_storage" "$capture_postgres" >/dev/null 2>&1 || true
    fi
    timeout 25 "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    if "$browser"; then
        docker image rm "$browser_image" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$scratch"
    if (( result != 0 )); then
        printf 'Relay reference failed during %s (exit %s).\n' "$step" "$result" >&2
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if "$browser"; then
    step=browser-image
    timeout 300 docker build -t "$browser_image" -f ops/relay-reference/Browser.Dockerfile .
fi
step=prepare
prepare=(python3 ops/relay-reference/prepare.py "$scratch")
if [[ -n "$publication" ]]; then prepare+=(--capture-publication "$publication"); fi
timeout 60 "${prepare[@]}"
step=database
if [[ -n "$publication" ]]; then
    capture_postgres=$(timeout 15 ./ops/compose.sh ps -q postgres)
    [[ "$capture_postgres" =~ ^[0-9a-f]{12,64}$ ]]
    [[ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$capture_postgres")" == device-connect-capture-smoke ]]
    [[ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$capture_postgres")" == postgres ]]
    read -r tenant facility < <(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["binding"]["tenantId"], p["binding"]["facilityId"])' "$scratch/relay/relay.json")
    [[ "$tenant" =~ ^[a-f0-9-]{36}$ && "$facility" =~ ^[a-f0-9-]{36}$ ]]
    db=( docker exec -i -e "PGOPTIONS=-c dc.tenant_id=$tenant -c dc.facility_id=$facility" "$capture_postgres"
        psql -X -qAt -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect )
else
    timeout 120 "${compose[@]}" up -d --wait --wait-timeout 60 relay-fixture-postgres
    db=( "${compose[@]}" exec -T relay-fixture-postgres psql -X -qAt -v ON_ERROR_STOP=1 -U fixture_admin -d device_connect )
fi
timeout 45 "${db[@]}" < "$scratch/database.sql" > "$scratch/database.log" 2>&1

step=services
timeout 600 "${compose[@]}" up -d --build --no-deps relay-fixture-cloud relay-fixture-receiver
if [[ -n "$publication" ]]; then
    step=capture-storage-network
    timeout 15 docker network connect --alias relay-fixture-postgres "${project}_fixture_storage" "$capture_postgres"
fi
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
step=relay-configuration-preflight
timeout 600 "${compose[@]}" up --build --no-start --no-deps relay-fixture-runner
runner=$("${compose[@]}" ps -a -q relay-fixture-runner)
[[ -n "$runner" ]]
runner_image=$(docker inspect -f '{{.Image}}' "$runner")
check_relay() {
    local network=$1 check=$2
    shift 2
    local state_mount="type=bind,src=$scratch/relay-state,dst=/data"
    if [[ $check == --check-config || $check == --check-route ]]; then state_mount+=,readonly; fi
    timeout 20 docker run --rm --network "$network" --read-only --tmpfs /tmp --cap-drop ALL \
        --security-opt no-new-privileges --user "$DC_RELAY_FIXTURE_UID:$DC_RELAY_FIXTURE_GID" \
        --mount "type=bind,src=$scratch/relay,dst=/configuration,readonly" \
        --mount "$state_mount" --entrypoint dotnet "$runner_image" \
        /app/DeviceConnect.Relay.dll "$check" /configuration "$@"
}
check_relay none --check-config | grep -Fqx RELAY_REFERENCE_CONFIGURATION_VALID
step=relay-cloud-route-readiness
route_deadline=$((SECONDS + 45))
until check_relay "${project}_fixture_uplink" --check-route 2>"$scratch/route-readiness.log" |
    grep -Fqx RELAY_REFERENCE_CLOUD_ROUTE_READY; do
    (( SECONDS < route_deadline )) || exit 1
    sleep 1
done
[[ -z "$(find "$scratch/relay-state" -mindepth 1 -print -quit)" ]]
[[ "$(timeout 10 "${db[@]}" -c 'SELECT count(*) FROM dc.relay_handoff')" == "0" ]]
[[ "$(timeout 10 "${db[@]}" -c 'SELECT count(*) FROM dc.relay_application_receipt')" == "0" ]]
timeout 25 "${compose[@]}" start relay-fixture-runner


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
docker inspect --format '{{json .NetworkSettings.Networks}}' "$cloud" > "$scratch/cloud-networks.json"
docker inspect --format '{{json .NetworkSettings.Networks}}' "$receiver" > "$scratch/target-networks.json"
python3 - "$scratch" <<'NETWORKS'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
cloud = set(json.loads((root / "cloud-networks.json").read_text()))
target = set(json.loads((root / "target-networks.json").read_text()))
if not cloud or not target or cloud & target:
    raise SystemExit("Cloud and receiver must have nonempty disjoint network memberships.")
NETWORKS
timeout 15 docker run --rm --network "container:$cloud" --cap-drop ALL --security-opt no-new-privileges \
    --user "$DC_RELAY_FIXTURE_UID:$DC_RELAY_FIXTURE_GID" --entrypoint dotnet "$receiver_image" \
    /app/DeviceConnect.Consumer.RelayReference.dll --assert-isolated 172.29.246.10

step=application-commit
timeout 20 "${compose[@]}" kill -s SIGKILL relay-fixture-runner
step=stopped-relay-pending-inspection
check_relay none --inspect-pending >"$scratch/pending.json"
python3 -B - "$scratch" <<'INSPECTION'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
expected = json.loads((root / "expected.json").read_text())
report = json.loads((root / "pending.json").read_text())
items = report["items"]
assert report["schemaVersion"] == "2.0" and len(items) == 1 and report["hasMore"] is False
item = items[0]
assert set(item) == {"cursor", "eventId", "resultId", "revision", "representationSha256",
                     "handoffId", "attemptId", "state", "cloudHandoffRecorded", "awaitingCloudAcknowledgement",
                     "applicationReceiptId", "applicationEvidenceSha256"}
assert item["eventId"] == expected["eventId"] and item["representationSha256"] == expected["representationSha256"]
assert item["state"] == "TransportAccepted" and item["cloudHandoffRecorded"] and item["attemptId"]
assert not item["awaitingCloudAcknowledgement"]
assert item["applicationReceiptId"] is None and item["applicationEvidenceSha256"] is None
INSPECTION
step=application-commit
if "$restore"; then
    step=backup-pre-application-inbox
    runner=$("${compose[@]}" ps -a -q relay-fixture-runner)
    [[ -n "$runner" && "$(docker inspect -f '{{.State.Running}}' "$runner")" == "false" ]]
    mkdir -m 700 "$scratch/relay-backup"
    timeout 25 docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
        --security-opt no-new-privileges --user "$DC_RELAY_FIXTURE_UID:$DC_RELAY_FIXTURE_GID" \
        --mount "type=bind,src=$scratch/relay,dst=/configuration,readonly" \
        --mount "type=bind,src=$scratch/relay-state,dst=/data" \
        --mount "type=bind,src=$scratch/relay-backup,dst=/backup" --entrypoint dotnet "$runner_image" \
        /app/DeviceConnect.Relay.dll --backup-journal /configuration /backup/older-inbox.sqlite |
        grep -Fqx RELAY_REFERENCE_JOURNAL_BACKUP_COMPLETE
    timeout 15 python3 ops/relay-reference/check.py verify-backup "$scratch"
    step=application-commit
fi
if "$browser"; then
    browser_environment=()
    if [[ -n "$publication" ]]; then browser_environment+=(--env DC_RELAY_DROP_SAVE_RESPONSE=1); fi
    timeout 90 docker run --rm --network "$target_network" --init --read-only --tmpfs /tmp:rw,nosuid,nodev \
        --shm-size 256m --cap-drop ALL --security-opt no-new-privileges --user "$DC_RELAY_FIXTURE_UID:$DC_RELAY_FIXTURE_GID" \
        "${browser_environment[@]}" \
        --mount "type=bind,src=$scratch/operator,dst=/operator,readonly" \
        --entrypoint /bin/sh "$browser_image" -eu -c '
            openssl x509 -inform DER -in /operator/site-ca.cer -out /tmp/relay-site-ca.pem
            NODE_EXTRA_CA_CERTS=/tmp/relay-site-ca.pem node relay-receiver.mjs /operator
        '
else
    timeout 15 "${operator[@]}" --save /operator
fi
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
if [[ -n "$publication" ]]; then
    step=exact-live-publication
    read -r event result digest < <(python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["eventId"], p["resultId"], p["representationSha256"])' "$scratch/target/receiver.json")
    [[ "$(timeout 10 "${db[@]}" -c "
        SELECT event_id::text||'|'||result_id::text||'|'||revision::text||'|'||representation_sha256
        FROM dc.relay_application_receipt WHERE outcome='APPLICATION_CONFIRMED'")" == "$event|$result|1|$digest" ]]
    route=$(python3 -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["binding"]["routeId"])' "$scratch/relay/relay.json")
    IFS='|' read -r _ application_receipt _ <<< "$cloud_receipt"
    python3 -B ops/capture/check-pilot-evidence-fixture.py relay "$publication" "$route" save "$application_receipt" -- "${db[@]}"
    printf '%s\n' 'PASS private receiving application saved the exact original on-demand capture publication in its own journal and cloud confirmed its independent receipt.'
fi

if "$restore"; then
    cloud_evidence() {
        timeout 10 "${db[@]}" -c "
            SELECT 'handoff|'||encode(sha256(convert_to(to_jsonb(h)::text,'UTF8')),'hex')
              FROM dc.relay_handoff h ORDER BY h.event_id;
            SELECT 'application|'||encode(sha256(convert_to(to_jsonb(r)::text,'UTF8')),'hex')
              FROM dc.relay_application_receipt r ORDER BY r.event_id;"
    }
    step=restore-pre-application-inbox
    original_cloud_evidence=$(cloud_evidence)
    timeout 20 "${compose[@]}" kill -s SIGKILL relay-fixture-runner
    [[ "$(docker inspect -f '{{.State.Running}}' "$runner")" == "false" ]]
    timeout 15 python3 ops/relay-reference/check.py prepare-restore "$scratch"
    restore_runner=(docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL
        --security-opt no-new-privileges --user "$DC_RELAY_FIXTURE_UID:$DC_RELAY_FIXTURE_GID"
        --mount "type=bind,src=$scratch/relay,dst=/configuration,readonly"
        --mount "type=bind,src=$scratch/relay-state,dst=/data"
        --mount "type=bind,src=$scratch/relay-backup,dst=/backup,readonly" --entrypoint dotnet "$runner_image"
        /app/DeviceConnect.Relay.dll)
    timeout 25 "${restore_runner[@]}" --stage-restored-journal /configuration /backup/older-inbox.sqlite |
        grep -Fqx RELAY_REFERENCE_RESTORED_JOURNAL_STAGED
    if timeout 10 "${restore_runner[@]}" --reference /configuration >"$scratch/restore-guard.log" 2>&1; then
        printf '%s\n' 'A staged relay must refuse normal delivery before reconciliation.' >&2
        exit 1
    fi
    grep -Fqx RELAY_REFERENCE_RESTORED_JOURNAL_REVIEW_REQUIRED "$scratch/restore-guard.log"
    python3 ops/relay-reference/check.py restored "$scratch"
    step=check-restored-cloud-coverage
    check_relay "${project}_fixture_uplink" --check-recovery-coverage >"$scratch/recovery-coverage.json"
    python3 -B - "$scratch/recovery-coverage.json" <<'COVERAGE'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
assert report["afterCursor"] == report["feedHeadCursor"] == "1"
assert report["handoffHeadBeyondCursor"] == report["applicationHeadBeyondCursor"] == "0"
COVERAGE
    [[ -f "$scratch/relay-state/restore.pending" ]]
    if check_relay "${project}_fixture_uplink" --release-restored-journal fixture-restore >"$scratch/early-release.log" 2>&1; then
        printf '%s\n' 'A restore with unsettled delivery attempts must refuse release.' >&2
        exit 1
    fi
    grep -Fqx RELAY_REFERENCE_RESTORED_JOURNAL_UNSETTLED "$scratch/early-release.log"
    [[ -f "$scratch/relay-state/restore.pending" && ! -e "$scratch/relay-state/restore-approved.json" ]]
    [[ "$(cloud_evidence)" == "$original_cloud_evidence" ]]

    step=recover-existing-application-evidence
    timeout 75 "${compose[@]}" run --rm --no-deps -T relay-fixture-runner --reconcile-only > "$scratch/recovery.log"
    grep -Fqx 'RELAY_REFERENCE_LOCAL_RECONCILIATION_COMPLETE' "$scratch/recovery.log"
    [[ -f "$scratch/relay-state/restore.pending" ]]
    wait_for_sqlite recovered
    [[ "$cloud_receipt" == "$(cat "$scratch/assertion")" ]]
    [[ "$(cloud_evidence)" == "$original_cloud_evidence" ]]
    step=release-reviewed-restore
    check_relay "${project}_fixture_uplink" --release-restored-journal fixture-restore |
        grep -Fqx RELAY_REFERENCE_RESTORED_JOURNAL_RELEASED
    [[ ! -e "$scratch/relay-state/restore.pending" ]]
    python3 -B - "$scratch/relay-state/restore-approved.json" <<'APPROVAL'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
record = json.loads(path.read_text())
assert record["schemaVersion"] == "2.0" and record["cursor"] == "1"
assert record["caseId"] == "fixture-restore" and record["approvedAtUtc"]
assert path.stat().st_mode & 0o077 == 0
APPROVAL
    [[ "$(cloud_evidence)" == "$original_cloud_evidence" ]]
    printf '%s\n' 'PASS stopped transport-accepted inbox restore, original target attempt, one receiving application row, and unchanged cloud handoff and receipt after exact evidence reconciliation.'
fi
