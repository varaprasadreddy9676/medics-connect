#!/usr/bin/env bash
set -euo pipefail
set +x
cd "$(dirname "$0")/.."
umask 077

decision=save
if [[ $# == 1 && $1 == --reject ]]; then
    decision=reject
elif [[ $# != 0 ]]; then
    printf 'Usage: %s [--reject]\n' "$0" >&2
    exit 2
fi

if [[ $(uname -s) != Linux || $(id -u) == 0 || ${COMPOSE_PROJECT_NAME:-} != device-connect-capture-smoke ||
    ${DC_HIS_CAPTURE_DIRECT_FIXTURE:-} != 1 || ! -f .dev/capture/direct/fixture.json ]]; then
    printf 'Start the opted-in synthetic direct stack on a disposable non-root Linux host first.\n' >&2
    exit 2
fi
for dependency in docker node python3 timeout; do
    command -v "$dependency" >/dev/null || { printf 'Missing prerequisite %s\n' "$dependency" >&2; exit 2; }
done
caller=(./ops/compose.sh -f compose.yaml -f ops/compose.capture.yaml -f ops/compose.capture-parser.yaml
    -f ops/compose.web.yaml -f ops/compose.his-capture.yaml)
if [[ ${DC_HIS_CAPTURE_LINKED_ARTIFACT_FIXTURE:-} == 1 ]]; then
    caller+=(-f ops/compose.artifact-reference.yaml -f ops/compose.capture-artifact.yaml)
fi
caller+=(-f ops/compose.capture-direct.yaml)
consumer=$("${caller[@]}" ps -q consumer)
if [[ ! $consumer =~ ^[0-9a-f]{12,64}$ ]] || [[ $(docker inspect --format '{{.State.Running}}:{{index .Config.Labels "com.docker.compose.project"}}:{{index .Config.Labels "com.docker.compose.service"}}' "$consumer") != 'true:device-connect-capture-smoke:consumer' ]]; then
    printf 'The exact disposable direct consumer is unavailable.\n' >&2
    exit 2
fi

scratch=$(mktemp -d "${TMPDIR:-/tmp}/dc-direct-capture.XXXXXX")
browser_image="dc-direct-capture-browser:${scratch##*.}"
cleanup() {
    docker image rm "$browser_image" >/dev/null 2>&1 || true
    rm -rf -- "$scratch"
}
trap cleanup EXIT

timeout 300 docker build -t "$browser_image" -f ops/direct-workspace/Browser.Dockerfile .
browser() {
    local mode=$1
    local args=(/operator "$mode")
    if [[ $mode != probe ]]; then args+=(/proof/publication.json); fi
    timeout 150 docker run --rm --network "container:$consumer" --user "$(id -u):$(id -g)" \
        --cap-drop ALL --security-opt no-new-privileges -e NODE_EXTRA_CA_CERTS=/operator/server-ca.pem \
        --mount "type=bind,src=$PWD/.dev/capture/direct/operator,dst=/operator,readonly" \
        --mount "type=bind,src=$scratch,dst=/proof,readonly" \
        "$browser_image" node /workspace/direct-capture-workspace.mjs "${args[@]}"
}

if ! browser probe; then
    "${caller[@]}" logs --no-color --tail 80 consumer | awk '/DirectCaptureWorkspaceList:/ { print }' >&2
    exit 1
fi
export DC_TEST_HIS_CAPTURE_BROWSER=1
export DC_TEST_HIS_CAPTURE_PUBLICATION_FILE="$scratch/publication.json"
./scripts/test-capture-reference.sh
receipt=$(browser "$decision")
python3 -B ops/capture/verify-direct-receipt.py "$scratch/publication.json" "$receipt" "$decision" -- "${caller[@]}"
route=$(python3 -B -c 'import json; print(json.load(open(".dev/capture/direct/fixture.json"))["routeId"])')
python3 -B ops/capture/check-pilot-evidence-fixture.py direct "$scratch/publication.json" "$route" "$decision" "$receipt" -- \
    "${caller[@]}" exec -T postgres psql -X -qAt -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
