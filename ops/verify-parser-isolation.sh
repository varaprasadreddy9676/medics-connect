#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compose_args=()
if [[ $# -eq 1 && ${1:-} == --receipt-faults ]]; then
    compose_args=(-f compose.yaml -f ops/compose.faults.yaml)
elif [[ $# -ne 0 ]]; then
    printf '%s\n' 'Usage: ./ops/verify-parser-isolation.sh [--receipt-faults]' >&2
    exit 2
fi
ready=false
for attempt in {1..20}; do
    if ./ops/compose.sh "${compose_args[@]}" exec -T parser test -S /ipc/runtime/parser.sock 2>/dev/null; then
        ready=true
        break
    fi
    sleep 1
done
if [[ "$ready" != true ]]; then
    printf '%s\n' 'The isolated parser did not create its private runtime socket.' >&2
    exit 1
fi
container=$(./ops/compose.sh "${compose_args[@]}" ps -q parser)
[[ -n "$container" && "$container" != *$'\n'* ]]
isolation=$(docker inspect --format '{{.State.Running}} {{.Config.User}} {{.HostConfig.NetworkMode}} {{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{.HostConfig.ReadonlyRootfs}}' "$container")
[[ "$isolation" == 'true 16520:16530 none 268435456 1000000000 true' ]]
mounts=$(docker inspect --format '{{range .Mounts}}{{println .Destination .RW}}{{end}}' "$container" | sort)
[[ "$mounts" == $'/ipc true\n/operations/run-parser.sh false\n/packages false' ]]
./ops/compose.sh "${compose_args[@]}" exec -T parser sh -ec '
  [ "$(id -u)" = 16520 ] && [ "$(id -g)" = 16530 ]
  [ "$(ls /sys/class/net)" = lo ]
  grep -Eq "^CapEff:[[:space:]]*0+$" /proc/self/status
  grep -Eq "^NoNewPrivs:[[:space:]]*1$" /proc/self/status
  [ -S /ipc/runtime/parser.sock ] && [ -r /ipc/runtime/nonce ]
  [ ! -r /ipc/runtime/deployments.json ]
  [ ! -w /packages ]
  [ ! -e /var/run/docker.sock ]
  if env | cut -d= -f1 | grep -Eq "(_POSTGRES|_DATABASE|_PASSWORD|_SECRET|_PFX)$"; then
      exit 1
  fi
'
printf '%s\n' 'PASS running parser UID, no network, dropped capabilities, resource limits and exact private mount policy.'
