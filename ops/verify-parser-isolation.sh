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
if [[ -z "$container" || "$container" == *$'\n'* ]]; then
    printf '%s\n' 'PARSER_ISOLATION_EXPECTED_SINGLE_CONTAINER' >&2
    exit 1
fi
format='{"running":{{json .State.Running}},"user":{{json .Config.User}},"network":{{json .HostConfig.NetworkMode}},"memory":{{json .HostConfig.Memory}},"nanoCpus":{{json (index .HostConfig "NanoCpus")}},"cpuQuota":{{json (index .HostConfig "CpuQuota")}},"cpuPeriod":{{json (index .HostConfig "CpuPeriod")}},"readOnlyRoot":{{json .HostConfig.ReadonlyRootfs}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},"tmpfs":{{json (index .HostConfig "Tmpfs")}},"mountConfiguration":{{json (index .HostConfig "Mounts")}},"mounts":[{{range $i, $m := .Mounts}}{{if $i}},{{end}}{"destination":{{json $m.Destination}},"type":{{json $m.Type}},"name":{{json (index $m "Name")}},"writable":{{json $m.RW}}}{{end}}]}'
docker inspect --format "$format" "$container" | python3 -B ops/check-parser-inspect.py
./ops/compose.sh "${compose_args[@]}" exec -T parser sh -ec '
  fail() { printf "%s\n" "$1" >&2; exit 1; }
  [ "$(id -u)" = 16520 ] || fail PARSER_ISOLATION_EFFECTIVE_UID_MISMATCH
  [ "$(id -g)" = 16530 ] || fail PARSER_ISOLATION_EFFECTIVE_GID_MISMATCH
  [ "$(ls /sys/class/net)" = lo ] || fail PARSER_ISOLATION_NON_LOOPBACK_INTERFACE
  grep -Eq "^CapEff:[[:space:]]*0+$" /proc/self/status || fail PARSER_ISOLATION_EFFECTIVE_CAPABILITIES_PRESENT
  grep -Eq "^NoNewPrivs:[[:space:]]*1$" /proc/self/status || fail PARSER_ISOLATION_NEW_PRIVILEGES_ALLOWED
  [ -S /ipc/runtime/parser.sock ] || fail PARSER_ISOLATION_SOCKET_MISSING
  [ -r /ipc/runtime/nonce ] || fail PARSER_ISOLATION_NONCE_UNREADABLE
  [ ! -r /ipc/runtime/deployments.json ] || fail PARSER_ISOLATION_WORKER_CONFIG_READABLE
  [ ! -w /packages ] || fail PARSER_ISOLATION_PACKAGE_WRITABLE
  [ ! -e /var/run/docker.sock ] || fail PARSER_ISOLATION_DOCKER_SOCKET_PRESENT
  if env | cut -d= -f1 | grep -Eq "(_POSTGRES|_DATABASE|_PASSWORD|_SECRET|_PFX)$"; then
      fail PARSER_ISOLATION_CREDENTIAL_VARIABLE_PRESENT
  fi
'
printf '%s\n' 'PASS running parser UID, no network, dropped capabilities, resource limits and exact private mount policy.'
