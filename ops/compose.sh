#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
    printf '%s\n' 'Docker Engine and Compose v2 are required to start the reference deployment.' >&2
    exit 1
fi
if [[ ! -f .dev/compose.env ]]; then
    printf '%s\n' 'Run ./scripts/bootstrap-dev.sh first.' >&2
    exit 1
fi
exec docker compose --env-file .dev/compose.env "$@"
