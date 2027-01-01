#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 ]]; then
  printf 'Usage: %s HTTPS-origin CA-file expected-issuer\n' "$0" >&2
  exit 2
fi
origin=${1%/}
ca=$2
issuer=$3
[[ "$origin" == https://* && "$issuer" == https://* && -r "$ca" ]] || exit 2

temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
check() {
  local method=$1 path=$2 expected=$3 actual
  actual=$(curl --silent --show-error --proto '=https' --cacert "$ca" \
    --connect-timeout 5 --max-time 15 --request "$method" \
    --dump-header "$temp/headers" --output "$temp/body" --write-out '%{http_code}' "$origin$path")
  if [[ "$actual" != "$expected" ]]; then
    printf '%s %s returned %s, expected %s\n' "$method" "$path" "$actual" "$expected" >&2
    exit 1
  fi
  grep -Eiq '^cache-control: no-store[[:space:]]*$' "$temp/headers"
}

check GET / 200
grep -Eiq '^content-security-policy: .*frame-ancestors .none.' "$temp/headers"
check GET /runtime-config.json 200
python3 - "$temp/body" "$issuer" <<'PY'
import json
import sys
import uuid
from pathlib import Path

config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert f"{config['authority']}/realms/{config['realm']}" == sys.argv[2]
assert str(uuid.UUID(config["facilityId"])) == config["facilityId"]
assert not any(config.get(key) for key in (
    "studio", "catalog", "hisCapture", "hisCaptureArtifactPreview",
))
PY
check GET /api/v1/operations/health 401
check POST /api/v1/operations/health 405
check GET /api/v1/studio/authority 404
check GET /api/v3/catalog/packages 404
check POST /api/v2/capture-commands 404
printf 'Private operator TLS, runtime configuration and public route boundaries are reachable.\n'
