#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || $1 != https://* || ! -r $2 ]]; then
    printf 'Usage: %s approved-HTTPS-origin CA-file\n' "$0" >&2
    exit 2
fi
origin=${1%/}
ca=$2

check() {
    local path=$1 expected=$2 actual
    shift 2
    actual=$(curl --silent --show-error --proto '=https' --noproxy '*' --cacert "$ca" \
        --connect-timeout 5 --max-time 15 --output /dev/null --write-out '%{http_code}' "$@" "$origin$path")
    if [[ "$actual" != "$expected" ]]; then
        printf '%s returned HTTP %s, expected %s\n' "$path" "$actual" "$expected" >&2
        exit 1
    fi
}

check /health/live 204
check /health/ready 204
check /api/v2/enrollment/grants 401 --header 'Content-Type: application/json' --data '{}'
check /api/v2/enrollment/revoke 401 --header 'Content-Type: application/json' --data '{}'
check /api/v2/enrollment/redeem-scoped 400 --header 'Content-Type: application/json' --data '{}'
printf 'Enrollment TLS, database privileges and anonymous request boundaries passed.\n'
