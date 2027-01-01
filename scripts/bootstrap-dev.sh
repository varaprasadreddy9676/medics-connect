#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v python3 >/dev/null
command -v openssl >/dev/null
exec python3 ops/bootstrap.py
