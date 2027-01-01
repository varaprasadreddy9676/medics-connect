#!/bin/sh
set -eu
umask 077

for digest in "$DC_CAPTURE_PARSER_MANIFEST_SHA256" "$DC_CAPTURE_PARSER_PACKAGE_SHA256"; do
    [ "${#digest}" -eq 64 ] || exit 1
    case "$digest" in *[!0-9a-f]*) exit 1 ;; esac
done
[ "$(sha256sum /input/reference.dcplugin | cut -d ' ' -f 1)" = "$DC_CAPTURE_PARSER_PACKAGE_SHA256" ]
[ "$(wc -c </input/nonce)" -eq 32 ]
pending=$(mktemp -d /packages/.verify.XXXXXX)
trap 'rm -rf "$pending"' EXIT
dotnet /app/DeviceConnect.Plugin.Runner.dll stage-capture /input/reference.dcplugin "$pending" \
    "$DC_CAPTURE_PARSER_MANIFEST_SHA256" /input/publisher-policy.json >/dev/null
built="$pending/dc.parser.sim-capture-$DC_CAPTURE_PARSER_VERSION"
target="/packages/$DC_CAPTURE_PARSER_MANIFEST_SHA256"
[ -d "$built" ]
if [ -d "$target" ]; then
    diff -qr "$built" "$target" >/dev/null
else
    chown -R 16522:16531 "$built"
    mv "$built" "$target"
fi
chmod 0711 /packages
install -d -m 0750 -o 16522 -g 16531 /ipc/runtime
install -m 0440 -o 16522 -g 16531 /input/nonce /ipc/runtime/nonce
install -m 0400 -o 16523 -g 16531 /input/deployments.json /ipc/runtime/deployments.json
