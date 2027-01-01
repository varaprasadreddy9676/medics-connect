#!/bin/sh
set -eu
umask 077

for digest in "$DC_PARSER_MANIFEST_SHA256" "$DC_PARSER_PACKAGE_SHA256"; do
    [ "${#digest}" -eq 64 ] || exit 1
    case "$digest" in *[!0-9a-f]*) exit 1 ;; esac
done
[ "$(sha256sum /input/reference.dcplugin | cut -d ' ' -f 1)" = "$DC_PARSER_PACKAGE_SHA256" ]
[ "$(wc -c </input/nonce)" -eq 32 ]
pending=$(mktemp -d /packages/.stage.XXXXXX)
trap 'rm -rf "$pending"' EXIT
dotnet /app/DeviceConnect.Plugin.Runner.dll stage /input/reference.dcplugin "$pending" \
    "$DC_PARSER_MANIFEST_SHA256" /input/publisher-policy.json >/dev/null
built="$pending/dc.parser.sim-line-$DC_PARSER_VERSION"
target="/packages/$DC_PARSER_MANIFEST_SHA256"
[ -d "$built" ]
if [ -d "$target" ]; then
    diff -qr "$built" "$target" >/dev/null
else
    chown -R 16520:16530 "$built"
    mv "$built" "$target"
fi
chmod 0711 /packages

install -d -m 0750 -o 16520 -g 16530 /ipc/runtime
install -m 0440 -o 16520 -g 16530 /input/nonce /ipc/runtime/nonce
install -m 0440 -o 16521 -g 16530 /input/deployments.json /ipc/runtime/deployments.json
