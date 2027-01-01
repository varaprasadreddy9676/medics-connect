#!/bin/sh
set -eu
export DC_PARSER_SOCKET=/ipc/runtime/parser.sock
export DC_PARSER_NONCE_FILE=/ipc/runtime/nonce
# The isolated Compose parser is the sole owner of this dedicated socket.
if [ -S "$DC_PARSER_SOCKET" ]; then
    rm -f "$DC_PARSER_SOCKET"
fi
exec "/packages/$DC_PARSER_MANIFEST_SHA256/bin/DeviceConnect.Plugin.SampleParser"
