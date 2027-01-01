#!/bin/sh
set -eu
export DC_CAPTURE_PARSER_SOCKET=/ipc/runtime/parser.sock
export DC_CAPTURE_PARSER_NONCE_FILE=/ipc/runtime/nonce
if [ -S "$DC_CAPTURE_PARSER_SOCKET" ]; then
    rm -f "$DC_CAPTURE_PARSER_SOCKET"
fi
exec "/packages/$DC_CAPTURE_PARSER_MANIFEST_SHA256/bin/DeviceConnect.Plugin.CaptureParser"
