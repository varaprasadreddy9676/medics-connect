# Build 02 HTTPS capture probe

Use a fresh disposable checkout on a Linux runner with .NET 10 from
`global.json`, Docker Engine with Compose v2 and Buildx, Python 3.11 or later,
OpenSSL, Node/npm, and the Linux `certutil` from `libnss3-tools`. Keep
loopback ports 5078, 8443, 8444 and 8543 available. Run from the repository
root. Use a distinct Compose project and an empty `.dev` directory so
PostgreSQL and Keycloak import the generated capture fixtures on startup.

```bash
export COMPOSE_PROJECT_NAME=device-connect-capture-smoke
./scripts/bootstrap-dev.sh
npm ci --prefix ops/browser
npm exec --prefix ops/browser -- playwright install --with-deps chromium

# Use the capture-plugin.trx from this revision's Build 02 phase batch.
export DC_CAPTURE_PLUGIN_TEST_TRX="$PWD/artifacts/build-02/capture-plugin.trx"
./scripts/package-capture-parser.sh
python3 -B ops/capture/setup.py

capture_compose() {
    ./ops/compose.sh -f compose.yaml -f ops/compose.capture.yaml -f ops/compose.capture-parser.yaml "$@"
}

capture_compose up -d --wait postgres keycloak
./scripts/migrate.sh --build-02
./ops/capture/seed.sh --standalone
capture_compose up -d --build ingress control capture-parser capture-worker
./scripts/test-capture-reference.sh
```

The probe obtains a Keycloak device-grant token through the existing synthetic
operator browser helper. It obtains the context-client token separately
and passes both over standard input. It verifies a signed assignment and an
online freshness proof, opens the approved loopback simulator, registers the
documented mTLS device session, and accepts only the capture command signed for
the exact issued context revision. It checks local and HTTP replay, cross-gateway
refusals, and the requirement for a durable cloud receipt before completion.
It blocks the first upload before transmission and confirms no cloud receipt
exists. It then discards the next response after the server commits the
capture over mTLS. The probe reopens the encrypted journal, rejects a receipt
with the wrong sequence, and compares the recovered receipt and original
execution events before accepting completion.
It compares the original desktop-independent transport bytes with the
simulator's durable record and PostgreSQL and waits for the signed parser
package's `DONE / AWAITING_POLICY` result.

The probe stops its own simulator and removes its private temporary state.
Remove the disposable stack and its test volumes with
`capture_compose down --volumes` after collecting evidence. The probe exercises
the portable capture components on Linux. Windows service and graphical
validation have separate gates.
