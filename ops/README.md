# Build 01 synthetic deployment

The reference uses the pinned .NET 10 SDK, Docker Engine with Compose and Buildx, Python 3, and OpenSSL. The browser-assisted acceptance check also needs Node.js, Chromium from the pinned Playwright package, and the Linux NSS certificate tool. Generated certificates, synthetic credentials, and state stay in the ignored `.dev` directory. The short-lived local PKI is for the reference only.

```bash
./scripts/bootstrap-dev.sh
./scripts/package-parser.sh
./ops/compose.sh up -d --wait postgres keycloak
./scripts/migrate.sh
./scripts/seed-demo.sh
./ops/compose.sh up -d --build
./ops/verify-parser-isolation.sh
./scripts/demo-e2e.sh
```

The demo uses Keycloak Device Authorization Grant and asks the synthetic operator to confirm the technical decision. Import the generated TLS root into an isolated browser profile for that browser session. The scripted HTTP/mTLS clients already use the exact generated root. The demo expects a fresh synthetic facility.

## App-boundary acceptance run

The fault overlay is optional and runs only in the synthetic reference. It delays receipts, drops the first successful receipt response after the real cloud transaction, and records status codes and a body digest for an identical retry. The reference test checks the receiving SQLite application commit and cloud receipt state independently. It also checks tenant-B denial for tenant-A evidence through actual mTLS and the operator API.

```bash
npm ci --prefix ops/browser
npm exec --prefix ops/browser -- playwright install --with-deps chromium
sudo apt-get install -y libnss3-tools

python3 ops/faults/setup.py
./ops/compose.sh -f compose.yaml -f ops/compose.faults.yaml up -d --build
./ops/verify-parser-isolation.sh --receipt-faults
./scripts/demo-e2e.sh --automated --receipt-faults
```

Use the same prerequisite bootstrapping, migration, and seeding commands before starting the overlay. Use a fresh synthetic fixture for a second fault run. The automated browser trusts the exact generated root in a temporary NSS trust database and completes the real Keycloak user sign-in and consent. It never exchanges a user's password for a token.

## Live parser confinement assertion

The read-only assertion waits for the real running parser socket. Docker inspection checks the exact non-root UID/GID, network mode `none`, a 256 MiB hard memory limit, one CPU, read-only root, and exactly the writable IPC plus read-only package and launcher mounts. Inside the running parser, it checks loopback is the only interface, effective capabilities are empty, no-new-privileges is set, the approved nonce and socket are present, the worker deployment file is not readable, the package location cannot be written, Docker socket is absent, and credential-like application environment names are absent. The assertion prints no configured credentials and creates no network probe.

This test checks the stated Linux container settings and visibility. Package signature checks, actual parser behavior, tampered inputs, runtime recovery, and Windows execution have separate tests.
