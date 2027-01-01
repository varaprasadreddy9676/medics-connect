# Device Connect

Device Connect is a medical device interoperability platform under development.
The current engineering work uses an invented TCP device and synthetic identities.

The [V6.1 specifications](docs/specifications/AI_AGENT_PROMPT.md) define Builds
01–06. The [acceptance matrix](docs/ACCEPTANCE.md) records verification at the
requirement level. See [implementation status](IMPLEMENTATION_STATUS.md) for
the latest executed checks and environment dependencies.

## Run the portable contract smoke test

Use the .NET SDK version in `global.json`.

```sh
dotnet restore tests/ContractSmoke --locked-mode
dotnet run --project tests/ContractSmoke -c Release --no-restore
```

The smoke test checks the exact V1 fixture bytes, canonical JSON names, strict
field handling, integrity checks and matching of a durable receipt to its raw
envelope. It uses a local file and requires neither certificates nor a server.

## Run the Build 01 reference stack

Use the pinned .NET SDK, Docker Compose v2 and the utilities documented in
the [Build 01 specification](docs/specifications/BUILD_01_SPEC.md). The
reference stack generates synthetic identities and development certificates
under `.dev`.

```sh
./scripts/bootstrap-dev.sh
./scripts/package-parser.sh
./ops/compose.sh up -d --wait postgres keycloak
./scripts/migrate.sh
./scripts/seed-demo.sh
./ops/compose.sh up -d --build
./scripts/demo-e2e.sh
```

The demo authenticates a synthetic human operator through Keycloak and
checks the application receipt from the separate sample HIS receiver.
Run it against a fresh disposable reference stack. For the batched local
tests, install PostgreSQL 18 utilities and run `./scripts/test-build-01.sh`.
The hosted phase workflow adds Linux Compose and native Windows service checks.
