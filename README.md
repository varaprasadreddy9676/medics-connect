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

## Verify a phase

Run the targeted phase after finishing its changes. Each local batch accepts
a step selection for a focused rerun. The hosted workflow keeps operating
system and network proofs on their corresponding runners.

| Scope | Verification |
|---|---|
| Acquisition, enrollment and artifact storage | [Build 02 evidence](docs/BUILD_02_EVIDENCE.md), [local batch](scripts/test-build-02.sh), and the `build-02-reference` and `build-02-artifacts` workflow selections |
| Operations console, catalog and rollout | [Build 03 evidence](docs/BUILD_03_EVIDENCE.md), [local batch](scripts/test-build-03.sh), and the `build-03-web` and `windows-enrollment` workflow selections |
| Canonical exports and private relay | [Build 04 evidence](docs/BUILD_04_EVIDENCE.md), [local batch](scripts/test-build-04.sh), and the [direct receiver runbook](docs/build-04/DIRECT_RECEIVING_WORKSPACE.md), and [private receiver runbook](docs/build-04/RELAY_RECEIVING_WORKSPACE.md) |
| Studio, fixture replay and signed profiles | [Build 05 evidence](docs/BUILD_05_EVIDENCE.md), [local batch](scripts/test-build-05.sh), and the [signed registry browser runbook](docs/build-05/STUDIO_REGISTRY.md) |
| Deployment and capacity | [Private Linux deployment](docs/build-06/PRODUCTION_REFERENCE.md) and [synthetic ingress benchmark](docs/build-06/INGRESS_SCALE.md), [history and restore drill](docs/build-06/HISTORY.md), and the `dependency-audit` workflow selection |

Use an authorized disposable environment for verification. Live patient
data, site keys and production configuration belong outside the reference
workspace and GitHub.
