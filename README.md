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

## Windows pilot handoff

Before signing, run the preflight in elevated PowerShell 7.4 or later on a
fresh disposable Windows x64 VM using the SDK in `global.json`. Supply the
pilot's capture rate and backlog window:

```powershell
./scripts/test-windows-pilot-preflight.ps1 -DisposableWindowsHost `
  -CaptureRate 0.02 -OfflineHours 72 -V2RetentionHours 168 -EvidenceDirectory ./artifacts/windows-preflight
```

The example inputs are synthetic. The command runs capture regressions, V2
spool sizing, the native enrollment probe, and installed-service restart and
retention checks. It records the source revision and each stage's result in
`windows-pilot-preflight.json`, and saves a separate spool report. The
installed-service stage leaves its synthetic journal on disk to prove retention.
Use another fresh VM for the signed installer check.

On the Windows x64 signing workstation, use the SDK in `global.json`, the
approved public assignment-authority certificate, authorized WiX 7 build
access and an authorized Windows SDK signing tool. The installer publishes
an inventory with the source revision, SHA-256 and signer status for both the
MSI and Setup EXE. Use the reviewed commit from the pilot image inventory
as the expected source revision for the matching Windows candidate.

```powershell
./scripts/build-windows-installer.ps1 -Version 0.2.0 `
  -AssignmentAuthorityCertificate $AssignmentAuthorityCertificate `
  -SigningCertificateThumbprint $SignerThumbprint -SigningTool $SignTool `
  -RequireTrustedSigning -ExpectedSourceRevision $BaselineRevision
```

Run the installer check on a fresh disposable Windows x64 VM or PC. Keep
upgrade validation separate from any workstation holding live data. Pass the
signed original and a newer signed build to exercise upgrade, repair,
uninstall and reinstall with an exact synthetic retention marker. Keep
each EXE in its release folder with the MSI and manifest. The check compares
both artifacts with the manifest and independently verifies their trusted
signatures before starting either installer. Every Setup launch rechecks the
selected EXE and keeps it open without write or delete sharing for the
duration of the operation.

```powershell
./scripts/test-windows-installer.ps1 -DisposableWindowsHost -Interactive -RequireCandidateManifest `
  -Setup ./artifacts/windows/installer/0.2.0/DeviceConnectSetup.exe `
  -ExpectedVersion 0.2.0 -ExpectedSignerThumbprint $SignerThumbprint `
  -ExpectedSourceRevision $BaselineRevision `
  -UpgradeSetup ./artifacts/windows/installer/0.2.1/DeviceConnectSetup.exe `
  -UpgradeVersion 0.2.1 -UpgradeSourceRevision $UpgradeRevision `
  -EvidenceFile ./windows-installer-evidence.json
```

The optional JSON evidence file records the checked artifact names, sizes,
SHA-256 hashes, signer thumbprints, Windows version, completed stages and
cleanup outcome. For new candidates it also records the source revision
verified against both installed components. It excludes the workstation name, file paths and signing
credentials. A refusal before an installer launches is reported in the
console.

For a pilot that uses a USB serial adapter on Windows, the
[attachment bench check](docs/build-02/OFFLINE_OWNERSHIP_AND_RECOVERY.md#windows-usb-serial-attachment-check)
records Windows enumeration, driver version and COM port before and after
reattachment. Add this report to the actual instrument and HIS qualification.

For site maintenance on an enrolled gateway, use the
[V2 drain observation](docs/build-02/OFFLINE_OWNERSHIP_AND_RECOVERY.md#check-v2-drain-before-windows-maintenance).

On the intended Windows gateway, run the
[V2 spool sizing probe](docs/build-06/EDGE_SPOOL_SIZING.md#measure-the-v2-pilot-journal)
with the site's observed capture rate and approved backlog window.

On the disposable Linux reference stack, the
[direct receiver runbook](docs/build-04/DIRECT_RECEIVING_WORKSPACE.md) describes
`./scripts/test-capture-direct-reference.sh`. It uses real browser Save and
reconciles the signed receipt with the exact capture in both journals.
Qualify the actual pilot instrument, selected HIS, and site separately from
these synthetic checks.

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
