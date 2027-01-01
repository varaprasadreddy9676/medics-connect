# Implementation status

This repository is an in-progress implementation of Device Connect V6.1.
All 77 acceptance gates and PV-01 through PV-45 remain in scope. The
[acceptance matrix](docs/ACCEPTANCE.md) is the authoritative gate register.

| Check | Evidence |
|---|---|
| Source specifications | All eight archive entries preserved under `docs/specifications`. The ZIP prompt and separately supplied prompt matched byte for byte. |
| Local toolchain | Official checksum-verified .NET SDK 10.0.405 on macOS 26.2 arm64. |
| Portable V1 smoke test | Passed on macOS 26.2 arm64 (bootstrap commit `9700f84`). |
| Reference parser and package proof | 10 tests passed with separate 1.0.0 and 1.0.1 parser builds on macOS arm64, including a separate signed parser process over gRPC UDS. The PostgreSQL worker smoke verified fenced leases and exact-lock parser integration. The Linux reference job verified live parser confinement. |
| PostgreSQL ingress | Mac ARM64 PostgreSQL 18 + real TLS client authentication. Verified atomic raw/receipt/job commit, rollback, duplicate retry, tenant visibility, stale generation, revocation and pooled scope reset. |
| Portable edge | 11 focused tests passed on macOS ARM64. Separate executable proof used a local mTLS fixture, process kill before ACK consumption and lost upload response to verify stable replay and receipt reconciliation. |
| Native Windows and WPF | Baseline Windows x64 service and WPF binaries cross-published from macOS. Native Windows SCM, DPAPI, local pipe authorization and restart/uninstall retention passed on Windows Server 2025. Hosted WPF exercised authorized service status, accessible maintenance, native signed-package selection, rejection without a usable key, staged configuration, and exact effective package verification after service restart. Signed installer and physical COM hardware remain separate gates. |
| WiX graphical setup | MSI and Burn source and locked dependencies are present. WiX returned `WIX7015` because the WiX 7 license terms have not been accepted for this build. |
| Linux reference stack | Compose, Keycloak, migrations, signed package and synthetic demo are wired. The complete synthetic Linux flow passed with real mTLS, Keycloak and application acknowledgement. See the linked phase evidence for the remaining gates. |
| Hosted CI and remote delivery | GitHub verified `main` points to bootstrap commit `9700f84c1331428fc2e42e5a825ea59e6a5ef063`. Bootstrap and the first parser checkpoint passed hosted checks before phase batching was enabled. Further comprehensive suites run together at build checkpoints. |

Build 02 source includes V2 acquisition, recovery, enrollment and native
ownership checks. The local batch with targeted reruns and the hosted HTTPS/mTLS capture probe passed. The operations console passed real
Keycloak browser verification on desktop and mobile. The private relay passed
its isolated receiving application browser proof and the restore drill for an
older transport-accepted relay inbox.

See [Build 01 evidence](docs/BUILD_01_EVIDENCE.md) for pinned test runs and their verified scope.

See [Build 02 evidence](docs/BUILD_02_EVIDENCE.md) for the executed local checks and target gaps.

See [browser evidence](docs/BUILD_03_EVIDENCE.md) and [private relay evidence](docs/BUILD_04_EVIDENCE.md) for their tested scope.

See [Studio evidence](docs/BUILD_05_EVIDENCE.md) for the protected manual
workflow. The [history and restore evidence](docs/build-06/HISTORY.md) and
[ingress scale evidence](docs/build-06/INGRESS_SCALE.md) record the hosted
synthetic subsets and the remaining full-scale requirements.
