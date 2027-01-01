# Implementation status

This repository is an in-progress implementation of Device Connect V6.1.
All 77 acceptance gates and PV-01 through PV-45 remain in scope. The
[acceptance matrix](docs/ACCEPTANCE.md) is the authoritative gate register.

| Check | Evidence |
|---|---|
| Source specifications | All eight archive entries preserved under `docs/specifications`. The ZIP prompt and separately supplied prompt matched byte for byte. |
| Local toolchain | Official checksum-verified .NET SDK 10.0.405 on macOS 26.2 arm64. |
| Portable V1 smoke test | Passed on macOS 26.2 arm64 (bootstrap commit `9700f84`). |
| Reference parser and package proof | 9 tests passed on macOS arm64, including a separate signed parser process over gRPC UDS. Linux OS containment and end-to-end worker integration remain unverified. |
| PostgreSQL ingress | Mac ARM64 PostgreSQL 18 + real TLS client authentication. Verified atomic raw/receipt/job commit, rollback, duplicate retry, tenant visibility, stale generation, revocation and pooled scope reset. |
| Portable edge | 11 focused tests passed on macOS ARM64. Separate executable proof used a local mTLS fixture, process kill before ACK consumption and lost upload response to verify stable replay and receipt reconciliation. |
| Native Windows, Linux Compose, WPF, and installer | Awaiting implementation and target execution. |
| Hosted CI and remote delivery | GitHub verified `main` points to bootstrap commit `9700f84c1331428fc2e42e5a825ea59e6a5ef063`. Bootstrap and the first parser checkpoint passed hosted checks before phase batching was enabled. Further comprehensive suites run together at build checkpoints. |
