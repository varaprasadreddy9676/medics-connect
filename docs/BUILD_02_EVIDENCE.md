# Build 02 evidence

| Environment and source | Executed evidence |
|---|---|
| macOS 26.2 ARM64, `0cabbb5` | The phase batch passed 41 automated cases for signed ownership, capture transport, parser packaging, artifacts, and technical policy. A separate run of the 13 ready-file tests passed. |
| macOS ARM64 and PostgreSQL 18, `0cabbb5` | The historical recovery HTTPS smoke covered distinct approvals, immutable historical receipt reconciliation, quarantined import, conflict rollback and revocation. |
| macOS ARM64 and PostgreSQL 18, `0cabbb5` | Artifact metadata and stage cleanup passed with an isolated deterministic object fixture. The older database snapshot test preserved the object while its receipt was unresolved. The hosted run below provides separate live object and scanner evidence. |
| macOS ARM64 and PostgreSQL 18, `345e465` | The targeted enrollment rerun passed scoped grants, nonce-bound CSR, malformed input refusal, atomic concurrent exact replay, rotation, revocation and storage permissions. |
| macOS ARM64 and PostgreSQL 18, `345e465` | The targeted capture-worker rerun passed raw and receipt commits, independent gRPC parser, fenced leases, exact technical decisions, canonical result digest and destination cursor isolation, and preserved source holds. The test fixture now uses the required on-demand message ID. |
| GitHub Ubuntu 24.04 x64, `4217690` | Real Keycloak authorization and mTLS gateway scope, signed freshness and on-demand command, one original TCP capture and durable device ACK, exact receipt replay, and independently signed gRPC parser `DONE / AWAITING_POLICY`. [Hosted capture job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53121309599/job/164496980737) |
| GitHub Ubuntu 24.04 x64, `43f528d` | Real pinned RustFS 1.0.7 HTTPS, local KMS, SSE-S3 and exact version readback. Artifact multipart replay, fault recovery, quotas, scoped download, ClamAV 1.5.4 clean and unsafe decisions, cleanup and older-snapshot retention passed. [Object and scanner job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53122348917/job/164500271319) |
| GitHub Windows Server 2025 x64, `fc6cbd7` | Real WPF verified authorized service status, accessible Cancel with the service still running, and an explicit confirmed Stop observed through SCM. The same run timed out at the native package chooser, before package validation and staging. [Graphical first-run job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125171379/job/164509085038) |
| GitHub Windows Server 2025 x64, `264d7ff` | Native WPF verified signed package selection through the Windows chooser, refusal without a usable client key, preview, stage/discard/restage, and apply after restarting the development service. The desktop observed the exact effective package fingerprint. [Native first-run job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125611757/job/164510471237) |
| macOS ARM64 | All eleven reference transport cases passed, including real TCP HL7 MLLP 2.5.1 and ASTM fragmentation and coalescing, exact bytes flushed before positive ACK, and rejected ASTM checksum evidence with NAK. These cases used a committed fixture file sink. |
| GitHub Windows Server 2025 x64 | The transport tests passed against real Windows loopback TCP sockets. Five native WPF screenshots separately captured status, Stop confirmation, key refusal, preview and the exact effective binding. [Windows transport job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53126495104/job/164513169269) · [WPF screenshot job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53126238528/job/164512398084) |
| GitHub Windows Server 2025 x64, `e517550` | Independent visual review identified unclear certificate recovery and staging state. The targeted native rerun passed the revised recovery and staging UIA checks and uploaded refreshed evidence. [Reviewed first-run rerun](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53126879374/job/164514398046) |

Reproduce local cases with the [Build 02 batch](../scripts/test-build-02.sh).
A selection runs one failing smoke after a fix. The separate
[hosted HTTPS probe](../tests/CaptureReference.Smoke/README.md) exercises
Keycloak, mutual TLS, the reference TCP simulator and the isolated parser
runtime. The signed installer lifecycle, commercial Windows client baseline
and physical device qualification require separate evidence.
