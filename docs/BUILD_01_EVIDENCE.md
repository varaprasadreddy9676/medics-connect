# Build 01 evidence

| Environment and source | Executed evidence |
|---|---|
| GitHub Ubuntu 24.04 x64, `1ebf6b8` | Fresh Compose stack with PostgreSQL 18 and Keycloak 26.8.4. The synthetic TCP frame passed through encrypted edge storage, mTLS, the signed parser, real browser-authorized technical approval, a signed webhook and the receiver's durable application receipt. [Linux job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53116609453/job/164482218936) |
| Same Linux job | Tenant B could not read A's evidence over gateway mTLS or operator OIDC. After the receiver committed locally, receipt traffic was delayed. The proxy dropped the successful 201 response and the exact retry returned 200. |
| GitHub Ubuntu 24.04 x64, `1ebf6b8` | Portable edge tests passed, covering split/coalesced TCP frames, durable ACK, encrypted SQLite, storage refusal and replay. [Edge job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53116609453/job/164482218648) |
| macOS 26.2 ARM64 and PostgreSQL 18, `3f7cc22` | 34 automated tests passed, including separately published parser 1.0.0 and 1.0.1. V1 contract, authenticated ingress, exact context and approval, and dispatcher smokes passed. |
| macOS ARM64, source snapshot `076c593` | The catalog moved to the patched transitive dependency. Locked restore with full transitive auditing succeeded, and NuGet reported zero known advisories across 67 projects. CycloneDX produced 111 components. The web and browser npm production-dependency scans on `ed3245f` each reported zero known advisories. [Microsoft advisory](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) |
| GitHub Ubuntu 24.04 x64, `a5f82ef` | The pinned audit passed against the locked solution and npm production dependencies. GitHub retains the three CycloneDX source inventories, three advisory reports and source commit and tool versions. [Audit run](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53124789976) |
| macOS 26.2 ARM64 and PostgreSQL 18, `3a0ce61` test harness | The worker smoke passed with the explicitly pinned parser 1.0.0, including lease expiry and fencing, parser lock, MID collision holds, and retry recovery. |
| GitHub Ubuntu, Windows and macOS, `122fa97` | Portable V1 contracts passed on all three platforms. [Hosted checks](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53116232242) |
| GitHub Windows Server 2025 x64, `eac4dab` | Native service installation, signed configuration, offline ACK, journal retention across restart/uninstall, scoped local gRPC, denied restricted SCM access, and DPAPI passed. The COM adapter compiled with the service. Hardware COM and interactive Windows remain unverified. [Native job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53117671551/job/164485556078) |
| GitHub Ubuntu 24.04 x64, `f53507e` | Repeated the complete reference flow. A live Docker inspect verified dedicated parser identity, no network, dropped capabilities, a read-only root and approved mounts. An independent PostgreSQL restore matched rows, roles, grants, migration ledger and RLS behavior. [Isolation and restore job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53118267091/job/164487422626) |
| GitHub Ubuntu 24.04 x64, `9e4a352` | 32 mTLS writes, 32 exact retries and 32 receipt lookups completed in 1.83 seconds. Median operation latency was 7 ms and maximum was 42 ms. The probe honored one Retry-After response. [Targeted load job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53119262142/job/164490573523) |
| macOS ARM64, source snapshot `3f7cc22` | CycloneDX .NET 6.3.2 generated a source SBOM with 50 components. The .NET dependency audit reported zero advisories across 27 projects in this snapshot. |

Reproduce with the [local phase batch](../scripts/test-build-01.sh) and
[phase workflow](../.github/workflows/verify.yml). The real delayed and lost
receipt scenario uses the [fault overlay](../ops/compose.faults.yaml) against
synthetic identities and fixtures.
