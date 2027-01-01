# Build 05 evidence

| Environment and source | Executed evidence |
|---|---|
| macOS 26.2 ARM64, `080a0b5` | Ten manual Studio and bounded suggestion checks passed. The provider fixture received synthetic feature descriptors only. No external provider was invoked. |
| Same local phase | Four digital-twin checks passed through real loopback framing and the encrypted journal. The fixture verifies split and coalesced frames, lost ACK after commit, reopen and exact replay, partial timeout and disconnect, and explicit identity conflict. |
| macOS ARM64 and PostgreSQL 18, `080a0b5` | Scoped draft, exact fixture review, independent signed publication, protected handoff and replay passed. |

Reproduce with the [Build 05 phase batch](../scripts/test-build-05.sh).
These results cover the manual core, fault replay and database transaction.
Live browser and Windows authoring, actual deployment on an enrolled host,
and authorized external provider evidence remain separate.
