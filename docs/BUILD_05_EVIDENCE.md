# Build 05 evidence

| Environment and source | Executed evidence |
|---|---|
| macOS 26.2 ARM64, `080a0b5` | Ten manual Studio and bounded suggestion checks passed. The provider fixture received synthetic feature descriptors only. No external provider was invoked. |
| Same local phase | Four digital-twin checks passed through real loopback framing and the encrypted journal. The fixture verifies split and coalesced frames, lost ACK after commit, reopen and exact replay, partial timeout and disconnect, and explicit identity conflict. |
| macOS ARM64 and PostgreSQL 18, `080a0b5` | Scoped draft, exact fixture review, independent signed publication, protected handoff and replay passed. |
| macOS ARM64 and PostgreSQL 18, `ff66e87` | Eleven Studio tests and the targeted registry smoke passed. The rerun verified exact host-approved fixture evidence, rejection of forged and unauthorized frames, same-tenant cross-facility denial, and database enforcement of independent handoff actors. |
| GitHub Ubuntu 24.04 x64 and Chromium, `c955111` | Five independent Keycloak PKCE users exercised exact synthetic fixture preview, draft, visible mismatch and rejection, independent approval and signed publication, and a fourth authorized synthetic handoff. Chromium verified both detached signatures with the pinned signer. The outside tenant saw an empty registry and received a scoped HTTP 404. [Studio browser job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125692095/job/164510725864) |
| GitHub Ubuntu 24.04 x64 and Chromium, `064811f` | The signed publication download matched the publication response in full, and the displayed handoff ID and UTC expiry matched the authorized handoff. [Studio download job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53126499543/job/164513182028) |

Reproduce with the [Build 05 phase batch](../scripts/test-build-05.sh).
These results cover the manual core, fault replay and database transaction.
Native Windows authoring, actual deployment on an enrolled host, and
authorized external provider evidence remain separate.
