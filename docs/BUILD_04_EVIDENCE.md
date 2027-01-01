# Build 04 evidence

| Environment and source | Executed evidence |
|---|---|
| macOS 26.2 ARM64, `43f528d` | Route-bound webhook golden vector and negative cases, four encrypted relay inbox cases, three outbound relay runner cases, and 11 of 13 FHIR/HL7 cases passed in one local phase batch. |
| macOS ARM64 and PostgreSQL 18, `97733f0` | Targeted relay application rerun passed after correcting the migration's exact destination and grant foreign keys. It verified a durable handoff, independent target signature, concurrent exact receipt replay, conflict and revoked signer denial. |
| macOS ARM64 with `Asia/Kolkata` host timezone, `c8bb34c` | The two affected FHIR/HL7 cases passed after preserving literal-Z UTC in HL7 validation and formatting. The FHIR R4 and HL7 v2.5.1 fixtures use Firely and nHapi for the supported synthetic export shapes. |
| GitHub Ubuntu 24.04 x64, `53e2071` | The private reference receiver passed real mTLS transport, disjoint Docker network and socket isolation, a separate operator-authenticated durable Save, receiver and relay restart, and exact signed application receipt with one delivery. [Private receiver job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53122736730/job/164501468864) |
| GitHub Ubuntu 24.04 x64, `ed3245f` | Desktop and mobile Chromium verified the private receiving workspace and same-origin operator Save. The job also checked isolation, state recovery after restart, and one signed cloud application receipt. [Private receiving browser job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53123620668/job/164504251662) |
| GitHub Ubuntu 24.04 x64, `e4d88bd` | Restored a relay inbox from after transport acceptance and before operator Save. The isolated receiver retained one application record. Reconciliation reused the exact attempt and signed receipt, and both cloud rows were unchanged. [Relay restore job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125074454/job/164508779890) |
| macOS ARM64, `e51f394` | Eight focused relay-runner cases passed, including no new send or handoff from recovery mode. |
| GitHub Ubuntu 24.04 x64, `e51f394` | The restored relay passed the one-shot reconciliation command. The receiving application and both cloud rows retained their original identity and exact evidence. [Recovery-only job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125466970/job/164510002956) |
| macOS ARM64, initial workspace implementation | All 15 direct delivery and signature tests passed before the additional expiry case. The three affected workspace tests then passed, including refusal of an expired new workspace and exact receipt draining after restart of a previously bound journal. |
| GitHub Ubuntu 24.04 x64, `8f05588` | The direct browser received the exact scoped result from a real signed webhook. No application record existed after transport. The separately authenticated operator saved it, and the exact OAuth-authenticated receipt matched the one local application record and one cloud outcome. [Direct browser job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53126739490/job/164513943103) |
| macOS ARM64 and disposable PostgreSQL, `2056659` | The opt-in correction intake passed against actual held parser evidence and a seeded previously verified receipt boundary. Missing scope, issuer grant and application proof were refused, as were a foreign facility and mismatched evidence. Exact replay returned the same ID. One assertion and one audit were stored while the result stayed held. The fixture calls the scoped Control store directly. |
| macOS ARM64, `9751bab` | PostgreSQL scoped status and cancellation passed with a seeded command, real gateway store, competing acceptance, wrong owner, stale version, exact replay and cancellation blocked past the deadline even when waiting on a row lock. The original parser and correction intake phase still passed. |
| GitHub Ubuntu 24.04 x64, `258ed4f` | Real Chromium completed Keycloak PKCE sign-in and refused a mismatched synthetic issuance. The fixture dropped a committed response. After switching workspace views, the browser used the same request and idempotency key and received the original command. It cancelled before gateway acceptance, then issued a second command. The actual simulator and mTLS edge path durably recorded the original capture and the same browser showed the final status for that command. [Reference HIS capture job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53130639011/job/164526147404) |
| macOS ARM64 and PostgreSQL 18, `c15c385` | The originating operator could read the exact completed command's eligible result after publication. The local phase checked the original decimal lexemes and absent units, verified the revision ID and representation digest, and refused the same command before approval, from another actor and facility, and after issuance supersession. A deliberately reassociated observation with a valid checksum was refused when it differed from the immutable candidate. |
| GitHub Ubuntu 24.04 x64, `c15c385` | The actual synthetic capture completed in Chromium. The command returned 404 for result retrieval before technical approval. A scoped reviewer approved the exact immutable raw evidence, and the browser displayed the revision, digest, original observation strings, laterality and unit information matched independently against stored canonical bytes. A different cancelled command could not retrieve it. [Eligible result browser job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53131506429/job/164528853509) |
| GitHub Ubuntu 24.04 x64, `544d1bd` | With one live capture database, Chromium requested an acquisition and showed its exact result after technical approval. The private relay fetched its existing immutable event. Another authenticated browser saved it into the separate receiver journal. The cloud and receiver stayed on disjoint networks. After restarting the receiver and relay, the independently signed application receipt matched the original event, result, revision and representation digest. The fixture verified one transport and one receiving record. [Same-capture private Save job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53132328722/job/164531447029) |
| GitHub Ubuntu 24.04 x64, `912dc00` | The real receiver committed the browser Save and returned HTTP 303. The fault probe dropped that response, reopened the workspace in the same authenticated session, and replayed the same form. The application displayed the same receipt before and after replay. After receiver and relay restart, cloud reconciliation matched one durable application record and one independently signed receipt to the same original live capture. [Lost Save response job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53133336400/job/164534555876) |

Reproduce with the [Build 04 phase batch](../scripts/test-build-04.sh). The
[private reference receiver probe](../docs/build-04/RELAY_PRIVATE_REFERENCE.md)
uses independent container networks and operator-authorized durable Save.
Correction/retraction, production partner endpoints and physical deployment
require their own verification.

## Synthetic correction intake

Apply migration 022 through `./scripts/migrate.sh --build-04-correction-intake`
on the disposable reference stack and set both `DC_ENABLE_CAPTURE_V2=true`
and `DC_ENABLE_CAPTURE_CORRECTION_ASSERTIONS_V2=true` for the Control API.
The caller needs `capture:assert-correction` in its token and facility
grant and an active grant for the context issuer. The
[issuance OpenAPI](../contracts/openapi/device-connect-issuance-v2.json)
describes the request and safe response. The source attests to the
correction with its own evidence digest. The service independently matches
the held parser attempt, active issuance and subject, original result
revision, and archived application-confirmed relay evidence. The assertion leaves the
correction held.

The opt-in private path applies migrations 028 and 029 through
`./scripts/migrate.sh --build-04-correction-publication`. With assertion
intake enabled, set `DC_ENABLE_CAPTURE_CORRECTION_PUBLICATION_V2=1`. A
facility-scoped human reviewer with `technical:approve` can approve the
exact assertion digest under an active MANUAL policy. Publication retains
revision 1 and appends revision 2. The relay waits for the exact signed
predecessor receipt and its durable cloud acknowledgement. The reference
receiver requires its retained original proof before committing the
corrected revision.

The optional smoke uses the original parser fixture to publish revision 1.
It reads that event from the scoped Relay store, records a real handoff,
and produces a detached signed receipt by committing the exact bytes in
the reference receiver's separate SQLite journal. The cloud Relay store
verifies and archives that receipt. Its exact identifiers and evidence
digest form the predecessor binding in the source assertion. The same
journey then approves, fetches and Saves revision 2, and verifies that cloud
storage contains one authenticated application outcome per revision.

The smoke calls the real stores in one process with independent scoped
database roles and generated signing identities. The relay ordering and
receiver restart regressions run separately. The combined store fixture
has not been executed. The browser and mTLS correction journey and site
verification still need separate evidence. Run the
configured checks with the `build-04-capture-correction` workflow selection.
Automated retraction remains open.

```sh
DC_TEST_CAPTURE_CORRECTION_PUBLICATION=1 ./scripts/test-build-02.sh capture-worker
```

After building the Capture Worker smoke application and parser plugin
in Release mode, run the opt-in phase using
`DC_TEST_CAPTURE_CORRECTION_ASSERTIONS=1 bash tests/CaptureWorker.Smoke/test-capture-parser.sh`.
