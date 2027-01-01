# Build 02 operational edge and verified connectivity

The fixed acceptance gates are [B02-01 through B02-13](../specifications/PRODUCT_ROADMAP.md).
Each added wire surface keeps its own version and conformance vectors. The
original V1 synthetic ingestion and approval path remains supported.

| Gates | Engineering work and required evidence |
|---|---|
| B02-01, B02-09, B02-10 | Native service lifecycle, signed setup and graphical first run on Windows. Verify local IPC and OS authority while the service is up, stopped or recovering. |
| B02-02, B02-12 | Bounded serial, TCP, folder and file sessions. Exercise byte framing, complete-file eligibility and peripheral replug and replacement. |
| B02-03 | Resumable staged artifacts with exact bytes, quotas, manifest verification, content policy, shared lane ordering and durable receipts. |
| B02-04, B02-06 | Immutable issuance and acquisition provenance. Verify source versions, reused identifiers, expired sessions, ambiguity holds and approved eligibility policies. |
| B02-05, B02-07, B02-11 | Exclusive physical ownership, generation and signed validity, encrypted offline evidence, receipt reconciliation, gateway replacement and authorized historical recovery. |
| B02-08 | Versioned enrollment, config, status, capture, upload and canonical representation endpoints. Retest V1 compatibility. |
| B02-13 | Observable bounded recovery with real failure injection and explicit retry limits. |

## V2 issuance and context revisions

An authenticated context writer must have a provisioned context:write grant
for the facility and exact issuer namespace. Server membership determines tenant.

POST /api/v2/contexts creates an immutable issuance under the qualified key
tenant, facility, issuer, identifier type, external identifier and issuance UUID.
A database constraint allows one active issuance for each qualified external
identifier. An issuer can reissue an external identifier with a fresh UUID
after an authorized terminal revision of the prior issuance. An acquisition
must identify its original issuance explicitly.

POST /api/v2/contexts/{contextId}/versions appends a revision with the expected
current revision, a monotonically increasing source version and a source evidence
digest. It can move an active issuance to CANCELLED, EXPIRED or SUPERSEDED.
Those states are terminal. Writes and reissues use one qualified-identifier fence.

The response includes an opaque random correlation token. A later acquisition
cites the original issuance UUID, the correlation token digest, exact context
revision, assignment generation and device session. The correlation token
identifies a context within an authenticated operation. The eligibility
transaction compares the immutable acquisition snapshot with the current
authoritative revision. The review service keeps both for any identity hold.

Writes require a scoped Idempotency-Key. Persist the first definitive outcome
and canonical request digest atomically. Altered replay returns 409. Invalid
structure returns 400, missing scope returns 403, an unavailable scoped
resource returns 404, and storage failure returns 503 for a safe retry.

Test distinct facilities and issuers, issuer denial, source version errors,
cancellation/reissue, exact replay, altered replay and terminal-state refusal.
Subsequent acquisition and policy checks verify binding at the original
intake and eligibility boundaries.

Apply the issuance migration in a disposable reference deployment with
`./scripts/migrate.sh --build-02`. After migration, the optional Compose
overlay `ops/compose.build-02.yaml` enables the V2 issuance routes. Grant
the exact issuer namespace to the authorized context client through the
migration/provisioning identity. Existing Build 01 fixtures use their V1
contexts and keep the V2 endpoints gated off.
