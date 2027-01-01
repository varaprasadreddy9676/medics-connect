# Build 02 technical policy and eligibility

B02-06 applies a site-approved immutable policy version to preserved evidence.
A policy identifies its tenant, facility, device, exact profile lock, mapping
version, destination and approval window. It is selected by the authorized
server. A reference app or a parser cannot select policy by supplying a mode.

| Mode | Required behavior with verified source evidence |
|---|---|
| Manual | An authorized technical verifier confirms the exact evidence revision and context revision. A missing, stale or rejected decision holds the record. |
| Verified context pass-through | An active approved policy can make an exact verified acquisition technically eligible when source status and quality meet its rules. |
| Exception review | Clean evidence follows the scoped approved policy. A reviewable quality exception needs a human decision against the exact revisions. Identity, provenance and blocking validity failures remain held. |
| Artifact only | A complete, clean and approved artifact can be eligible for a scoped artifact-reference destination after exact context verification. Unassociated artifacts remain held for evidence review. |

The evaluator compares the original issuance UUID, context ID and context revision
with authenticated current context in the same scope. It also verifies that the
original acquisition was authorized, an exact package/mapping contributed the
candidate and the approved route matches. The original acquisition and current
context are distinct immutable inputs. The operator sees the reason if they differ.

The evaluator refuses a patient-route event for test or quality-control signals,
unknown or preliminary status, correction/retraction without the applicable
later revision contract, stale context, unavailable evidence, missing policy,
blocked quality or scope mismatch. The result is a technical state and safe code.
The worker can retain any held input and review evidence. It creates neither a
chart operation nor a clinical conclusion.

The reference SHALL persist the evidence digest, policy ID and version and
evaluator identity with any eventual eligible revision. A scoped transaction owns
the revision and outbox. The pure evaluator grants no delivery independently.

The optional capture Control API uses the following human review operations.
All are scoped by authenticated facility membership. Both POST operations require
an idempotency key.

| Operation | Required scope | Request |
|---|---|---|
| `GET /api/v2/capture-review-items/{rawId}` | `technical:review` | Current parser disposition, original provenance and latest technical outcome |
| `POST /api/v2/capture-review-items/{rawId}/evaluate` | `technical:review` | `{}` |
| `POST /api/v2/capture-review-items/{rawId}/decision` | `technical:approve` | `evaluationId`, `approve` and a safe `reasonCode` |

Trusted provisioning supplies the approved V2 policy version. The server selects
the single currently active version for the exact device, profile lock, mapping,
issuer and enabled destination. Zero matches or overlapping matches hold the
evidence. A policy version can be revoked and a replacement gets its own version.
The evaluator serializes with capture ingress on the assignment lane and checks
for conflicting source bytes and completed on-demand commands. A reviewer
decision binds to one evaluation and a fresh check of original issuance,
candidate and policy. Technical outcomes are append-only and their terminal
decision is independent of any downstream release.
