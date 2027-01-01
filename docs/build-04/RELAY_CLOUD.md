# Private relay cloud pull and handoff

Migration 015 adds relay identity, independent certificate grants, an
exclusive route lease, and an immutable handoff receipt. Provision rows
through an authorized administrative identity. The runtime only resolves
provisioned scope and records handoffs. TLS accepts the configured independent
relay client CA. A route is usable only while the route, destination, relay,
certificate and grant are active. The exact certificate fingerprint is
checked again against the database during each request. Each scoped relay route
request supplies exactly one `X-DeviceConnect-Relay-Id` UUID and one
`X-DeviceConnect-Grant-Epoch` canonical positive decimal header. The server
matches them to the lock-protected mTLS grant before processing the operation.
Successful responses echo the authenticated values and the relay checks both
before accepting a feed, representation or receipt. A renewed grant cannot
authorize an older relay process. Tenant and facility come from the database
grant.

Use the separate relay gateway HTTPS endpoint.

- `GET /api/v2/relay/routes/{routeId}/feed?after=0&limit=25` returns a committed
  destination-scoped V2 feed. Cursors are canonical decimal strings, with
  zero as the initial position.
- `GET /api/v2/relay/routes/{routeId}/events/{eventId}/representation` returns
  the exact immutable bytes and applies the same route grant. Validate the
  feed digest. Derive the relative endpoint from the typed event identity
  and configured route. The feed resource path also identifies the canonical
  consumer representation.
- `POST /api/v2/relay/routes/{routeId}/events/{eventId}/handoff` records a
  durable relay commit. Send `schemaVersion`, `handoffId`, `resultId`,
  `revision`, `representationSha256`, and `cursor`. After committing inbox and
  cursor together, retain the request for exact replay. First acceptance is
  HTTP 201 and exact retry is HTTP 200, both with the original timestamp.
  A competing handoff or changed envelope is rejected.

Handoff means the relay accepted responsibility for this event. Local
transport and authenticated receiving application confirmation require
their own evidence. The V2 cloud feed does not dispatch to a private client.
Route reassignment after an accepted handoff keeps the original receipt for
review. It requires reconciliation before an event is handed to a new relay.

## Direct signed events V2

The route audience signature uses HMAC-SHA256 with the key approved for the
specific tenant, facility, route, destination and key ID. In order, sign
`dc-v2`, lowercase tenant UUID, facility UUID, route UUID, destination UUID,
key ID, canonical Unix seconds, event UUID, attempt UUID, and the lowercase
exact-body SHA-256, with LF separators and no trailing LF. The signature
header is `v2=` plus the lowercase hex MAC. Validate the configured scope,
active key and five-minute skew before trusting the envelope. The independent
consumer must still store stable event/revision identity and reject conflicting
replays. Application receipt requires a separate authenticated interface.
V1 retains its original byte format.

## Target-signed application receipts

Migration 017 records an application decision only when the independent target
signs the exact scoped handoff. Trusted provisioning inserts one active target
signing certificate SHA-256 and target ID in `dc.relay_target_signer` for each
route. The relay does not receive the private key. The leaf certificate must
declare end-entity basic constraints and digital-signature key usage. TLS
client, TLS server and any-purpose EKUs are refused. The embedded certificate
must match the exact DER fingerprint in the active grant. A signer that uses
the presented relay mTLS public key is refused even if its certificate differs.
Revocation is checked in PostgreSQL and held stable through commit. No external
PKI or certificate download supplies approval. [SignedCms detached verification](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.signedcms.checksignature?view=windowsdesktop-10.0)

The target signs the exact UTF-8 `RelayTargetReceiptV2` JSON with detached DER
CMS, one embedded signer and SHA-256. It binds tenant, facility, relay, route,
destination, grant epoch, handoff, event, result, revision, representation
digest, attempt, target idempotency key and application receipt ID. The outcome
is `APPLICATION_CONFIRMED` or `APPLICATION_REJECTED`, with a bounded external
reference and millisecond UTC observation time. The signed time must be no
more than two minutes before the cloud handoff or after the cloud receipt
clock. Certificate and signer grant validity still cover the signed time, and
the authenticated relay grant remains current and bound to the original
handoff. Migration 019 enforces the upper clock bound on persisted receipts.
[Receipt, submission and acceptance schemas](../../contracts/jsonschema/relay-target-receipt.v2.schema.json)

The relay posts the original canonical `RelayTargetReceiptSubmissionV2` bytes
as application/json to
`POST /api/v2/relay/routes/{routeId}/events/{eventId}/application-receipt`.
The wrapper has `bodyBase64` and `signatureBase64` properties in that order,
using standard Base64 in a compact JSON object without whitespace or escaped
plus signs. The shared wrapper encoder produces the exact request bytes. The
response returns their SHA-256. The relay retains these bytes
for replay. A first durable commit returns HTTP 201 and
`APPLICATION_RECEIPT_RECORDED` with a cloud acceptance ID, original event and
application receipt IDs, exact evidence hash and UTC recording time. Exact
replay returns HTTP 200 with the same values. A changed receipt for a committed
event returns HTTP 409. Expired or revoked authorization refuses subsequent
submissions and retains receipts already committed.

HTTP 202 from local delivery, HL7 transport ACKs and the relay's own handoff
cannot create this application record. The receiving application must make its
own durable outcome available as signed evidence. A synthetic PostgreSQL smoke
covers the proof, exact handoff join, concurrent replay, conflict and revocation.
It runs with `./tests/RelayApplication.Smoke/test-relay-application.sh` after the
Release build in the Build 04 verification batch.

## Operator reconciliation

Enable the optional `ops/compose.relay-status.yaml` control overlay and
prepare the web console with `--relay-status`. The separate human
`relay:read` grant enables the bounded route event view at
`GET /api/v2/relay/routes/{id}/events`. It reports cloud publication, durable
relay handoff and application observation separately, and identifies a
handoff tied to a previous grant for manual reconciliation.

Retain a consistent encrypted inbox backup and its protected key through any
relay replacement. An old grant's durable handoff remains authoritative until
reconciled against the receiving application. Do not resend on the strength
of a new grant alone. The current reference receiver is configured with one
exact relay grant. Suspend its old local authority and reconcile any prepared
attempt before authorizing a replacement target lane.
