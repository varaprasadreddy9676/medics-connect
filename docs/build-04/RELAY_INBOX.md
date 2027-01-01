# Relay inbox persistence

The relay journal belongs to one exact tenant, facility, relay, route,
destination and approved binding version. The authenticated host supplies that
binding and a protected 256-bit storage key. Use a private local storage
directory. Connect only to the approved HTTPS cloud host with the independently
enrolled relay certificate. Recheck the route grant at the cloud on each
operation. No durable relay state grants permission to open a new connection.

The cloud feed at `GET /api/v2/relay/routes/{routeId}/feed` returns the canonical
V2 destination feed. The relay follows its own route's exact
`/events/{eventId}/representation` endpoint to obtain bytes for each item. An
event's public result path serves as a contract field and does not select an
HTTP host or authorize a general fetch. Pass the original UTF-8 feed JSON and
each exact representation to `RelayInbox.CommitFeed`. The method compares the
representation SHA-256 and checks schema, event and result identity, eligible
decision and route/destination scope.

The initial cursor is `0`. Each returned cursor is the preceding cursor plus
one. The page watermark equals the last item, or the requested cursor for an
empty page. SQLite WAL with full synchronization records exact original event
objects, sealed representations, stable handoff IDs and the contiguous head
in a single transaction. Replaying an overlapping page compares exact stored
bytes and does not move the head backward. A gap, altered identity or local
quota refusal records no part of the incoming page. The host retries or
reconciles through the authorized feed. It does not fabricate a later head.
The current canonical V2 publication contract supports initial eligible
revisions. Correction and retraction require approved additional event
contracts before they can enter this journal.

A new durable inbox row is `InboxDurable` and is visible through
`ReadPendingHandoffs`. The host posts its stable `ToRequest()` body to
`POST /api/v2/relay/routes/{routeId}/events/{eventId}/handoff` and calls
`ConfirmCloudHandoff` only with the authenticated exact response. This moves the
event to `Ready` for local delivery. A retry after lost cloud response uses
the original handoff ID, result revision, cursor and representation digest.
The cloud must return the original acknowledgement on exact replay.

`ClaimNext` claims at most one due event for a bounded lease. The host may
release a provably unsent claim before `PrepareSend` with bounded retry. It
must recheck the route authorization and selected local target before calling
`PrepareSend` immediately before potentially sending bytes. The persisted
send intent allows only one permit for a claim. The target receives the stable
route/event idempotency key. A crashed or expired intent is `Uncertain`.
Reopening never automatically reissues it. The host uses an authorized target
status operation to reconcile `ReadReconciliationWork`. Uncertain work does
not prevent an independent result on the route from being claimed.

`RecordTransportAccepted` records transport acceptance separately. Only
`RecordApplicationEvidence` can store an application outcome. The host must
supply an independent target verifier to the journal. It verifies the exact
received evidence against the approved target and returns its typed original
outcome. The journal checks the exact binding, event, result/revision, attempt,
idempotency key, representation digest and receipt identity. No local send
result creates an application receipt. `ReadPendingApplicationNotices` and
`ConfirmCloudApplicationNotice` retain the exact authenticated observation
until the cloud accepts that observation. No pending evidence is automatically
removed.

The core has no listener, network proxy, credential store or destination
endpoint selection. The host owns runtime authentication and the actual local
application adapter. `tests/Relay.Tests` exercises encrypted SQLite page
persistence, exact replay and version/scope/quota conflicts, send fencing,
expiry and restart, and application evidence through a synthetic target
verifier. Physical deployment, outbound TLS, target-specific application
behavior and independent direct/relay end-to-end behavior need the integration
phase evidence.

A cloud authorization check or expired pre-send claim does not consume a
target attempt. The transaction that records permission to start target
I/O increments the attempt counter. An accepted transport without a signed
application receipt advances to explicit reconciliation after the
reference 15-minute wait. The original fence is retained and the host can
still accept exact independently signed evidence. The relay reports
pending and reconciliation states independently of available storage.
