# Private relay cloud pull and handoff

Migration 015 adds relay identity, independent certificate grants, an
exclusive route lease, and an immutable handoff receipt. Provision rows
through an authorized administrative identity. The runtime only resolves
provisioned scope and records handoffs. TLS accepts the configured independent
relay client CA. A route is usable only while the route, destination, relay,
certificate and grant are active. The exact certificate fingerprint is
checked again against the database during each request. No procedure accepts
a tenant or facility chosen by the caller.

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
