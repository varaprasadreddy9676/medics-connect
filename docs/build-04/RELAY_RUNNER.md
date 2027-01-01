# Linux outbound reference relay

The Linux relay dials one approved cloud origin and one approved private HTTPS
target. It opens no listener. The reference target must be synthetic and must
not be reachable from the cloud listener. Attach the relay and cloud relay API
to the uplink network. Attach only the relay and the receiving target to the
private target network, with the target IP fixed by deployment. The runner
overlay `ops/compose.relay-runner.yaml` uses the external networks
`device-connect-reference-relay-uplink` and
`device-connect-reference-relay-target`. Provision them within the isolated
reference environment. The target network should be internal and the receiver
should have no published port.

Start the service with
`DeviceConnect.Relay --reference /absolute/protected/configuration`. The
config directory and separate state directory must already exist, use mode
0700 and resolve without symbolic links. Provision the files at mode 0600
or 0400 under the dedicated OS service identity. The Compose paths map
`.dev/relay/configuration` to `/configuration` and `.dev/relay/state` to `/data`.
Keep the writable directory on durable local storage. Store and restore its
protected encryption key with the same authorized relay binding. Never open a
different binding on the same journal.

The protected directory contains:

| File | Purpose |
| --- | --- |
| `relay.json` | Exact synthetic scope, TLS identities and endpoint selection |
| `inbox.key` | Exactly 32 random bytes provided by the local secret store |
| `cloud-ca.cer` | Private trust root for the dedicated cloud relay listener |
| `cloud-client.pfx` and `cloud-client.password` | Enrolled relay client identity and its bounded password |
| `target-ca.cer` | Separate private trust root for the synthetic receiving site |
| `target-client.pfx` and `target-client.password` | Independent client key enrolled with the receiving site |

`relay.json` fields are `schemaVersion` (`2.0`), `syntheticOnly` (true),
`binding` (`tenantId`, `facilityId`, `relayId`, `routeId`, `destinationId`,
`version`), `cloudOrigin`, `cloudCertificateSha256`, `targetEndpoint`,
`targetAddress`, `targetServerSha256`, `targetCertificateSha256`,
`grantExpiresAtUtc`, `stateDirectory`, and optional
`targetReceiptSignerSha256`. Use the exact current enrolled grant epoch for
`version`. Hash values refer to SHA-256 of the certificate DER. The cloud
origin is an HTTPS origin with no path other than `/`.
The target endpoint path is exactly `/api/v2/reference-relay/transport`. Supply
its approved fixed loopback or private IPv4 address through `targetAddress`.
The connection uses that IP with hostname verification, the separate root
and the configured server leaf. HTTP redirects, proxies, arbitrary target
paths and event-controlled origins are refused. Provision distinct client keys
and trust roots for the cloud and target.

The relay pulls the exact route feed and event representation, commits both to
its encrypted inbox, and posts the durable handoff. It validates the current
cloud event scope again immediately before requesting a single local send
intent. It posts the exact immutable representation bytes and the bound
tenant, site, relay, route, destination, epoch, handoff, result/revision, event,
attempt, representation digest and stable idempotency key. The receiver can
stage those bytes with a bounded HTTP 202 JSON acknowledgement containing
`schemaVersion: "2.0"`, `state: "TRANSPORT_ACCEPTED"`, `routeId`,
`handoffId`, `eventId`, `attemptId`, and `representationSha256`. The relay
keeps an absent or mismatched acknowledgement uncertain without resending.

Set `targetReceiptSignerSha256` only for a receiver whose independently
provisioned application signer can assert durable application outcomes. The
relay reads the approved fixed target origin at
`GET /api/v2/reference-relay/receipts/{eventId}`, using the same pinned TLS.
The target returns the canonical signed receipt wrapper only after it has
durably committed or rejected that exact attempt. The receipt itself is
verified against the independent application certificate and scoped to the
persisted handoff and exact representation. The relay submits the unchanged
wrapper to the cloud's versioned application receipt endpoint. Without an
approved signer or receipt, it retains the transport state for reconciliation.

The relay logs fixed operational codes without publishing identifiers,
private addresses, receipt bodies, result bytes, secrets or credentials.
Its local journal retains the original representation, handoff and signed
evidence for authorized recovery. Loss of a send response or a process crash
after send intent is resolved through the target's signed receipt contract.
Preserve the original binding and event ID during reconciliation. Direct
cloud delivery may use a different route and destination. It must not be
configured as a second sender for this route.

The conformance project covers cloud refusal before a durable handoff,
uncertain delivery without resend, exact signed target evidence, and real
loopback TLS client authentication with leaf pin and redirect refusal.
Real receiver deployment and network separation remain Build 04 integration
checks.
