# Build 02 authenticated reference capture

A capture command requests one bounded synthetic acquisition for an exact
issuance revision. It carries a gateway, device, active assignment generation,
exact profile lock, device session UUID, issued time and deadline. Its permitted
capability is REFERENCE_ACQUIRE on the reference transport. An approved profile
and site grant must both support it.

POST /api/v2/capture-commands uses a verified operator scope, scoped
Idempotency-Key and exact issuance identity. The server persists a stable
command once and signs its exact versioned payload with its configured
capture signer. Creation means REQUESTED. The workstation accepts only bytes
that match the authoritative signature, its assigned site and gateway, its
signed configuration and current exclusive device session. Date validity and
online authority must survive host clock rollback and restart.

The gateway's observable states are REQUESTED, ACCEPTED, ARMED, EXECUTING,
COMPLETED, EXPIRED, FAILED, UNCERTAIN and CANCELLED. State transitions require
an expected command version and record an immutable time, actor and evidence.
First execution is persisted before a device request. If the application
cannot reconcile a previous executing request, it records UNCERTAIN and
withholds automatic execution of that command. A timeout does not imply
completion or that the device saw no request.

Evidence observed without exact signed acquisition correlation stays held.
A completed command requires immutable accepted evidence that binds the same
command, context issuance and revision, assignment generation and session.
A new or substituted order visible at evaluation time never relabels existing
evidence. Legacy devices without an observed correlation may use the
independent reviewed evidence path when the site and approved profile support it.

## Reference deployment setup

Build and independently approve the V2 parser package in a fresh synthetic
reference workspace. Run `python3 ops/capture/setup.py` before starting
Keycloak so the synthetic operator grant is imported. This prepares
independent capture, ownership and freshness certificate pins, plus a new
device assignment at the local synthetic port 5078.

Apply `./scripts/migrate.sh --build-02` after PostgreSQL starts and seed the
base actors. Run `./ops/capture/seed.sh` to provision the exact V2 profile,
ownership grant, capture capabilities and issuer scope. Enable
`ops/compose.capture.yaml` alongside the base Compose file. The production and
Build 01 defaults keep these experimental reference routes disabled.

Captured frame submission uses
`POST /api/v2/edge/capture/commands/{commandId}/evidence` for a signed command or
`POST /api/v2/edge/capture/unsolicited/evidence` for the approved unsolicited
reference session. The receipt identifies the original capture and exact bytes.
Retry with the original envelope and raw ID, or query the authenticated receipt
at `GET /api/v2/edge/capture/evidence/{rawId}/receipt`. The cloud stores the
original frame and its matching signed-session and issuance evidence atomically.

## Synthetic device link

Start the reference simulator on the signed loopback port with a private state
directory. For example, on a Unix development workstation:

```sh
state_dir=$(mktemp -d)
dotnet run --project src/DeviceConnect.Simulator -- \
  --capture-v2 5078 "$SYNTHETIC_DEVICE_ID" "$state_dir"
```

The gateway opens one exclusive duplex connection. The simulator replies to
`DC2|HELLO|SESS=<session>|NONCE=<challenge>` with the exact session, configured
device ID, and challenge. The only acquisition request is:

```text
DC2|ACQUIRE|CMD=<command>|SESS=<session>|CTX=<context>|ISS=<issuance>|REV=<revision>|CORR=<sha256>|UNTIL=<utc>
```

A result includes the identifiers in the original device bytes:

```text
DC2|MODE=ON_DEMAND|MID=<source-id>|CMD=<command>|SESS=<session>|CTX=<context>|ISS=<issuance>|REV=<revision>|CORR=<sha256>|STATUS=FINAL|R=15.0|L=16.00
```

Frames end with one LF. UUIDs are lowercase in their hyphenated representation.
The on-demand source ID is the uppercase command UUID without hyphens. The
simulator permits an exact byte replay of a prior command and retains the same
response and execution count across restart. The gateway records the executing
intent before sending any device bytes. It sends
`DC2|ACK|MID=<source-id>|RAW=<raw-id>` only after committing the original bytes
to the encrypted local journal and confirming current ownership.

The optional fourth simulator argument supplies a synthetic unsolicited JSON
fixture. An unsolicited frame carries `MODE=UNSOLICITED` and `CMD=-` with its
own source ID, issuance, revision, session and correlation digest. The edge
journals it in the upload lane only when its original binding is independently
authorized. Unverified frames stay in the encrypted local hold with their
original bytes and without consuming an upload sequence number. This loopback
protocol requires separate qualification for each physical device and profile.
