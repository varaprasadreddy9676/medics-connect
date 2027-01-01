# Exact-lock rollout coordinator

`DeviceConnect.Rollout` persists device lanes, immutable deployment plans,
campaign policy and observed transitions in SQLite WAL with full
synchronization. Each operation is bound to the exact tenant, facility, host
and device. The host binding for an enrolled device is immutable in this
coordinator. A site-approved gateway replacement uses the separate ownership
and recovery process.

An exact lock pins the publisher certificate, archive, signed manifest,
dependency lock, profile lock, plugin role, host platform and SDK version.
The [rollout schema](../../contracts/jsonschema/plugin-rollout.v3.schema.json)
defines the typed plan, action and attestation bodies. Generation and trust
epoch fields use canonical decimal strings. The adapter limits these to the
signed 64-bit range and binds the protected envelope version and audience.

## Operator and host sequence

1. Register the observed baseline through the scoped operator permission and
   an authenticated host observation. Record the exact last-known running
   package/profile, current generation and physical session ID.
2. Persist the plan and reserve a new, monotonically increasing generation.
   The stable operation ID supports exact replay. Stage the desired package
   beside the existing one. A successful staging assertion covers the exact
   verified immutable lock, compatible isolated runtime, dependencies,
   scoped capabilities, fixture validation and staging capacity.
3. An authorized operator requests drain. The old lane's acquisition
   admission closes while the host drains and preserves the original spool.
   The host reports actual old-session closure and durable journal proof.
   This stage acknowledges the old owner's identity, including its exact
   generation and session.
4. The operator permits activation only after the recorded drain and fresh,
   exact publisher/profile approval. The host revalidates the authority
   immediately before applying the new generation, applies through the
   existing ownership kernel, and reports the newly observed owner and
   session. Application alone leaves acquisition admission paused.
5. The trusted host reports actual health for exactly that generation, lock
   and new session. The coordinator then records healthy admission. Other
   hosts and devices remain independent.

Each action has a unique ID, exact expected revision, bounded expiry and the
prerequisite evidence digest. Each submitted observation signs its exact
scope, action, operation, revision, original lock/generation and observation
digest. An operator mutation reusing its event ID must have the same
credential identity and request digest. A host proof reusing its evidence ID
must carry the same authenticated bytes. Keep the same identities after a
lost response. Stale revisions and conflicting replays are refused.

A campaign caps enrolled canaries and simultaneous cutovers and suspends
new cutovers when the recorded failure budget is exceeded. Stable-ring
changes require the configured number of recently observed healthy canaries
still on their exact active generations. An authenticated health-refresh
action can request fresh evidence from a healthy canary's existing owner.
Campaign approval and the signed maintenance window are rechecked before cutover.

After an interrupted or untrusted cutover, the coordinator reports
quarantine pending. The host must verify a physical no-owner state and
durable journal preservation before quarantine becomes final. A rollback is
a new independently approved plan with a larger generation and the exact
historical lock. The old package and profile remain pinned for historical
evidence. Revocation or incompatible retained software blocks rollback.
Per-lane wall-clock high water prevents a restarted coordinator from
admitting a previously expired action after clock rollback.

## Authority and runtime integration

An `IRolloutAuthority` implementation must enforce current scoped operator
roles, verify the host's signed exact observation against its enrolled
identity, and return fresh signed campaign/capability/compatibility and
publisher/dependency/profile evidence. It must never manufacture host facts
from an HTTP acknowledgement, stage completion, a UI action or an old
snapshot. Store the coordinator in a protected service directory and bind
its exact operations to the authenticated catalog/deployment and host
channels.

`ReadHostAction` returns a bounded typed instruction. The host must verify
its current scoped authority, monotonic fence, action identity, actual
device/driver and journal, and reuse its durable observed action outcome on
replay. `PermitExistingSession` rechecks recorded admission and exact current
trust. The runtime must also enforce its own signed freshness window and
physical ownership lease when cloud cannot contact it. Host-side signature
and revocation policy and authority loss handling remain runtime duties.
A coordinator quarantine request does not prove that an unreachable unit
has stopped.

No arbitrary commands, components, drivers, health scripts or file paths
are executed by this coordinator. A Linux/Windows action adapter and rollout
controls in Desktop/Web require separate integration and observed evidence.
The test suite supplies scoped synthetic authority and authenticated
observations and exercises rollback, canaries, read/activation expiry,
interrupted state, isolation and exact replay.
