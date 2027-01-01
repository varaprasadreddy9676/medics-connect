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
