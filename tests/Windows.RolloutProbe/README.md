# Windows synthetic profile rollout verifier

Run this source probe on the supported Windows x64 engineering host after
building with locked dependencies.

```powershell
dotnet run --project tests/Windows.RolloutProbe -c Release -p:RestoreLockedMode=true -- --synthetic
```

The probe generates disposable signing keys and a bounded synthetic profile
archive. It exercises approval signer mismatch, changed bytes, wrong installed
generation, expiry, stale ownership observations and unavailable measurements.
It checks the verifier with recorded status fixtures. The installed Windows
service adapter reads its own worker snapshot and the protected effective
assignment and signed ownership grant.

The local adapter accepts a reference profile lock with package ID
`dc.synthetic.tcp-profile`, Windows x64, role `profile`, SDK 1.0 and a dependency
lock equal to the SHA-256 of the two ASCII bytes `[]`. The signed assignment
must preserve the already enrolled gateway, device, assignment, loopback TCP
endpoint and client certificate. The manifest digest is the exact archived
`assignment.json` digest, and the archive digest covers the complete three-entry
ZIP. The rollout approval must sign the exact coordinator action and installed
assignment digest and generation using its independently provisioned
`rollout-approval-authority.cer` certificate. The approved fixed-directory
inputs for an action are `rollout-<action UUID in N format>.zip`, `.json` and
`.p7s`. The service stores exact input bytes under a separate stage name in its
ACL-protected data directory with create-only persistence.

Staging produces local evidence. An authenticated service-side action channel
and an enrolled host signer must bind and submit that evidence to the
coordinator. Complete Windows cutover still needs real capture drain and
release evidence, a fresh signed next-generation ownership grant, journal
handoff and reconciliation, and an observed post-activation session and
health check. Exercise these on the actual installed service with restart
and interrupted-cutover cases before production activation.
