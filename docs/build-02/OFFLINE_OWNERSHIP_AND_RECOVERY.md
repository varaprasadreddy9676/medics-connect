# Build 02 signed offline ownership and historical recovery

This phase contract covers B02-05, the ownership and custody portions of B02-11, B02-12, and the authorization conditions of B02-13. The normative sources are [wire protocol sections 9.1–9.2 and 11.2–11.3](../specifications/EDGE_CLOUD_PROTOCOL.md), [architecture sections 10.2–10.3](../specifications/TARGET_ARCHITECTURE.md), and [safety section 6.3](../specifications/SAFETY_AND_SECURITY.md). Evidence begins unverified for every new path described here.

## Assignment grant and local ownership

Introduce a versioned signed grant alongside the Build 01 synthetic assignment. The acquisition service accepts exactly the assigned schema, exact signed bytes, configured issuer and key role, enrolled gateway certificate fingerprint, tenant, facility, device, assignment ID, generation, approved profile digest, and endpoint grants. The grant includes a stable grant ID, activation and expiry UTC, intended roles and capabilities, an approved offline policy, the signed trust freshness deadline, and expected physical identity evidence. The signer role and acceptance policy remain separate from plugin publisher, TLS issuance, and recovery authorities.

Use three states for the acquisition service.

| State | Permitted actions |
| --- | --- |
| Authorized owner | Acquire the approved local physical lease and operate only the allocation and profile capabilities granted by the active scope. |
| Offline bounded owner | Continue the specifically approved passive receive behavior while in physical custody, within signed time, trust freshness, and storage limits. A protocol acknowledgement requires its own approved capability and a durable spool commit. |
| Held | Close or suspend new acquisition and preserve durable evidence. Reconciliation and release of already committed receipts continue independently when permitted. |

Provisioning reserves the next monotonic generation in the cloud. On the workstation, persist the highest accepted generation and exact grant digest for each device in the protected SQLite service store. Reject a lower generation and a different digest at the same generation. Revalidate the grant and physical lease before starting the transport, recording a complete capture, and performing each durable acknowledgement or other authorized action. A stopped or expired reader must never extend its authority when the desktop or service restarts.

The signed grant and a freshly authenticated time anchor bound offline permission. While a trusted process and platform timer can account for elapsed time, use that anchor and the latest observed approved time to calculate the deadline. Persist an authenticated time high-water mark before authorizing capture. An observed clock rollback, reboot, suspend interval with unaccounted elapsed time, corrupt checkpoint, or unavailable trust freshness enters Held until authenticated time and ownership are reestablished. The physical device is released or drained according to its pinned profile. Preserve pending journal data on every transition.

The transport must supply evidence appropriate to its physical interface. An exclusive Windows serial handle is transport-specific evidence. An application process mutex establishes same-host exclusivity only. A TCP connection alone does not establish multi-gateway ownership. Require the approved remote reservation mechanism or verified physical isolation when the profile cannot prove an exclusive reader. Hold writes and actions on identity mismatch, missing evidence, busy interface, or ambiguous reattachment, even if the COM number or IP matches. The workstation may offer a non-invasive read or an approved test through the existing exclusive lease.

## Planned and emergency owner transfer

A versioned transfer case binds the old and new gateway identities, original authorized assignment and generation, intended new profile/configuration, physical evidence, remaining journal records and receipts, and distinct requesting and approving actors. Record stable request and evidence IDs. Authorization always derives from the current authenticated role and verified tenant and facility, never from a lock file or body field alone.

1. **Plan.** Lock the device assignment in the cloud and reserve the next generation without activating it. Capture the old signed configuration, last receipts, unresolved raw IDs, and transfer reason.
2. **Drain or isolate.** Planned transfer records the original gateway's durable last sequence and receipt reconciliation plus closure of the verified physical session. Emergency transfer records authorized, independently reviewed physical isolation of the unreachable old device connection and the exact outstanding evidence uncertainty. Cloud revocation alone cannot prove that an offline physical reader stopped.
3. **Enroll.** Bind a new gateway certificate to its own proof of possession. Preserve the old identity and original credentials in history and revoke old active access as appropriate. Record the signed new grant for the reserved generation.
4. **Validate and activate.** Before the final fenced transition, compare the actual interface identity, local lease, expected physical proof, site scope, lock qualification, and case revision. Confirm all preconditions transactionally and make a single active device generation. An unsupported or incomplete proof keeps the case Held.
5. **Reconcile.** Report the counts and exact available evidence, receipt discrepancies, and unresolved gaps. Leave old captured bytes attached to the original assignment. Existing consumer outcomes remain immutable.

The desktop reads persisted case status and presents each gate, performed action, and disagreement. It cannot manufacture isolation evidence, replace credentials in the old assignment, infer a port move, or activate a new physical owner while the transfer case is unresolved.

## Historical recovery boundary

Use separate authenticated recovery case and import endpoints. They are neither active raw ingestion nor a credential bootstrap interface. Every case records the old tenant, facility, gateway, original signed assignment and profile, permitted raw IDs or sequence ranges, authorization mode, requested reason, approved recipient and expiry, and two distinct authorizations for cross-agent recovery. The importer has a scoped temporary capability on that case; a revoked old credential does not gain access to either active ingestion or historical recovery.

A portable export originates from authorized access to an intact old journal or an already approved backup. Use an established authenticated encrypted envelope format and a fresh export encryption key wrapped for the permitted recipient. Use an independent verified signing identity for the exact manifest and signed ciphertext digest. Bind the original scope, opaque record IDs, generation and sequence, exact original envelope and payload hashes, original lock and signature, existing receipt references, completeness, and expiry. Record custody and the recipient key reference without exporting active gateway credentials, the DPAPI master key, or the original spool key. The export is unavailable if neither approved backup nor authorized access to intact evidence exists.

Verify authenticated caller, scoped case and approvals, manifest signature and exact digests, recipient and case expiry, original signing trust, safe archive limits, and record membership before durable quarantine writes. Decrypt in bounded private handling and re-encrypt into the new quarantine store. Preserve original raw IDs, generation, sequence, digest, source metadata and lock. Inspect historical parse evidence only with the exact approved historical version and separate access controls. Unverifiable or conflicting evidence fails closed and remains auditable.

Use a distinct quarantine table and atomic historical recovery receipt. Deduplicate by tenant and original raw identity plus lane fields and verify exact immutable content. Exact material already present in the original cloud journal returns a historical reconciliation reference to the original receipt. Exact repeated import returns the first historical receipt. Conflicting content yields refusal and a visible incident. A historical receipt cannot advance an active lane, schedule delivery, or grant source reprocessing. A technical decision and destination reconciliation are separate reviewed actions, and unknown receiver outcomes must remain explicit.

## Required evidence

| Gate | Executable evidence |
| --- | --- |
| B02-05 | Competing physical readers, clock rollback, finite signed deadline, missing trust freshness, restart fencing, planned and emergency transfer, expired active upload, authenticated historical import and replay, foreign and forged evidence denial, and unresolved gap display. Assert no active lane advancement or new delivery after import. |
| B02-11 | Independent Windows gateway identities and actual GUI replacement. Export from approved source, import to distinct recipient, reject wrong key and foreign scope, recover after a lost receipt without duplicates, preserve original IDs and exact bytes, and surface unavailable backup evidence. |
| B02-12 | Actual Windows COM exclusivity and permitted loopback. Exercise same-port replacement, replug/remap, firmware/driver mismatch, sleep/resume, busy port, identity unavailable, and safe verification under the existing owner. Record OS-evidence strengths and separate missing physical/vendor proof. |
| B02-13 | Persist recovery operation sequence, attempts, window, expiry and circuit decision across restart. Recover eligible disconnects and fail closed when the lease, trust, storage, hardware identity, or authorized capability is unavailable. Confirm unaffected lanes continue. |

Build 01 remains usable with its existing simulator-only assignment and exact wire schema. Add V2 grant validation and quarantine tables behind the explicit V2 enrollment and recovery flows. Migration and tests must preserve all existing V1 receipts, parse attempts, delivery outcomes, and lane sequence behavior.

## Portable core checkpoint

The independent `DeviceConnect.Edge.Ownership` assembly implements the signed grant and challenge-bound freshness types, a process-held host mutex, protected SQLite checkpointing against an independent authenticated anchor, and explicit offline operation gates. A prepared anchor checkpoint is reconciled only against the exact old or new SQLite digest after interruption. A restored older ledger is rejected when the protected anchor remains current. The local file anchor is a reference implementation. A qualified host must protect its anchor and key outside the same snapshot or rollback domain as the ledger and verify its durability on the supported platform.

The historical custody module validates the independent case approval and importer, the exact signed original source assignment, and the signed portable manifest. Its archive uses the library's RSA-OAEP-256 and A256GCM JWE profile, followed by re-encryption under a distinct quarantine key. A new record stays in an isolated encrypted quarantine without touching active lane state. Already accepted evidence returns a historical receipt referencing the exact original ingest receipt. A replay or conflict is checked before new historical effects.

The bounded recovery budget persists typed actions, attempt IDs, deadlines, retry scheduling, probe evidence, and terminal holds. Ownership uncertainty, credential expiry, and an uncertain consumer commit cannot be made automatic by signing a policy. The host still needs to prove the recipient identity, transport availability, actual health, and the exact idempotency of any supported receipt retry.

The new project and fixtures are independent of the deployed V1 services. Target Windows physical integration, actual gateway replacement across Windows principals, cloud-transaction integration of original receipt reconciliation, and product GUI workflows require their own implementation and evidence.

The V2 gateway renews online authority through
POST /api/v2/edge/ownership/freshness. The mTLS certificate determines
the gateway and site. The request contains schema version 2.0, a fresh
challenge UUID and the SHA-256 digest of the exact locally signed grant.
The issuer checks a separately approved grant registry, current
certificate and active generation, and the exact profile lock. It
returns signed UTF-8 JSON as Base64 content and detachedCms. The new
proof includes the challenge, gateway, grant digest, trust epoch,
database-observed UTC time and bounded expiration. Gateway code verifies
the distinct freshness signer and the nonce before using this proof.

## Check V2 drain before Windows maintenance

Stop new requests in the site's workflow. From elevated PowerShell on the
assigned gateway, place a maintenance hold with the SHA-256 of the approved
effective assignment package. The gateway can finish in-flight work and
drain retained evidence. The hold survives service restart.

```powershell
$edge = "$env:ProgramFiles\Device Connect\Edge\DeviceConnect.Edge.WindowsService.exe"
& $edge --hold-capture-for-maintenance $ExpectedAssignmentSha256
& $edge --maintenance-readiness $ExpectedAssignmentSha256
```

`DRAIN_OBSERVED` means the hold was active for the same assignment and the
journal had no pending cloud receipts, unsettled commands, held frames or
uncertain outcomes. It also confirms the capture session was closed at the
sample time. A hold for a different assignment or an invalid protected hold
blocks acquisition and requires operator review. The readiness command reads
the authenticated local status pipe.

After maintenance, use `--release-capture-maintenance $ExpectedAssignmentSha256`
on the installed service executable when the site has authorized acquisition
to resume.

To run the signed site upgrade under the same hold, use the reviewed installer
candidate and its approved signer and source revision. The upgrade command
checks the drain before launching Setup and checks the installed revision
and drain afterward. It holds the assignment marker open with read-only
sharing during Setup and leaves it in place for the site's approval to resume.

```powershell
./scripts/install-windows-pilot-upgrade.ps1 -AuthorizedMaintenance `
  -Setup $SignedSetup -Version $CandidateVersion -ExpectedSourceRevision $PilotRevision `
  -ExpectedSignerThumbprint $SignerThumbprint -ExpectedAssignmentSha256 $ExpectedAssignmentSha256 `
  -EvidenceFile ./pilot-upgrade-evidence.json
```

Keep the optional evidence file in an approved site directory. It records the
verified installer inventory, assignment digest, observed stages and outcome.
After the file is opened, a failed check records the stage reached. The report
excludes journal contents, file paths and the checkpoint digest.

Add `-VerifyJournalContinuity` when both the installed and candidate service
versions support `--maintenance-journal-checkpoint`. The script requires the
same checkpoint before and after Setup while the approved hold is active.
The comparison covers encrypted capture records, receipt bytes, and journal
state independently of how SQLite stores those records on disk.

### Rehearse maintenance hold on a disposable gateway

Use an enrolled V2 gateway with its local synthetic simulator connected.
Stop new HIS requests and use an assignment without existing held frames or
uncertain outcomes. The script checks the authenticated status, places the
hold, waits for the journal to drain, restarts the Windows service and
checks that the hold and journal checkpoint survived. It verifies that a different assignment
cannot release the hold, then resumes the approved synthetic session.

```powershell
./scripts/test-windows-capture-maintenance.ps1 -DisposableWindowsHost `
  -ExpectedAssignmentSha256 $ExpectedAssignmentSha256 -EvidenceFile ./maintenance-evidence.json
```

The report records the observed stages. The script preserves or re-requests
the hold after a failed rehearsal where it already established ownership of
that hold. Review the result before putting the gateway back in service.

## Windows USB serial attachment check

Use the selected Windows x64 bench with the approved instrument and adapter,
a synthetic HIS session, and PowerShell 7.4 or later. Have the site operator
drain the lane before disconnecting bench hardware. Use the USB vendor and
product IDs, expected driver version, and COM assignments from the approved
setup. A re-map case can use a different expected return port.

```powershell
./scripts/test-windows-instrument-attachment.ps1 -AuthorizedBench `
  -InitialPort $InitialPort -ExpectedReturnPort $ExpectedReturnPort `
  -UsbVendorId $ApprovedVid -UsbProductId $ApprovedPid `
  -ExpectedDriverVersion $ApprovedDriverVersion `
  -EvidenceFile ./instrument-attachment-evidence.json
```

The script observes Windows Plug and Play before the disconnect, while the
port is absent, and when it returns. It leaves the COM handle available to
Device Connect. The report saves Windows status, expected family/driver
matches, and whether the Windows device instance matched. Keep the report
with the restricted site evidence. The instance ID remains in memory only.
A changed instance returns `REVIEW_REQUIRED` even when the family and driver
match. Add `-CheckSamePortReplacement` when a second approved bench adapter
uses the same USB family and driver. The script checks that Windows identifies
the alternate as a different instance on the same COM port, then checks that
the original instance is visible again. If Windows uses the same instance for
both adapters, keep the bench case in review and record the available
instrument-specific identity evidence. The report does not include raw
instance IDs. [Windows PnP commands](https://learn.microsoft.com/powershell/module/pnpdevice/)

Use the bench report as the OS attachment evidence. Record the physical model,
firmware, exact signed profile lock and operator verification in the site
record. Separately exercise Device Connect's approved acquisition after
reattachment, busy-port and unauthorized replacement holds, and exact HIS
application receipt using the synthetic session.
