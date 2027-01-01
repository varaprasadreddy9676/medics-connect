# Private receiving application reference

Run the full synthetic private relay proof on a disposable non-root Linux
workstation with the local Docker daemon, Docker Compose, Python 3, OpenSSL and
GNU timeout:

```sh
./scripts/test-relay-reference.sh
```

The launcher builds the existing cloud relay API, Linux relay, and independent
`DeviceConnect.Consumer.RelayReference` receiving application. Before the
runner starts, the launcher checks its protected configuration with both
mounts read-only and container networking disabled. A separate readiness
probe on the uplink confirms the exact active cloud binding and reads the
scoped feed. Before starting the normal runner, the fixture checks that
the relay state directory is empty and the cloud has no handoff or
application receipt. It creates a
disposable PostgreSQL database and scopes one synthetic event to one enrolled
relay, destination and exact route epoch. It creates separate cloud and target
CAs, distinct relay client certificates for each side, one operator certificate
for the receiving application, and a non-TLS signing key owned by that
application. The launcher installs no certificate into the host trust store
and publishes no container port.

The preparation script configures the receiving signer and authorizes the exact
certificate pin in two places. It seeds the SHA-256 DER certificate fingerprint
in `dc.relay_target_signer` for the test tenant, facility, route and target after
applying migration 017. It sets the identical `targetReceiptSignerSha256` pin in
the protected relay configuration. The cloud verifies approval scope,
independent signer identity, exact receipt bytes and current authorization.
The relay can read the signer fingerprint and public proof but has no access to
the target application signing key.

The receiver's scoped relay mTLS identity can stage only the configured
synthetic revision and query its exact receipt. The receiver commits original
bytes and transport identity to SQLite before returning HTTP 202. The separate
fixture operator identity can perform the explicit Save on the same event.
That operation commits the original application record and a detached signed
application receipt in one durable transaction. Repeat Save returns the first
outcome.

The cloud listener and the receiving application use disjoint internal Docker
networks. The relay attaches to both. The launcher checks the network
attachments and verifies a TCP connection to the already observed target fails
from the cloud service's network namespace. It verifies a stable durable
handoff and one target transport while the application receipt remains absent.
It then kills the relay, explicitly Saves the staged result with the separate
receiver operator identity, restarts the receiver to check its durable
application record, and restarts the relay. The relay submits the original
signed receipt and retains the cloud acceptance. The launcher checks one
transport attempt, one actual receiving application record, one cloud
handoff, and one exact application receipt with the same event ID, receipt ID
and signed envelope digest. There are no private partner endpoints or real
patient data in the fixture.

The receiving app and deployment are a synthetic reference. Real partner
permissions, credential provisioning and target-specific application commit
semantics require the authorized site integration and matching deployment
evidence.

## Older local relay inbox drill

`./scripts/test-relay-reference.sh --restore` takes a stopped, encrypted SQLite
backup just after the exact transport and handoff are durable, before the
receiving operator Saves. After the baseline run has an independently signed
cloud application receipt, the drill restores only that older relay inbox.
It checks that reconciliation preserves the original local send attempt,
one receiving application row, and both complete cloud row digests. Replaying
the existing signed evidence is allowed. The older inbox still carries the
exact attempt and handoff identity. Recovery from an earlier checkpoint
without that attempt evidence requires separate verification and site
reconciliation.

To create a new backup, stop the reference relay, keep its original
protected configuration and journal key, and provide a separate private
backup directory owned by the relay identity. If using the Compose profile,
mount that directory as `/backup` for the backup invocation. The command
locks the stopped relay instance, checks the exact route and key, and
publishes one new SQLite file after validating the snapshot. It refuses to
replace an existing backup. The archive contains relay metadata and encrypted
journal entries. Store the journal key separately under the site's backup
policy.

```sh
dotnet /app/DeviceConnect.Relay.dll --backup-journal /configuration /backup/relay-2027-01-01.sqlite
```

The restore fixture takes its older snapshot through this command. It
verifies the private file independently before restoring it. The snapshot
uses the [SQLite backup API](https://www.sqlite.org/backup.html).

For a real reference recovery, retain the previous state directory and
prepare a fresh private state directory with the same protected
configuration and key. Use the configuration for this isolated instance
and point its `stateDirectory` at the fresh location. Stage the
standalone backup there:

```sh
dotnet /app/DeviceConnect.Relay.dll --stage-restored-journal /configuration /backup/relay-2027-01-01.sqlite
```

Staging verifies the original scope and key before publishing the
snapshot and persists a `restore.pending` hold. Normal delivery exits
while that hold exists. With the normal relay stopped and a current cloud
relay grant, compare the saved cursor against the cloud before
reconciliation:

```sh
dotnet /app/DeviceConnect.Relay.dll --check-recovery-coverage /configuration
```

The check reads the cloud's feed head and the latest durable handoff and
signed application outcome beyond the saved cursor. A zero for either
delivery cursor means the cloud recorded none beyond that checkpoint.
Different feed and saved cursors give a nonzero exit with the comparison
in JSON. A matching cursor still requires a review of exact attempts and
HIS receipts. This comparison uses only the cloud uplink and keeps the
restore hold in place.

Reconcile the preserved attempts through the one-shot mode:

```sh
dotnet /app/DeviceConnect.Relay.dll --reference /configuration --reconcile-only
```

The one-shot mode checks preserved attempts and submits exact signed outcomes
for those attempts. It makes no target delivery POST and advances no feed
cursor. Exit zero means the events observable in that local inbox are settled.
It cannot establish that an older backup contains every event known to the
cloud. After reconciling the cloud and HIS records, the authorized site
operator records the approval in the site case and explicitly releases the
hold while the relay is stopped:

```sh
dotnet /app/DeviceConnect.Relay.dll --release-restored-journal /configuration SITE-CASE-2027-001
```

Release requires a settled local journal and matching cloud coverage. The
command records the reviewed case ID, bound route, saved cursor and UTC
approval time in a private `restore-approved.json` before removing the hold.
It leaves the relay stopped. If a check fails, retain the hold and use the
site's reconciliation procedure. The one-shot mode leaves the hold in place.

## Save the same live on-demand capture

The `build-04-his-private-save` selection in the
[verification workflow](../../.github/workflows/verify.yml) carries one
on-demand simulator capture through the exact result boundary and the
private receiver. The HIS browser checks the approved revision before the
test writes a private publication manifest containing its identifiers and
digest. The relay setup verifies the manifest against that same live
capture database and grants access to the single fixture destination.
It inserts no replacement raw evidence or result rows.

The relay fetches those exact immutable bytes over mTLS. The cloud relay
API and target remain on disjoint networks. The independent browser
operator Saves the staged result. In the response-loss case, the test
withholds the successful Save response, then opens the workspace in the
same authenticated browser session and replays the exact Save form. Both
reads show the same application receipt. After restart,
the relay reports the signed receipt to the cloud. The final assertion
matches its event, result, revision and representation digest to the live
published capture.

[Hosted response-loss proof](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53133336400/job/164534555876).

## Inspect a pending relay journal

With the reference relay stopped, the site operator can inspect its protected
journal without credentials for the cloud API or HIS. The original encrypted
journal key and exact route binding are required. The command remains
available if the recorded grant has expired.

```sh
dotnet /app/DeviceConnect.Relay.dll --inspect-pending /configuration
```

The report contains up to 50 pending deliveries in cursor order. Pass the
returned `nextCursor` as the optional final argument when `hasMore` is true.
It shows the result and attempt identifiers, exact representation digest, and
locally recorded delivery state. A locally recorded application outcome stays
on the list with its receipt ID and evidence digest until its cloud
acknowledgement is durable. Use the report to
locate the exact attempt in the approved HIS and cloud records. The report is
local journal evidence only. An empty page cannot prove the HIS committed a
result or that a restored journal contains every event.

## Pilot reconciliation for ambiguous delivery or retraction

Keep the affected result on hold if delivery might have committed or the HIS
reports that a result should be withdrawn. Record the site case ID and the
event, result, revision, destination, handoff, and representation digest from
the existing audit records. Keep patient data in the site's approved system.

The authorized receiving operator checks the exact application record and
receipt in the HIS. The Device Connect operator matches it to the relay and
cloud evidence. If the original signed receipt is available for a retained
attempt, use reconciliation-only mode to report that receipt. If the commit
remains ambiguous, keep the affected result on hold and escalate to the
site's HIS owner. Do not issue a new Save or delivery attempt to resolve
ambiguous evidence.

For a withdrawal, the site needs an approved HIS correction or withdrawal
procedure with a receiving-system audit record. Link that record to the
original event and receipt in the case. Preserve the original Device Connect
evidence. Rehearse this procedure with a synthetic result in the actual site
route before relying on it in the pilot.
