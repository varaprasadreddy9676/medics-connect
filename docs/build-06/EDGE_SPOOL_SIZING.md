# Encrypted edge spool sizing

Run the bounded synthetic probe on the proposed edge hardware. It uses the
same encrypted SQLite V1 journal and capture API as the edge and retains all
measured frames as pending. It creates and removes its own private temporary
directory. The probe uses no real assignment, credentials, device or cloud.

```sh
dotnet restore --locked-mode ops/scale/Edge.Spool.Probe
dotnet run --no-restore --project ops/scale/Edge.Spool.Probe -- --self-check
dotnet run --no-restore --project ops/scale/Edge.Spool.Probe -- \
  --synthetic 500 4 1 72 35 0 > /tmp/dc-edge-spool-72h.json
```

The last six arguments are records per batch, batch count, records per second,
offline hours, headroom percentage and separately budgeted artifact bytes.
Choose a conservative rate for the intended assignment. The example projects
one record per second over 72 hours with 35% headroom and no provisioned
artifact reserve. Batches accept 100–5,000 records and 3–10 batches. Other
bounds are enforced before opening the journal.

The report records observed database, WAL and shared-memory file lengths before
and after a passive checkpoint and samples those files after each synthetic
capture. A diagnostics connection keeps the WAL observable. The journal
acknowledges each exact frame, and the probe checks pending record and byte
counts after each batch and after reopen. It verifies the first original and
its stable raw ID on exact replay.

The projection takes the largest checkpointed database growth per record from
any observed batch. It applies that ratio to the requested offline window,
adds the baseline and separately observed WAL and shared-memory maxima, and
then adds the requested headroom. The optional artifact allowance is added
after the journal calculation and shown separately. File lengths are measured
logical bytes. Backend artifacts, filesystem allocation, host reserve,
long-running WAL behavior, multiple lanes, incident accumulation and physical
72-hour endurance are outside this measurement. Use actual measurements with
the intended workload and hardware before setting site limits.

## Executed macOS subset

On macOS ARM64, the probe acknowledged all 2,000 synthetic records, then
reopened the journal and verified the original record and its exact replay.
The largest observed database growth was 1,212.416 bytes per record. Peak WAL
and shared-memory file lengths were 4,148,872 and 32,768 bytes respectively.
At one record per second, a 72-hour window and 35% headroom, the example
projects 429,949,117 bytes for 259,200 records. Its separate artifact reserve
is zero. The `spool-sizing` workflow runs the same measurement on Windows.

## Executed Windows subset

GitHub Windows Server 2025 x64 at `b8ec1f4` acknowledged all 2,000 records
and independently confirmed reopen and exact replay. The largest database
growth was 1,220.608 bytes per record. Peak WAL and shared memory were
4,152,992 and 32,768 bytes. The same 72-hour, one-record-per-second example
projects 432,821,224 bytes including 35% headroom and zero artifact reserve.
[Native measurement and JSON artifact](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125785790)

## Measure the V2 pilot journal

Run on the intended Windows gateway using the approved capture rate and
outage window. This uses the encrypted V2 journal used by the Windows service.
A loopback-only simulator returns on-demand frames and a local callback stands
in for cloud execution confirmation. It first keeps all captured frames
pending and checks that a full journal refuses a new command while exact
replay remains available. It then records matching synthetic receipts in
sequence, reopens the journal and verifies that the same storage charge
and exact replay remain after completion.

```powershell
dotnet restore --locked-mode ops/scale/Edge.Spool.Probe
dotnet run -c Release --no-restore --project ops/scale/Edge.Spool.Probe -- `
  --capture-v2 500 4 0.02 72 35 0 --retention-hours 168 > ./device-connect-edge-spool-v2.json
```

Use no more than 4,096 synthetic captures across all batches. The command
requires artifact reserve zero. Size artifacts separately if the site uses
them. The report uses the largest observed charged storage increment for an
on-demand command and its frame, including headroom, and returns exit code 1
after writing the report if the planned retention window exceeds the selected
logical journal limit, including one in-flight frame reservation. The service
reserves capacity for the command and its possible result before authorizing
the instrument. It accounts for the actual frame once durably stored and
releases an unused reservation when an uncertain outcome is recorded. If the
cloud never recorded execution, recovery can also settle the old command
with an authenticated expiry of its armed state. The journal retains that
decision so the command cannot execute again.
The report shows the outage and retention projections
separately. Set `--retention-hours` to the full interval to be retained,
including the outage window. If omitted, the calculation uses the outage
window and marks the retention horizon as implicit. This projection does
not configure deletion or truncate the journal. It also reports the observed combined lengths of the SQLite
files and the journal's minimum free-space reserve. File samples are taken
between captures. The projection covers one lane using synthetic frames and
does not measure sustained operation on the actual gateway, other retained
incident records, physical allocation or the site's approved offline policy.

A facility-bound Windows V2 assignment can include the following fields in
its signed `assignment.json`. Size the values for the approved gateway
volume. An assignment without the policy uses 100 MiB of charged journal
capacity and a 64 MiB free-space reserve.

```json
{
  "captureSpool": {
    "maximumStoredBytes": 536870912,
    "minimumFreeBytes": 134217728
  }
}
```

Each configured value must be at least its default and at most 1 TiB. This
policy selects the V2 capture path, which requires the approved ownership
configuration and capture command authority. Credential renewal preserves
the signed policy. To size the example limits, append
`536870912 134217728` after the zero artifact reserve and before
`--retention-hours` in the V2 probe command, or pass `-V2JournalLimitBytes 536870912 -V2FreeSpaceReserveBytes
134217728` to the Windows preflight. Use the same numbers when signing the
assignment and measuring on the target journal volume.
