# PostgreSQL synthetic history benchmark

Use PostgreSQL 18 with initdb, pg_ctl, postgres and psql installed. Set
DC_TEST_POSTGRES_BIN if the binaries are outside the pg_config path. The
launcher creates a disposable cluster with a private Unix socket, applies
the unchanged V1 production schema migrations, seeds and measures it, and
removes the cluster on exit. It accepts no database connection string.
Keep enough free local disk for heap, indexes, WAL and probe work. With
`--restore`, also install `pg_dump` and `pg_restore` and allow space for the
archive and a second database. The drill streams every row in primary-key
order to check the restored database against the source, verifies unscoped
ingress cannot read restored rows, and records backup, restore and
verification times.

Run the small verification case on the reference host:

```sh
./ops/history/run.sh --synthetic 1000 250 /tmp/dc-history-smoke.json
```

Run the bounded database-only restore drill:

```sh
./ops/history/run.sh --synthetic 10000 1250 /tmp/dc-history-restore.json --restore
```

Run the 10-million-row history measurement on a qualified host:

```sh
./ops/history/run.sh --synthetic 10000000 25000 /tmp/dc-history-10m.json
```

The `history-reference` verification selection runs the same 10-million-row
command on a disposable Linux runner using pinned PostgreSQL 18. It preserves
the complete JSON report, available disk and probe log. The existing capacity
check must pass before seeding starts. The job independently checks the counts
of raw records, receipts and parse jobs and requires each reconciliation to pass.

The first hosted 10-million-row attempt reached the 120-minute job limit in
the seed and reconciliation step. Its uploaded diagnostics show that the
disposable PostgreSQL cluster started, and the workflow did not produce the
JSON report. The attempt provides no full-size counts, timings, or
reconciliation evidence. [Timed-out workflow](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53130847429)

Report paths must be new. The explicit numeric arguments bound rows and
transaction size. The seeder commits each chunk separately. Generated UUIDs,
private context labels, decimal lexical values, source IDs, timestamp order
and exact body digests are deterministic. Four tenants divide rows
approximately 75%, 15%, 8% and 2% and each has 16 assignment lanes.
Every raw record has its own receipt and job. Approximately 90% have a parsed
candidate and source-ledger row, 5% are held and 5% pending. About 30% have an
eligible V1 result revision, outbox event and delivery record. The delivery
mix includes pending, uncertain with two recorded attempts, and application
confirmed with a synthetic consumer receipt. The fixture takes no application
or clinical action.

The JSON report includes actual counts, heap and index bytes per table,
database bytes, observed aggregate bytes per raw record, elapsed seed and
ANALYZE time, and host information. It checks the raw/receipt/job relationship,
lane continuity, original Base64/length/SHA-256, exact source-ledger binding,
and delivery attempt counts for the full seeded dataset. Its bounded read
probes cover a busy and small tenant lane, a pending route page, exact receipt
reconciliation, and an exact result revision. Each statement reports warm
server-side p50/p95/p99 and the PostgreSQL EXPLAIN ANALYZE plan with buffers.
Queries run in the disposable maintenance session with explicit scope
predicates. HTTP latency, RLS policy overhead, cold-cache behavior and
concurrent noisy-tenant effects require independent measurement.

Multiply measured per-raw database bytes by retained raw volume for the
fixture mix and add separate WAL, backup, artifact and operational free-space
allowances. The observed ratio depends on row mix, compression and indexes.
The seeder generates no uploaded artifact objects. Its rate measures fixture
generation. The 10M run, 24-hour sustained ingress, concurrent artifacts,
archive/legal holds, live UI latency, full-system RPO/RTO and deployment costs
require their own evidence.

## Hosted subset results

| Reference run | Measured result |
| --- | --- |
| PostgreSQL 18 on GitHub Ubuntu 24.04, `74913c5` | All 1,000 raw rows reconciled across four tenants. Five warm SQL query p95s ranged from 0.033 to 0.172 ms. Application tables and indexes used 6,176.77 bytes per raw record in this small fixture. [History run](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53124026281/job/164505527035) |
| Same runner environment, `076c593` | A 10,000-row fixture produced a 6,571,678-byte dump in 0.264 s. Restore took 0.969 s, or 1.420 s through verification. Streaming checks matched every row in 27 tables. The restored unscoped ingress role saw zero raw rows. [Restore run](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53124247545/job/164506225302) |

The small-fixture storage ratio includes fixed allocation costs. Use it as a
measurement of this fixture only. The database restore used a second database
within the disposable cluster. The full disaster-recovery drill still requires
independent infrastructure, an older recovery point and reconciliation with
object storage and edge and relay state.
