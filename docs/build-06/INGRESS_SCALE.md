# Synthetic ingress benchmark

This harness drives the loopback reference HTTPS ingress using independently
issued synthetic mTLS identities and isolated PostgreSQL tenant and device
lanes. Its configured target is 100 gateways, 1,000 devices and five tenants,
with 100 completed small writes per second over 30 minutes and a 300/s
60-second burst. It also supports a controlled 24-hour ingress run. This
profile measures the ingress and indexed receipt lookup subset. The
`scale-reference` hosted workflow runs that exact 30-minute ingress window
and burst. It saves the client timing report and independently reconciles
raw records, receipts and parse jobs in the disposable database.

On a disposable authorized Linux reference host with Docker, prepare a fresh
workspace and leave the reference stack's loopback port 8443 available.

```sh
./scripts/bootstrap-dev.sh
python3 -B ops/scale/setup.py --tenants 5 --gateways 100 --devices-per-gateway 10
./ops/compose.sh up -d --wait postgres
./scripts/migrate.sh
./ops/compose.sh exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect < .dev/scale/seed.sql
./ops/compose.sh up -d --build ingress
python3 -B ops/scale/ingress.py --report /tmp/device-connect-ingress-scale.json
```

A small dry-run profile uses the same setup with `--tenants 2 --gateways 4
--devices-per-gateway 2`. Run the client with `--seconds 30 --per-second 10
--burst-seconds 10 --burst-per-second 20` and a fresh report path. For a
separate 24-hour benchmark pass `--seconds 86400 --per-second 100` on
capacity-qualified equipment, with a fresh database and enough measured
storage for the run. The test uses fresh certificate and lane inventories.
Its database seed refuses to touch a deployment with existing facilities.

Each gateway verifies its exact assignments through mTLS before the timed
window. The warm-up admits at most ten concurrent gateway checks. During
measurement each gateway keeps ordered submissions per lane. The report counts durable
receipts, schedule misses and bounded rate-limit responses. It summarizes
client round trips using millisecond ceiling buckets and p50/p95/p99 and
maximum. A request verifies returned raw ID, size, sequence, lock and exact
payload hash. Each lane checks its final durable cursor and gateways sample
indexed receipt reads and exact replay. Schedule misses cause a nonzero exit.

Record CPU, RAM, disk, DB counters, container digests and maximum observed
network load for every executed run. These client timings do not measure
server-only duration or parser readiness. Report uploads, candidate
processing, backlog drain, end-to-end destination throughput, seeded
historical API reads and application recovery need their separate
verification. Use the executed profile and its limitations when citing these results.

## Executed subset

GitHub Ubuntu 24.04 x64 at `080a0b5` used four independent mTLS gateways,
eight devices and two tenants. The client obtained 300 durable receipts in
the 30-second 10/s schedule and 200 in the 10-second 20/s burst. It recorded
no schedule misses in either phase. Client round-trip p95 was 10 ms for
both write intervals and 12 ms across eight indexed receipt samples.
[Hosted scale job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53123122852/job/164502661208)

## Executed 30-minute ingress profile

GitHub Ubuntu 24.04 x64 ran `66281f9` on four logical CPUs, approximately
15.6 GiB memory, and 83.3 GiB free workspace disk. The job used Docker
28.0.4, the reference ingress image `484dcc14feec`, and PostgreSQL 18 image
`5b9bcddf45e7`. HTTPS used loopback, independent mTLS gateway identities,
and the actual PostgreSQL service. The payloads were small synthetic
ASCII frames. The 100 gateways covered 1,000 devices and five tenants.

| Operation | Configured schedule | Completed samples | p50 | p95 | p99 | Maximum |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Sustained writes | 100/s for 1,800 s | 180,000 | 4 ms | 72 ms | 166 ms | 504 ms |
| Burst writes | 300/s for 60 s | 18,000 | 4 ms | 41 ms | 127 ms | 229 ms |
| Indexed receipt lookup | Sampled during writes | 2,000 | 2 ms | 16 ms | 29 ms | 337 ms |

The client reported zero schedule misses and zero rate-limited responses.
The independent database check counted 198,000 raw records, 198,000
durable receipts, and 198,000 parse jobs. The database used 458,979,007
bytes. The run checked every receipt against the original envelope and
checked the final position and exact retry for each gateway.

The measurements cover the client round trip including HTTPS and
durable commit. Report streams, parser readiness, backlog drain,
saturation fairness, and the 24-hour run are still unverified. The
fixture inserted parse jobs without measuring a running parse worker.
[Hosted full-rate job and raw artifacts](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125876398/job/164511298524)
