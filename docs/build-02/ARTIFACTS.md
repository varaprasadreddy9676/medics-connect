# V2 artifact ingestion

The V2 artifact routes use the verified gateway certificate and original
assignment lane. V1 inline ingestion and receipt replay keep their wire
format. A V2 stage reserves only the exact next sequence for 30 minutes. The
shared identity ledger rejects cross-format raw identifiers and lane
sequences. A failed assembly leaves the sequence unchanged.

The service allocates fixed 5 MiB parts, except for the last part. The
reference limit is 256 MiB and 52 parts. Two times the declared bytes are
reserved against the tenant quota to account for part objects and the
assembled object. PostgreSQL reserves the quota across all facilities in
the tenant. Only an authorized same-lane request can resume a stage.

Store the manifest digest as SHA-256 over ASCII. The first line is
`dc-artifact-parts-v2`. Append one line of
`partNumber:byteLength:partSha256` per contiguous one-based part in ascending
order. Use a line feed between lines and no trailing line feed. The receipt
binds this manifest digest and the full original artifact digest. A part
response or an initialized upload does not provide a raw receipt.

An approved S3 endpoint stores private staged parts with versioning and
SSE-S3. Assembly copies only pinned part versions and verifies the completed
version by streaming and hashing it. A private immutable retention marker
is written before the database transaction, so a PostgreSQL restore to an
older snapshot cannot turn potentially receipted bytes into deletable
orphans. The database then commits the raw
identity, immutable object reference, receipt, scan job, audit and next lane
sequence together. Any failure before that transaction preserves the
original pending state. Exact completion and receipt retries return the
original receipt. An expired or aborted stage can reopen with a new object
epoch once cleanup verifies that the old stage is no longer referenced.

The scanner runs separately under a constrained database login and sends
the exact stored object version to a local ClamAV Unix socket. Unknown
verdicts and missing/corrupt versions hold access. Attachment access
requires the `artifact:read` JWT scope, a current grant for that actor and
exact raw ID, and a clean scan. The API streams as a download with a synthetic
filename, no sniffing and no browser-active content. No raw object keys or
storage credentials are returned.

Cleanup waits at least 15 minutes and uses its own expiring lease. It deletes
only exact staging keys and assembled versions without a committed
reference or immutable retention marker. A protected candidate without a
database reference keeps its quota charge and requires reconciliation.
Retained object versions are never selected for deletion. Reconciliation
checks one explicit scoped identifier against the immutable reference,
receipt, scan job and full verified bytes. A successful integrity check
does not promote a previous scan hold.

## Isolated reference deployment

Apply migration 006 using `./scripts/migrate.sh --build-02`. An operator
provisions a dedicated, versioned SSE-S3 bucket accessible only over private
HTTPS and an explicitly pinned IP. Use separate least-privilege object
credentials for ingress (stage/assemble/read), scanning/cleanup (read and
fenced stage cleanup) and attachment download (read exact versions only).
Disable public access and externally initiated deletion of retained versions.
Keep private service configuration and secret files out of source control.

The optional `ops/compose.artifact-reference.yaml` overlay uses the
operator-provisioned external network `device-connect-reference-artifacts`.
Configure that network as isolated. The worker has no ingress port and
requires a dedicated `dc_artifact_worker_login` with membership in
`dc_artifact_worker`, a protected database password file and an explicit
`dc.worker_scope_grant` row for each approved facility. An example bounded
site list and worker config are under `ops/artifact-reference`. Stage the
corresponding runtime settings and read-only config in ignored `.dev/artifacts`
paths. For ingress and control, the service template enables the opt-in
HTTP surface. Keep each process's object credentials distinct. ClamAV runs separately with a current approved signature database
and an accessible local Unix socket. Its stream size and processing limits
must cover the configured application cap or affected objects remain held.

The Build 02 smoke runner expects a disposable private versioned SSE-S3
bucket named `dc-artifact-smoke` and the approved local S3 variables from the
reference template. It creates its own socket-only PostgreSQL cluster and
requires an isolated ClamAV socket in `DC_ARTIFACT_TEST_CLAMD_SOCKET` for the
full scan cases. Without the scanner, it prints the unverified cases and
returns an incomplete result. For narrow PostgreSQL-only evidence without
an object backend, the smoke launcher accepts `--postgres-only` and labels
the deterministic object fixture explicitly. After restoring a PostgreSQL snapshot and
object versions in an isolated environment, the worker's `reconcile` command
checks an explicitly approved tenant, facility and raw ID. A missing object
is retained as unresolved evidence and held from download.
