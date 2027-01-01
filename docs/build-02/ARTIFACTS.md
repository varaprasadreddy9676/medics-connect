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

## Hosted artifact smoke test

Run `./scripts/test-artifact-reference.sh` on a disposable non-root Linux
runner with the repo's .NET SDK, PostgreSQL server binaries, local Docker
Engine, AWS CLI v2, OpenSSL, curl with `--aws-sigv4`, Python 3 and GNU `timeout`.
Set `DC_TEST_POSTGRES_BIN` if `pg_config --bindir` points outside the server
installation. The runner pulls public digest-pinned Docker Hub images and
FreshClam can contact the official signature CDN. Allow about 20 minutes for
downloads, scanner startup and the smoke suite.

The launcher builds `tests/Artifact.Smoke` with its locked dependencies and
starts RustFS 1.0.7 with a loopback-only HTTPS port and a temporary local CA.
It creates a fresh local KMS master secret and wrapping key, enables bucket
versioning and SSE-S3, and verifies encrypted exact-version readback before
running the application probe. AWS CLI and curl administer only this
disposable endpoint using generated credentials. The application's S3 client
uses the generated CA and its existing loopback IP pin. Keep a local KMS
fixture separate from a production encryption deployment.
[RustFS SSE-S3](https://docs.rustfs.com/en/security-compliance/encryption/sse-s)
[RustFS KMS](https://docs.rustfs.com/en/security-compliance/encryption/kms)
[RustFS TLS](https://docs.rustfs.com/en/integration/tls-configured)

The launcher loads official ClamAV signatures from the pinned 1.5.4 image and
attempts a one-shot FreshClam refresh. ClamD runs without a network and listens
on a private Unix socket. It refuses a signature database older than seven
days. The launcher requires the live scanner to report its database revision
before running the clean and unsafe-content cases.
[Official ClamAV Docker images](https://docs.clamav.net/manual/Installing/Docker.html)

The existing smoke suite creates a socket-only PostgreSQL cluster and uses
one generated object credential for its isolated process. It exercises
multipart resume, versioned assembly, receipts, reconciliation, the scanner,
and authorized exact-byte download. This fixture covers the object-store and
scanner runtime behind the application services. Production account separation
and the cloud HTTP surface have separate verification paths. The launcher
removes its own containers, anonymous volumes, network and temporary secrets.

For PostgreSQL-only evidence, invoke `tests/Artifact.Smoke/run.sh --postgres-only`
after a Release build. It labels the deterministic object fixture explicitly.
After restoring a PostgreSQL snapshot and object versions in an isolated
environment, the worker's `reconcile` command checks an explicitly approved
tenant, facility and raw ID. A missing object remains unresolved evidence and
held from download.
