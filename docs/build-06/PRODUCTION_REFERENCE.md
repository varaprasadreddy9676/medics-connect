# Private Linux deployment reference

This layout runs the baseline ingress and control services as non-root Linux
containers against a site-managed PostgreSQL database, OIDC issuer and PKI.
It uses the same application images and migrations as the reference build.
Enrollment, capture, artifact storage, relay, dispatch and Studio are outside
the default deployment. The worker and V2 capture overlays each add one
approved tenant/facility parser lane after the local parser boundary is
configured.

This single-host reference is for a regulated site's engineering and staging
validation. Release signatures, vendor/profile approval, tenant authorization,
penetration and backup testing, availability targets and operational approval
remain site gates. AWS ECS/Fargate, RDS and S3/KMS are the managed architecture
mapping. This layout provisions no cloud infrastructure.

## Network and trust boundaries

| Source | Approved traffic |
| --- | --- |
| Gateway network | Site-managed TCP pass-through to host loopback 18443, preserving end-to-end gateway mTLS at Kestrel |
| Operator/authorized subscriber network | Site-managed TCP pass-through to host loopback 18444, preserving HTTPS at Kestrel |
| Ingress container network | PostgreSQL TCP 5432 and the approved private DNS resolver only |
| Control container network | PostgreSQL TCP 5432, OIDC HTTPS at the configured issuer port, and the approved private DNS resolver only |
| Optional worker container network | PostgreSQL TCP 5432 and the approved private DNS resolver only |
| Optional relay API container network | PostgreSQL TCP 5432 and the approved private DNS resolver only, with approved relay TCP pass-through to loopback 18445 |
| Separate local parser runtime | Approved Unix socket to the worker. Run the parser with no network, a read-only package and limits on processes, memory and CPU. |
| Database/secret management | Private operator management segment and independently scoped maintenance identity |

Run `python3 -B ops/production/test-verify-plan.py` to render the base and
worker, V2 capture and capture with private relay profiles with dummy values
and check the static guard. This command
requires Compose v2, uses an intentionally unavailable Docker socket, and
starts no services. The `deployment-plan` CI selection runs the same checks.
The parser runtime directory belongs under `/run` or `/var/run` and must be
separate from the secret root. Host permissions and actual network reachability
require separate site verification.

The host runs Docker Engine with Compose v2 and normal host UID mapping.
Restrict host administration and Docker socket access to the site's deployment
operators. The site provides distinct external ingress, control and optional
worker networks. Use nonoverlapping subnets and enforce the destination allowlist
in host firewall rules applicable to Docker forwarding. Check IPv4, IPv6 and
routing between all segments. Separate Compose bridges alone do not enforce
egress IP or hostname policy. The loopback mappings leave remote listeners to
the host's separately managed allowlisted TCP proxy or firewall policy, keeping
client certificate verification inside ingress. Use Docker Engine 28 or later
and test listener reachability from outside the host. [Docker networking](https://docs.docker.com/engine/network/port-publishing/)

Use site-approved server certificates for the resolver names that callers
actually use. Ingress trusts the approved gateway client-authentication CA;
its PostgreSQL device binding checks gateway revocation on requests. Control
checks the exact HTTPS issuer and JWT audience. The issuer's discovery and
JWKS URLs must be reachable on that same origin. Configure DNS and system time
through the site baseline. PostgreSQL uses DNS hostname validation and an
explicit site trust root. [Npgsql TLS](https://www.npgsql.org/doc/security)

## Approvals and configuration

Prepare a dedicated PostgreSQL 18 database named `device_connect` on the private
data segment. A DBA owns provisioning and migration execution. The
[baseline roles](../../ops/production/roles.sql) script
creates separate restricted runtime logins on a fresh dedicated cluster.
It leaves each login disabled until the credential manager issues a unique
password and the DBA enables that login. Leave the worker login disabled when
its overlay is absent. Provision passwords through the approved credential
manager using SCRAM and restrict PostgreSQL connections in the service's
network rules and `pg_hba.conf`. Runtime logins are never schema owners and have
no migration or backup authority. The dispatcher grant role supports applying
baseline migration 004 while its login and service remain absent.

Use an authorized PostgreSQL service entry with TLS `verify-full`, exact host,
database, maintenance login and an owner-only passfile on the controlled DBA
host. The PostgreSQL migration batch acquires an advisory lock and keeps a
migration checksum ledger. Apply baseline migrations from this revision on the
approved empty database after roles exist, with shell pipefail enabled.

```bash
set -o pipefail
psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance' -f ops/production/roles.sql
python3 ops/migration-batch.py | psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance'
```

Use the site's authorized enrollment/provisioning process for actual gateway
registrations, assignments and control principals. Provision no sample tenants
or default users. Provision an exact `dc.worker_scope_grant` for
`dc_worker_login` and its approved site if the parser-worker overlay is used.

Keep the nonsecret site reference file outside the checkout. Start from
`ops/production/site.env.example`. Select matching, reviewed application images
using `registry/repository@sha256:<digest>` for the intended Linux architecture.
Retain the source revision and the image, signature and SBOM attestations.
The images use the existing per-service binaries under `/app`.

The site secret manager places these files under `DC_PROD_SECRET_ROOT`. Keep the
root itself owned and writable by approved host operators. Only the intended
container UID should be able to read its private files. Set mode 0400 or 0600
with the owning UID shown below. Give the trust files read access without
group or other write access. Compose file secrets preserve host file permissions.
[Docker file secret permissions](https://docs.docker.com/reference/compose-file/services/#secrets)

| Relative path | Container UID | Content |
| --- | --- | --- |
| `ingress/appsettings.Production.json` | 16541 | JSON object with only `DC_SERVER_PFX_PASSWORD` |
| `ingress/server.pfx` | 16541 | Ingress HTTPS leaf and chain with private key |
| `ingress/pgpass` | 16541 | PostgreSQL passfile with an exact host/database/login entry for `dc_ingress_login` |
| `control/appsettings.Production.json` | 16542 | JSON object with only `DC_CONTROL_PFX_PASSWORD` |
| `control/server.pfx` | 16542 | Control HTTPS leaf and chain with private key |
| `control/pgpass` | 16542 | Corresponding exact entry for `dc_control_login` |
| `worker/pgpass` | 16543 | Corresponding exact entry for `dc_worker_login`, for the optional overlay |
| `trust/gateway-ca.pem` | ingress read access | Approved gateway client CA |
| `trust/oidc-ca.pem` | control read access | Approved HTTPS issuer CA |
| `trust/postgres-ca.pem` | database client read access | Approved PostgreSQL server CA |

Use separate certificates and passfiles. The Compose environment contains
connection settings and passfile paths. Keep passfile content and PKCS#12
passwords out of dotenv, shell history, command lines and rendered deployment
reports. The container uses ASP.NET's production settings file at its default
content root. The optional worker reads the PostgreSQL password directly through
Npgsql's passfile support. [Npgsql connection settings](https://www.npgsql.org/doc/connection-string-parameters.html)

## Export pilot candidate images

From the approved Git commit, use an existing Buildx builder that supports
the OCI exporter and the selected platform. Choose exactly one HIS route
and add `--enrollment` and `--operator` for the corresponding site services.

```bash
python3 -B ops/production/build-pilot-images.py --route relay --platform linux/amd64 \
  --builder site-builder --enrollment --operator --output /protected/device-connect-candidate
```

The command exports OCI archives from committed files. It verifies each image's
platform and source revision label and checks that the SBOM and SLSA provenance
statements reference that image's digest. After all exports pass, it writes
`pilot-image-inventory.json` with the Git revision, platform, OCI digests and
archive SHA-256 values. Review the artifacts and use the approved signing and
publication process before configuring registry digests for deployment.
[Docker OCI exporter](https://docs.docker.com/build/exporters/oci-docker)
[Docker attestation storage](https://docs.docker.com/build/metadata/attestations/attestation-storage/)

## Render and launch in an approved site

The commands below assume operator authorization for the site and correctly
provisioned external resources. Render privately before starting services.

```bash
set -euo pipefail
site=/etc/device-connect/site.env
docker compose --env-file "$site" -f ops/production/compose.yaml config --quiet
docker compose --env-file "$site" -f ops/production/compose.yaml config --format json \
  | python3 ops/production/verify-plan.py
docker compose --env-file "$site" -f ops/production/compose.yaml up -d
```

After verifying the independent signed parser package and configuring the
runtime, add `-f ops/production/compose.worker.yaml` to all three commands.
The parser operator stages an ACL-protected runtime socket, the launch nonce and
a `deployments.json` approved for that exact package. Use the existing
`Cloud.Worker` deployment records with `pluginId`, `packageVersion`,
`manifestSha256`, `packageSha256`, `socketPath` and `nonceFile`. Set paths
under `/ipc`, allow the worker's dedicated group 16530 to connect, and give
directory/config/nonce write access exclusively to the approved parser runtime
or installer identity. The worker's mount is read-only. Install and run the
parser separately from the cloud worker under the approved local release
mechanism. Use a new scoped identity and independently reviewed overlay for
additional facilities.

Test both local HTTPS listeners using approved CA material and a deliberately
scoped probe. Ingress `/health/live` still requires a client certificate.
An HTTP 204 on `/health/live` reflects process liveness. Probe the private
database, OIDC discovery and a scoped application read separately before
accepting traffic. Verify that requests with an unrelated gateway, token,
issuer, audience or revoked credential fail, and test that a container cannot
reach another service plane or an unapproved egress destination. A worker
requires an observed successful parser handshake and one leased synthetic
record result before dependent workflows are enabled.

## Opt in to V2 capture

Use `ops/production/compose.capture.yaml` with the base Compose file for
the private V2 capture plane. It enables ownership freshness, issuance,
and capture with a separate facility-scoped capture worker. The originating
operator can retrieve command status and approved results and cancel a
request before gateway acceptance and before its deadline. The worker's
dedicated network needs PostgreSQL and DNS only. Use the capture overlay
in place of the V1 parser-worker overlay for this deployment.

Apply the V2 schema before preparing the separate worker login. On the
approved DBA host, use the same maintenance connection and protected
passfile as for the baseline.

```bash
set -o pipefail
python3 ops/migration-batch.py --private-capture | psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance'
psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance' -f ops/production/capture-roles.sql
```

Provision the worker credential, enable `dc_capture_worker_login`, and
grant that login only its approved tenant and facility through
`dc.worker_scope_grant`. Configure the exact approved worker actor and
parser deployment in the capture fields of the site environment file.
The capture worker mounts the existing isolated parser runtime directory
read-only. The parser process owns the socket and nonce. Give group 16531
read and connect access, with no write access to parser code or configuration.
The worker reads `/ipc/deployments.json` with the approved plugin ID,
package version and digests, and the socket and nonce paths under `/ipc`.

Add these files below the existing protected `DC_PROD_SECRET_ROOT`.
Place the corresponding public signing certificates in the gateway's
approved trust configuration according to the site enrollment process.

| Relative path | Container UID | Content |
| --- | --- | --- |
| `ingress/ownership-signer.pem` and `ingress/ownership-signer.key` | 16541 | Approved ownership freshness certificate and private key |
| `control/capture-signer.pem` and `control/capture-signer.key` | 16542 | Separate approved capture command certificate and private key |
| `capture-worker/pgpass` | 16544 | PostgreSQL passfile for `dc_capture_worker_login` |

Add `-f ops/production/compose.capture.yaml` to the render and launch
commands above. The plan guard checks the exact flag combination,
separate signing files, dedicated worker role and read-only parser mount.
For an existing V2 capture deployment, apply the same checksum-tracked
migration batch before restarting Control with the updated overlay.
Provision `capture:request` for the approved operator and facility.
The existing disposable operator check can be run with
`DC_TEST_CAPTURE_OPERATOR_COMMANDS=1 ./scripts/test-build-02.sh capture-worker`.
It uses the reference parser and a separate test database.

The shipped capture parser covers the synthetic reference profile.
Qualifying the actual instrument, parser package and site HIS route
requires separate evidence. This overlay enables the capture plane.
Enabling a receiving route requires its own deployment and verification.

## Opt in to the private relay API

For a site that selects private relay delivery, add
`ops/production/compose.relay.yaml` alongside the base and V2 capture
Compose files. The API uses a dedicated database login and external
network. Its only host listener is loopback port 18445. The site TCP
proxy must allow only the approved relay uplink and preserve end-to-end
mTLS at the API. Keep the cloud API network isolated from the destination
HIS network. The relay process runs on the authorized site host that has
both approved network paths.

After the capture setup, apply the relay and correction migrations and
provision the relay login using the controlled DBA connection.

```bash
set -o pipefail
python3 ops/migration-batch.py --private-relay \
  | psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance'
psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance' -f ops/production/relay-roles.sql
```

Before enabling the login, provision its independent password and
allowlist its network connection to PostgreSQL. Set the relay image
digest and dedicated network in the site environment file.

| Relative path | Container UID | Content |
| --- | --- | --- |
| `relay/appsettings.Production.json` | 16545 | JSON object with only `DC_RELAY_SERVER_PASSWORD` |
| `relay/server.pfx` | 16545 | Relay API HTTPS leaf and chain with private key |
| `relay/pgpass` | 16545 | PostgreSQL passfile for `dc_relay_login` |
| `trust/relay-client-ca.pem` | Relay API read access | Approved relay client-authentication CA |

Render the three Compose files with the same site environment and run
the plan guard before launching. Provision the authorized relay
certificate fingerprint, exact destination and enabled route, current
grant epoch, and independent HIS application receipt signer. The relay
overlay enables the read-only route event view for operators with the
facility's `relay:read` grant. Enable `--relay-status` when generating
the operator console for this site. Give the
correction source and technical reviewer their separate grants. The
correction API remains gated by the authenticated predecessor receipt,
a live private route and manual approval. The
[private reference receiving runbook](../build-04/RELAY_PRIVATE_REFERENCE.md)
describes the synthetic Save and recovery evidence. Qualify the site's
actual receiving adapter, signed application receipt and ambiguity
workflow independently before sending live results.

## Stage the site-side reference relay

Use `ops/production/compose.relay-site-reference.yaml` as a separate
deployment on an authorized Linux site host. It runs the existing
synthetic reference relay. Set the digest and distinct uplink and receiving
network names using `ops/production/relay-site-reference.env.example`.
Apply the site's outbound allowlists to both networks and keep them
separate from the cloud API deployment network.

Prepare a protected configuration directory and a separate private
journal directory before rendering. Give the relay identity, UID 16546, mode 0700 access to both directories. Place the exact `relay.json`,
the separate cloud and target CA and client credential bundles, and the
32-byte journal key in the configuration directory with access only for
that identity. Keep the receiving application's signing key exclusively
with the receiving application. Configure `stateDirectory` as `/data`
inside the container and pin the approved target certificate and
application receipt signer in the relay configuration. Keep the journal
key and retained journal available for approved restore and reconciliation.

```bash
set -euo pipefail
site=/etc/device-connect/site-relay-reference.env
relay=(docker compose --env-file "$site" -f ops/production/compose.relay-site-reference.yaml)
"${relay[@]}" config --format json | python3 ops/production/verify-plan.py --site-relay-reference
"${relay[@]}" run --rm --no-deps relay_site_reference --check-config /configuration
"${relay[@]}" run --rm --no-deps relay_site_reference --check-route /configuration
```

The offline preflight reads the protected files, checks the configured
scope, pins and certificate validity, and returns before opening the SQLite
journal or connecting to either endpoint. The route check then makes two
read-only calls to the cloud Relay API over mTLS. It confirms the exact
tenant, facility, destination, relay ID and grant epoch even when the feed
is empty. It prints only the readiness outcome and leaves the journal
untouched. The remote HIS chain and signed receiving outcome require the
separate [private reference journey](../build-04/RELAY_PRIVATE_REFERENCE.md).
The reference relay accepts only synthetic configuration and the reference
HTTPS target contract. Qualify a site adapter against the approved HIS
contract before routing actual pilot results.

## Backups, recovery and operational data

The site DBA owns encrypted PostgreSQL base backups and protected WAL
archiving/PITR. Keep backup storage, encryption recovery keys and restore access
separate from the runtime logins and service host. Include schema/version
ledger, immutable source and receipts, job leases/fences, revisions, outbox and
audit after verifying that the configured PostgreSQL role/policy preserves all
scopes. When separately enabling optional integrations, include immutable
object versions, key material under the approved backup policy, relay cursors,
application receipts and uncertain delivery states in the restore plan. Record
recovery points and retention horizons per failure domain.

Rehearse restoration into a new isolated environment with outbound delivery
blocked. Reconcile acknowledged source identities and hashes, each committed
receipt, pending jobs, current fences and downstream confirmations before
enabling replay or authorizing cleanup. Hold missing versions and uncertain
external outcomes for operator review. Keep intact backups available during
repair. Measure the recovery point and time on the approved dataset. The design
targets an RPO of at most 15 minutes and an RTO of at most four hours for the
declared rehearsal scope. These are targets awaiting site evidence.
[PostgreSQL PITR](https://www.postgresql.org/docs/current/continuous-archiving.html)

The container configuration keeps bounded local logs and warning-level app
output. Collect approved operational counters, finite error codes, process
state, queue ages and storage levels through the site's redacted pipeline.
Restrict raw fallback logs to the service operators. Exclude authorization
headers, request bodies, OIDC tokens, endpoint credentials, certificate keys,
raw artifact contents, device identifiers and patient data from exported
diagnostics. Keep protected application audit and evidence separate from
operational logs and apply the site's independently approved access and
retention policy.

Verify secret rotation with a controlled recreate of only the affected app
container so it reopens file-mounted credentials. Plan coordinated DB password
cutover and short-lived previous deployment handling with the site DBA. For
rollback, use a signed previously approved image compatible with already
applied migrations. Preserve evidence and recorded receipt state. A destructive
schema downgrade requires a separate prepared restore and reconciliation.

## Private operator console

The standalone browser profile uses the Control network and a separate Nginx
container. The console includes operations, technical review and delivery.
Enable capture review or relay status only when the matching Control APIs are
enabled for the site. The site HIS still initiates clinical capture through its
approved integration.

Build the console image with `ops/web/Dockerfile`, publish it to the approved
registry, and record its immutable digest in a copy of
`ops/production/operator.env.example` outside the checkout. Keep its secret root
and Control network aligned with the existing cloud deployment. On that
network, the base profile's `control` service resolves on port 8444.

Register a public authorization-code client on the same Keycloak issuer as
Control. Set PKCE to S256 and enter the exact operator HTTPS origin as the Web
Origin, with the exact root URL (including its trailing slash) as the login and
logout redirect. Use the Control audience mapper and the approved operator
scopes and facility claims. The browser must trust the site TLS chain for both
the console and Keycloak.

Generate into a fresh directory. Use the DNS name on the Control server
certificate, the exact issuer and the site's facility UUID.

```bash
python3 ops/production/render-operator.py \
  --operator-host operator.device-connect.invalid \
  --control-tls-name control.device-connect.invalid \
  --issuer https://sso.device-connect.invalid/realms/device-connect \
  --client-id device-connect-operator \
  --facility-id 01234567-89ab-4def-8123-456789abcdef \
  --output /etc/device-connect/operator-config
```

Mount the console leaf and key from `operator/server.pem` and
`operator/server.key` under the secret root, and the independent trust chain
for Control from `trust/control-ca.pem`. Grant UID/GID 16543 read access to
those files and the generated configuration. Keep the private key restricted
to the approved operators and the service account. Compose file-backed secrets
use the host file's permissions. Expose the loopback listener through the
approved private TLS pass-through for the console hostname.

```bash
operator=(docker compose --env-file /etc/device-connect/operator.env -f ops/production/compose.operator.yaml)
"${operator[@]}" config --quiet
"${operator[@]}" run --rm --no-deps --entrypoint nginx operator -t -c /configuration/nginx.conf
"${operator[@]}" up -d
./scripts/test-private-operator.sh \
  https://operator.device-connect.invalid /path/to/operator-ca.pem \
  https://sso.device-connect.invalid/realms/device-connect
```

After the anonymous smoke check, use the approved pilot account to sign in
and confirm that only its assigned facility and scoped views are reachable.
Use the site validation procedure to exercise any approval or delivery write.

Operations shows alerts for held acquisition, stopped or uncertain delivery,
recorded application rejection, and uncertain capture where the corresponding
counts are available. These are current facility console observations. Use
`--max-pending-age-seconds` with the approved pilot threshold to warn when
the oldest pending or processing V1 acquisition or V2 capture reaches that
age. The V2 parser summary shows pending, processing and held records
separately, without counting completed history. Set `--max-delivery-age-seconds`
separately for the oldest unconfirmed V2 delivery. The direct view measures
pending or in-flight events. The relay view also covers events awaiting
handoff. Terminal receipts and unavailable counts do not trigger this alert. Verify with a synthetic hold and stalled
delivery, confirm the console updates within its refresh interval, and verify
that unavailable source counts are shown as unavailable. An uncertain outcome
requires reconciliation with the receiving application before any retry.
The Relay route view shows the grant validity window next to the delivery
evidence. An expired, missing, inactive or future grant is shown separately
from the backlog. Historic confirmed application receipts remain visible.

Run the deterministic alert checks with
`node --disable-warning=ExperimentalWarning --experimental-strip-types --test apps/web/test/operation-alerts.test.mjs`
on Node.js 22.12 or later.

## Stage one private direct HIS route

Use this option for an approved HIS receiver reachable on a private IPv4
address from the cloud. The dispatcher initiates HTTPS connections to the
exact approved address and port. Its own dedicated network needs egress only
to that receiver, the private database and the approved resolver. Configure
that policy at the site network boundary. The dispatcher publishes no port.
Use the private relay profile for a receiver that requires outbound-only site
access.

Apply the schema in a dedicated site deployment. The direct migration includes
the relay schema dependency. It does not start a relay service.

```bash
python3 ops/migration-batch.py --private-direct | psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance'
psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance' -f ops/production/direct-roles.sql
```

The DBA grants `dc_dispatcher_login` the authorized tenant and facility in
`dc.worker_scope_grant` and provisions its credential through the site secret
manager. Record the approved direct destination, its exact HTTPS origin and
webhook key ID, and the direct route with the HIS application signing
certificate in the facility. The HIS needs its own destination-scoped identity
to fetch the published result and report the separately signed application
receipt. Verify that the site HIS implements the corresponding contracts
before enabling the route.

Put these files under the protected secret root. Restrict the webhook key and
database passfile to UID 16547 with mode 0400 or 0600.

| File | Contents |
| --- | --- |
| `dispatcher/pgpass` | Dedicated dispatcher database credential |
| `dispatcher/webhook.key` | Approved route's HMAC key bytes |
| `dispatcher/receiver-ca.pem` | Approved trust root for the receiver HTTPS chain |
| `dispatcher/routes.json` | Single approved route grant, using the format below |

```json
[
  {
    "tenantId": "01234567-89ab-4def-8123-456789abcdef",
    "facilityId": "11234567-89ab-4def-8123-456789abcdef",
    "destinationId": "21234567-89ab-4def-8123-456789abcdef",
    "captureDirectRouteId": "31234567-89ab-4def-8123-456789abcdef",
    "origin": "https://receiver.device-connect.invalid:8443",
    "approvedIp": "10.128.10.12",
    "keyId": "pilot-direct-01",
    "keyPath": "/run/secrets/dispatcher_webhook_key",
    "rootPath": "/run/secrets/dispatcher_receiver_ca",
    "receiverLeafSha256": "<64 lowercase hexadecimal digits for the approved receiver HTTPS leaf DER>"
  }
]
```

The receiver certificate must pass chain and hostname validation and match the
pinned leaf digest. A receiver certificate rotation requires a reviewed pin
update and dispatcher restart. Disable the route promptly if the receiver,
certificate, signing key or grant becomes untrusted. Keep the HTTPS leaf and
application signing certificate under their separate approved controls.

Use the approved `DeviceConnect.Cloud.Dispatcher` build from `ops/Dockerfile`.
Set `DC_PROD_DISPATCHER_IMAGE` to the published digest and set the dispatch
network in the protected site environment. With the route authorized, verify
the render and run the read-only preflight before starting the dispatcher.

```bash
direct=(docker compose --env-file "$site" -f ops/production/compose.yaml \
  -f ops/production/compose.capture.yaml -f ops/production/compose.direct.yaml)
"${direct[@]}" config --format json | python3 -B ops/production/verify-plan.py
"${direct[@]}" run --rm --no-deps dispatcher --verify-private-direct /run/secrets/dispatcher_routes
"${direct[@]}" up -d
```

The preflight verifies the local grant and matches the active route, destination,
origin and key ID in the scoped database. The live synthetic site capture must
still prove receiver TLS, application commit and receipt. Use the
[direct reconciliation check](../build-04/DIRECT_RECEIVING_WORKSPACE.md#reconcile-direct-delivery-in-the-operator-console)
for that receipt. Operations shows scoped direct delivery counts and alerts on
uncertainty, stopped delivery and signed rejections. The count is reported
as unavailable if the relevant schema or read permission is missing, and as
over the summary limit when there are more than 10,000 scoped events.

If the direct destination is configured while the direct Control feature is
disabled, technical approval returns `CAPTURE_DIRECT_ROUTE_UNAVAILABLE` and
the approval transaction rolls back. Reconcile the selected deployment and
route configuration before attempting approval again.

## Stage private Windows gateway enrollment

Build the approved `DeviceConnect.Cloud.EnrollmentApi` image with
`ops/Dockerfile`. Add the immutable image digest, dedicated enrollment
network, HTTPS Keycloak issuer and exact enrollment audience to the protected
site environment. Provision the enrollment network to reach only PostgreSQL,
the approved identity provider and the site resolver. Use the approved
private TCP pass-through to loopback port 18447 for Windows gateways and
authorized enrollment operators. The pass-through preserves the client's
certificate for renewal.

Apply the direct or private capture migration batch for the chosen site
deployment. Both include the scoped enrollment function required by the
native Windows client. Then provision the enrollment service role.

```bash
psql -X -v ON_ERROR_STOP=1 'service=dc-maintenance' -f ops/production/enrollment-roles.sql
```

The site's credential manager provisions `dc_enrollment_login`. The DBA
assigns exact facility enroll or revoke grants to authorized OIDC subjects
using the enrollment provisioner table. Keep the enrollment audience separate
from the ordinary Control audience.

| File under the protected site secret root | Contents |
| --- | --- |
| `enrollment/server.pfx` | Approved enrollment service HTTPS leaf and chain |
| `enrollment/issuer.pfx` | Dedicated RSA gateway client signing CA with its private key |
| `enrollment/appsettings.Production.json` | JSON containing only `DC_ENROLLMENT_TLS_PASSWORD` and `DC_ENROLLMENT_ISSUER_PASSWORD` |
| `enrollment/pgpass` | Dedicated enrollment database credential |
| `trust/enrollment-oidc-ca.pem` | Approved CA for the enrollment identity provider |
| `trust/gateway-ca.pem` | The corresponding public client CA used by ingress |

Restrict the private files to the enrollment service UID 16548 and the
authorized secret manager. The Windows trust package binds the exact TLS leaf,
its approved issuer, the matching gateway client CA, and the intended tenant,
facility and gateway. Use the site's approved provisioning channel to obtain
the initial grant and activate the exact signed assignment.

Include `compose.enrollment.yaml` alongside the same Compose files used
by the selected site deployment. The example below shows capture with
enrollment.

```bash
enrollment=(docker compose --env-file "$site" -f ops/production/compose.yaml \
  -f ops/production/compose.capture.yaml -f ops/production/compose.enrollment.yaml)
"${enrollment[@]}" config --format json | python3 -B ops/production/verify-plan.py
"${enrollment[@]}" up -d
./scripts/test-private-enrollment.sh \
  https://enrollment.device-connect.invalid /path/to/enrollment-server-ca.pem
```

The smoke script checks HTTPS, database function availability and permissions,
and anonymous grant, revoke and malformed scoped redemption boundaries.
Site acceptance also requires an authorized Windows redemption, exact
lost-response retry, activation of the signed assignment, renewal, and
revocation on an isolated test gateway. Keep those records with the
[Windows enrollment evidence](../build-02/ENROLLMENT.md). Use the dedicated
[operator CLI commands](../build-02/ENROLLMENT.md#issue-and-revoke-grants-from-the-operator-cli)
for the approved issue, renewal and revocation roles.


## Check the selected pilot deployment

Run the same preflight against the chosen private route and protected site
environment. Specify `--enrollment` when deploying that service on this host.

```bash
python3 -B ops/production/verify-pilot.py --route relay   --site-env /etc/device-connect/site.env --enrollment
```

After starting the chosen stack, add the exact Docker Compose project name
to verify the running images. The checked-in private cloud models default to
`device-connect-private`.

```bash
python3 -B ops/production/verify-pilot.py --route relay --site-env /etc/device-connect/site.env \
  --running-project device-connect-private --running-evidence /protected/pilot-running-images.json
```

The read-only check requires one running container for each service in the
selected profile. It compares each container's immutable image reference and
actual image ID against the local image for the configured digest. It refuses
stopped, unexpected, unhealthy or changing containers. The report records
the selected route, timestamp, image references and IDs. It excludes
container IDs, environment variables and secret mounts. Add
`--expected-source-revision` with the commit from the reviewed inventory
to require the same revision label on every inspected image. When the
candidate inventory includes the operator console, add
`--operator-env /etc/device-connect/operator.env` and
`--operator-running-project device-connect-operator` to check its image in the
standalone project and include it in the same evidence file. Docker health is
`null` when the image has no health check. Collect HTTPS, HIS receipt and
other end-to-end checks separately.

After the approved database migration, add
`--pg-service dc-maintenance` to read the live migration ledger. The command
uses a read-only transaction over verified TLS and compares the recorded
SHA-256 checksums with the selected route's checked-in manifest. It reports
missing or mismatched migration names. This check does not apply migrations
or start containers. Add live enrollment, Windows acquisition, independent
HIS receipt and recovery evidence during site acceptance.


### Match the Windows and cloud release evidence

After the [Windows preflight and installer rehearsal](../../README.md#windows-pilot-handoff)
and the live cloud image check, compare the reports with the reviewed OCI
inventory. Supply the final installed Windows version and the signer thumbprint
from the site release approval. If the run includes an upgrade, the check
matches the upgraded candidate.

```bash
python3 -B ops/production/check-pilot-release-evidence.py --version 0.2.1 \
  --expected-windows-signer "$APPROVED_WINDOWS_SIGNER_THUMBPRINT" \
  --image-inventory /protected/device-connect-candidate/pilot-image-inventory.json \
  --running-evidence /protected/pilot-running-images.json \
  --windows-preflight /protected/windows-pilot-preflight.json \
  --windows-installer /protected/windows-installer-evidence.json
```

A passing report establishes consistency across the supplied files for the
selected cloud services and Windows candidate. If the OCI inventory includes
the operator console, its separate running project must also be verified.
Keep the source evidence in
the approved store and collect the separate instrument, HIS, load and
recovery records for pilot acceptance.

### Measure one site load rehearsal

Use one approved V2 assignment generation, one HIS route and a controlled
synthetic batch. Record the window in UTC from the cloud database clock
and count the original captures independently. After the end of the window
and the planned drain time, supply a protected JSON selector with
`tenantId`, `facilityId`, `routeId` and `assignmentId` as canonical UUIDs,
`generation` as an integer, `windowStartUtc` and `windowEndUtc` as
`YYYY-MM-DDTHH:MM:SSZ`, the positive integer `expectedCaptures` and
`maxP95ReceiptMs`. Set the p95 target from the pilot acceptance plan.

```bash
python3 -B ops/production/verify-pilot.py --route relay --site-env /etc/device-connect/site.env \
  --pg-service dc-maintenance --load-scope /protected/pilot-load-window.json \
  --load-evidence /protected/pilot-load-report.json
```

Use `--route direct` for the direct integration. The report counts V2 captures
the cloud accepted in the half-open window and follows their original
publication to the selected route's recorded HIS receipt. It reports
missing confirmations, multiple events, capture rate, and p50, p95, p99 and
maximum receipt latency in milliseconds. An incomplete batch or missed p95
target returns a failure and retains the aggregate report. The latency starts
at cloud acceptance, so keep separate Windows timing and independent HIS
evidence for the complete workflow. The report contains no results, raw IDs,
or receipt bodies.

The disposable direct Save and rejection rehearsals and the private relay
Save rehearsal reuse these load and restore queries. They check the actual
synthetic application's receipt and verify that a rejection fails to produce
confirmation or latency evidence.

### Compare an approved receipt after a database restore

Before the approved recovery point, prepare a protected JSON selector for
one confirmed synthetic capture from the selected site. Supply the canonical
`tenantId`, `facilityId`, `routeId` and `eventId` UUIDs from that test record.
Save the source evidence after the HIS has recorded its signed application
receipt.

```bash
python3 -B ops/production/verify-pilot.py --route relay   --site-env /etc/device-connect/site.env --pg-service dc-maintenance   --event-scope /protected/rehearsal-event.json   --export-evidence /protected/original-receipt-evidence.json
```

After restoring into the isolated recovery environment, configure a distinct
approved libpq service for the restored database. Use the same selector and
saved reference file. Keep outbound delivery blocked during reconciliation.

```bash
python3 -B ops/production/verify-pilot.py --route relay   --site-env /etc/device-connect/site.env --pg-service dc-isolated-restore   --event-scope /protected/rehearsal-event.json   --compare-evidence /protected/original-receipt-evidence.json
```

Use `--route direct` for the direct HIS path. Both reads check the migration
ledger first. The selected event check compares the original capture and
receipt UUIDs, profile and representation digests, and fingerprints of the
signed application evidence. The relay check also ties the receipt to the
durable handoff. Retain the protected report with the independent HIS
evidence and recovery timings. The result covers the selected confirmed
capture. Continue the site's separate pending-work and backup review before
authorizing any replay.


For a quiesced Windows and cloud replay rehearsal, add `--pending-work` to
both the export and compare commands. The same read-only database snapshot
then includes counts and aggregate digests for unresolved parser jobs,
capture commands, delivery attempts, ownership grants and assignment
fences. These hashes include persisted lease and attempt state without
disclosing lease tokens, source payloads or signature bytes. Compare
before starting services on the restored database so lease transitions
and fresh delivery do not change the baseline. Review any differences
against the chosen recovery point and independent HIS records before
authorizing replay.

The verifier names any pending-work groups that differ without printing their
rows. The separate `bash ops/production/test-pilot-restore-sql.sh` rehearsal
creates a disposable local PostgreSQL 18 cluster, applies the direct and relay
migration profiles, and exercises the checked-in SQL across a dump and restore.
It checks that a missing capture yields no receipt, a foreign tenant sees no
assignment fence, and changing the restored sequence changes the fingerprint.
Set `DC_TEST_POSTGRES_BIN` to the PostgreSQL 18 binary directory if needed.
Use the site procedure above for a confirmed receipt and production recovery
evidence.
