# Private reference plugin catalog

The catalog accepts the existing signed Linux reference parser packages.
Publisher trust is scoped to one tenant and facility and binds the uploader,
publisher ID, code-signing certificate fingerprint, private root, and bounded
revocation snapshot. The verifier checks the existing package manifest, archive
inventory and file hashes and a separate detached CMS signature over the exact
catalog descriptor. The descriptor binds metadata and dependencies to both the
manifest and immutable ZIP. The catalog never executes package contents.

Use the dedicated `dc_catalog` DB role via an independent login. Apply migration
013 after the Build 02 migrations, then start the catalog through
`ops/compose.catalog.yaml`. Provide `DC_CATALOG_DATABASE`,
`DC_CATALOG_BIND_ADDRESS`, `DC_CATALOG_PORT`, `DC_CATALOG_PFX`,
`DC_CATALOG_PFX_PASSWORD`, `DC_OIDC_AUTHORITY`, and `DC_OIDC_AUDIENCE` through
the deployment runtime configuration. The reference overlay reads
`.dev/catalog/runtime.env` and mounts that directory read-only. Use the normal
issuer trust store or `DC_OIDC_CA` with the same fixed HTTPS issuer. Use
`DC_CATALOG_GATEWAY_CA` only when enabling certificate-authenticated gateway
downloads. The public operations and immutable ZIPs stay on authenticated HTTPS.

Use `GET /api/v3/catalog/packages` for searchable paged metadata. Supply
`q`, `platform`, `limit` and the returned `after` cursor as needed. Select an
enrolled facility with `facilityId` when the token subject has multiple
qualifying memberships. The DB resolves tenant and facility from that verified
issuer and subject. Detail, review, decisions and downloads also require the
exact platform query parameter. ZIP download requires the exact `sha256`
query parameter, supports byte ranges and returns the archive digest as an ETag.

Submit the multipart files `archive`, `descriptor`, and `signature` via
`POST /api/v3/catalog/packages`. A successful submit creates a draft. An
independent review actor can read the draft through its `/review` route and
record versioned decisions through its `/decisions` route. Review scopes
separate scan, test, approve, publish and revoke authority. Scan and test
decisions attest the approved report digest from the exact manifest. The
service does not run a scanner or package during submission. Keep the
independent review evidence in the organization's controlled build system.
Scan and test approvals for reference packages confer simulator certification
only. They grant no authority to operate real equipment.

Gateway download at `/api/v3/catalog/gateway/packages/{packageId}/{version}/archive`
requires the gateway's own enrolled client certificate and an unexpired,
digest-specific DB grant. Catalog and publisher revocation or an unavailable
dependency affects future metadata visibility and authorized downloads. An
offline gateway may retain previously authorized files until its own local
trust expiry and remains subject to its separate runtime activation policy.

The preflight endpoint checks exact published identity, dependency trust,
platform and host SDK range. It reports the signed profile and host attestation
requirement until an authorized rollout service records real readiness.
Catalog publication and delivery do not activate code. Physical-device
qualification, runtime containment and rollout evidence are separate gates.

For an existing disposable reference deployment, apply
`./scripts/migrate.sh --build-03`, run `python3 -B ops/catalog/setup.py`,
then `./ops/catalog/seed.sh` after the regular synthetic actors are seeded.
Start the service with the catalog overlay. For browser access, prepare the
web overlay with `--catalog` before the first Keycloak realm import. The seed
grants the existing synthetic facility A operator metadata access. Publication
requires separate provisioned uploader and review authority.
