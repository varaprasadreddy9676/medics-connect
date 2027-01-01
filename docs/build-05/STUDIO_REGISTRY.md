# Manual Studio profile registry

Migration `018_studio_registry.sql` adds the manual synthetic profile
registry to the existing `DC_ENABLE_STUDIO_SYNTHETIC` opt-in. Each write is
scoped using the authenticated human's facility membership and requires an
`Idempotency-Key`. The exact replay returns the existing version, decision
or publication. Changing the request under the same key returns HTTP 409.
A new draft receives a new immutable version ID.

| Operation under `/api/v1/studio/profile-versions` | Required scope | Body or behavior |
|---|---|---|
| `POST /` | `studio:draft` | The existing reference preview request with an approved reference profile, draft and fixture set |
| `GET /` or `GET /{id}` | `studio:preview` | Scoped latest versions or the exact evidence, review and publication for one version |
| `POST /{id}/review` | `studio:review` | `schemaVersion`, three-hash `proof`, `approve` and safe `reasonCode` |
| `POST /{id}/publish` | `studio:publish` | `schemaVersion`, exact `reviewId` and the same `proof` |
| `POST /{id}/deployment-authorizations` | `studio:deploy` | `schemaVersion`, `publicationId`, `manifestSha256` and `draftSha256` |

The registry preserves the normalized deterministic draft lock, ordered
synthetic fixture evidence, and the exact replay output. Their SHA-256 values
form the review proof. Preview differences can be saved and independently
rejected. Approval and publication replay the fixture and recheck the active
matching reference parser package and mapping. Use `DC_STUDIO_APPROVED_FIXTURES_FILE`
to point the service to a trusted absolute path containing up to 256 distinct
lowercase SHA-256 digests, one per line. Register only known synthetic fixture
bytes. Preview and Save verify the original bytes against that list in both
capture modes. Missing configuration approves zero fixtures. The reviewer
sees the stored expected and observed fixture values and dispositions,
including their exact decimal scale.

A version's author, reviewer, publisher, and deployment handoff actor are
distinct. Migration `021_studio_handoff_actor.sql` also enforces independent
handoff actors in PostgreSQL. The publisher supplies a configured signing certificate and private
key through `DC_STUDIO_SIGNER_CERT` and `DC_STUDIO_SIGNER_KEY`. Trusted
provisioning grants the exact public certificate fingerprint for the tenant
and facility in `dc.studio_signer_grant`. Publication requires an active
grant and a valid end-entity signing certificate. The published artifact
contains detached CMS signatures for both the exact draft lock and the
manifest binding facility, version, reviewer, publisher and all evidence
hashes. The key is retained by the configured signing process.

The deployment handoff records fresh authorization of the exact publication
for five minutes. The handoff rechecks the current parser and signer
authority. Replaying it preserves the original expiration. This synthetic
review handoff carries no device, assignment or activation authority.
Existing publications remain readable for audit after authority changes.

After the Release build, run the PostgreSQL fixture with
`./tests/Studio.Registry.Smoke/test-studio-registry.sh` in the Build 05
verification batch. It covers scoped denial, owned and altered replay,
fixture differences, separation of actors, absent and unapproved signers,
verification of both exact signatures, deployment scope, signer revocation,
and changed parser grants.

## Disposable browser proof

Use a fresh synthetic workspace. Confirm the Build 02 capture parser
conformance TRX is available before packaging the exact V2 parser approval.
Prepare the web configuration and Studio accounts before Keycloak imports the
realm.

```sh
./scripts/bootstrap-dev.sh
DC_CAPTURE_PLUGIN_TEST_TRX=/absolute/path/to/capture-parser.trx ./scripts/package-capture-parser.sh
python3 -B ops/web/setup.py --studio
python3 -B ops/studio/reference-setup.py

studio_compose() {
    ./ops/compose.sh -f compose.yaml -f ops/compose.web.yaml -f ops/compose.studio.yaml \
        -f ops/compose.studio-reference.yaml "$@"
}
studio_compose up -d --wait postgres
./scripts/migrate.sh --build-05
./ops/studio/seed-reference.sh
studio_compose up -d --build keycloak control web
```

The console binds to loopback port 8448 and Keycloak to loopback port 8543.
The control surface uses the existing loopback port 8444. PostgreSQL stays on
the private Compose network. The Studio fixture mounts its dedicated publication signer and the generated
synthetic fixture digest allowlist into the control service. The fixture seeds the approved
reference parser identity from the staged signed V2 package and adds four
scoped human actors plus an account in a different tenant. The browser
authoring path uses the actual Studio reference preview and registry APIs
without starting an acquisition or release service.

On Linux install NSS `certutil` and the pinned browser dependencies, then
run the browser proof after HTTPS and Keycloak are reachable.

```sh
npm ci --prefix ops/browser
(cd ops/browser && npx playwright install --with-deps chromium)
node ops/browser/studio-reference.mjs
```

The browser uses separate fresh profiles with the generated CA installed, and
allows requests only to the two fixture TLS origins. It signs in through
Keycloak's authorization code flow with PKCE and checks each effective
server-side role. It runs the exact synthetic fixture through preview and
draft, opens the version as another human to review, verifies both published
CMS signatures against the pinned Studio certificate, and requests the
synthetic deployment handoff as the fourth human. The fifth account sees its
own empty registry and receives HTTP 404 for the first tenant's version.
