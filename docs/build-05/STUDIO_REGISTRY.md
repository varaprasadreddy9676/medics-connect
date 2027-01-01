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
matching reference parser package and mapping. Persistent input accepts
approved synthetic source identifiers and structured reference capture bytes,
or the fixed malformed fixture `DC2|BAD=synthetic` with a trailing newline.
Only synthetic numeric expected observations are stored.

A version's author, reviewer, publisher, and deployment handoff actor are
distinct. The publisher supplies a configured signing certificate and private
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
