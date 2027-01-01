# Manual reference Studio

The manual fixture engine accepts a typed synthetic reference draft and a
bounded fixture set. It requires the exact independently supplied and
approved reference parser identity. Drift in package, manifest or mapping
version holds the draft. A draft selects the presentation order of the
two explicit source fields. The validated source field determines laterality.
The reference source supplies no measurement unit.

The engine verifies the exact bytes against the fixture digest, parses with
the existing reference frame codec and checks the typed output and disposition.
It retains lexical decimal strings and their scale. Malformed and non-final
fixtures produce bounded outcome codes. The deterministic lock hashes the
canonical draft only. The fixture report separately records each original
digest and whether its exact expected output matched.

Every successful preview is a draft. A separate authorized publication and
activation workflow must bind the exact lock, fixture proof, device, site and
destination. The preview cannot sign packages, deploy configurations, invoke
devices or send samples to an external provider. This component has no model
key or network dependency. Hosted authoring and deployment evidence remain
separate from fixture-engine verification.

## Web preview

Prepare the synthetic capture and web overlays, with `--studio` on
`ops/web/setup.py` before realm import. After capture seeding, run
`./ops/studio/seed.sh` to grant facility permissions and register the exact
checked-in fixture bytes. Start control with `ops/compose.studio.yaml` added
to the capture and web overlays. Use the existing synthetic operator for
facility A.

Open Integration Studio and provide the exact profile lock digest from
`.dev/capture/fixture.json`. The [synthetic fixture array](../../contracts/fixtures/studio-reference-fixtures.v1.json)
matches the right-first reference mapping. Enter a draft profile ID
beginning with `dc.profile.`, then run the preview. Changing observation
order without updating expected fixture output shows a mismatch.

The scoped API is `GET /api/v1/studio/reference-profiles/{lockSha256}` and
`POST /api/v1/studio/reference-preview`. Both require an authorized human
membership with `studio:preview`, and verify current approval of the selected
reference parser within that facility. The POST body contains
`schemaVersion: "1.0"`, `referenceProfileLockSha256`, `draft` and
`fixtures`. Requests are limited by the control plane's 16 KiB request limit.

The optional suggestion interface is disabled without a configured provider
and an approved per-actor reservation. A suggestion can choose the first
field from a fixed pair and must return a matching bounded reason code.
The interface sends only a synthetic profile-family label, available field
names and fixture count. Samples and their digests, identities, site
identifiers and credentials stay local. The returned suggestion runs the
same fixture comparison and remains a draft for human review. The host-approved synthetic digest list applies to
provider-assisted drafts as well. Actual provider
and durable quota wiring require explicit deployment configuration.
