# V2 enrollment and renewal

The dedicated HTTPS enrollment service exposes three routes under `/api/v2/enrollment`. Machine-readable schemas in `contracts/jsonschema` define the grant, redeem, revocation and response bodies.

| Route | Authority | Result |
| --- | --- | --- |
| `POST /grants` | Bearer audience for enrollment, `enrollment:issue` scope, and an active provisioner row for the exact site | 201 with one-use code, nonce and expiry |
| `POST /redeem` | One-use code plus new private-key proof. Renewal also requires the reserved previous certificate on the TLS connection. | 200 with exact client certificate and effective scope. An exact request replay returns the stored response. |
| `POST /revoke` | Enrollment bearer audience, `enrollment:revoke` scope, and active site revoke grant | 204 for the exact managed certificate |

Device code flow or Authorization Code with PKCE belongs to the approved enrollment identity provider and operator application. The API establishes authority from the validated issuer and subject plus a database provisioner row. It never creates a role or broad site access from the request alone.

A grant expires in five minutes. Deliver its bearer code and nonce through an approved operator-to-gateway channel. For redeem, create a fresh RSA 3072-bit or 4096-bit private key and a DER PKCS#10 request. Sign the UTF-8/ASCII bytes below with RSA PKCS#1 v1.5 and SHA-256 using the private key from the CSR.

```text
dc.enrollment.proof.v2\n
<canonical grant UUID>\n
<grant nonce>\n
<lowercase SHA-256 of exact CSR DER>\n
```

Here `\n` is a single LF byte. `EnrollmentV2.ProofMessage` is the shared implementation. The proof and CSR are standard canonical Base64. The code and nonce are unpadded Base64URL. Retain the exact redeem body temporarily if the response is lost. The API reconciles it for ten minutes after successful redemption. A different request on the same consumed grant receives a conflict. The issued certificate is a non-CA TLS client leaf for the verified gateway identity. CSR-supplied subject and extensions do not grant identity or capability.

Renewal accepts only the current certificate as proof of the prior installation. The previous thumbprint remains valid for at most fifteen minutes, constrained by its own expiry. An authenticated provisioner can revoke an exact managed thumbprint immediately in the database. Overlap does not bypass a V2 ownership or capture grant pinned to a particular certificate. Create the new approved assignment or grant before switching the gateway to the rotated certificate.

The service requires distinct HTTPS and client-signing PFX files. Configure ingress trust with the matching gateway CA public certificate. Keep both private keys outside images and repositories. A synthetic reference may use the explicitly provisioned synthetic gateway CA for issuance and the existing separate TLS service CA for HTTPS. Ingress continues accepting authorized static V1 gateway bindings until their first managed renewal.

Run the synthetic storage and proof test with the disposable launcher `./scripts/test-enrollment.sh` after building Enrollment.Smoke. The launcher starts a socket-only local cluster and removes only its own disposable scratch directory.


## Disposable Compose deployment

Use the private reference project. The overlay starts only the enrollment API plus its PostgreSQL and Keycloak dependencies. It does not require a parser package or a running capture pipeline.

```bash
./scripts/bootstrap-dev.sh
python3 -B ops/enrollment/setup.py
./ops/compose.sh -f compose.yaml -f ops/compose.enrollment.yaml up -d postgres keycloak
./scripts/migrate.sh --build-02
./ops/enrollment/seed.sh
./ops/compose.sh -f compose.yaml -f ops/compose.enrollment.yaml up -d --build enrollment
```

The API is published at `https://localhost:8447/api/v2/enrollment`. The separate `device-connect-enrollment` realm is imported at Keycloak startup on port 8543. It includes an issue-only operator, a revoke-only security operator, and a disposable smoke service account restricted by database policy to the synthetic site A. The generated fixture stores the authorized site, an unused gateway ID for first enrollment, and the identity of a separate static gateway for renewal checks. Its public certificate and private key are under `.dev/enrollment/legacy-renewal`. Existing gateway A and B credentials remain usable on ingress.

For setup automation, use the generated realm and smoke client metadata in `.dev/enrollment/fixture.json` and `.dev/enrollment/smoke-client-secret`. For an interactive device grant, use public client `dc-enrollment-operators` as `enrollment-operator` or `dc-enrollment-security` as `enrollment-security`. Their synthetic passwords remain in private `.dev/enrollment` files. Local HTTPS clients trust `.dev/pki/tls-ca.pem`; no TLS validation bypass is required.

If the same project also uses other optional Build 02 overlays, supply the same Compose files on startup and pass the extra overlay pairs to `ops/enrollment/seed.sh`. To repeat first enrollment for the fixed fixture gateway, use a fresh disposable project instead of deleting or rotating the shared example identities.
