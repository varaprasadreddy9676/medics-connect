# V2 enrollment and renewal

The dedicated HTTPS enrollment service exposes its routes under `/api/v2/enrollment`. Machine-readable schemas in `contracts/jsonschema` define the grant, redeem, revocation and response bodies.

| Route | Authority | Result |
| --- | --- | --- |
| `POST /grants` | Bearer audience for enrollment, `enrollment:issue` scope, and an active provisioner row for the exact site | 201 with one-use code, nonce and expiry |
| `POST /redeem` | One-use code plus new private-key proof. Renewal also requires the reserved previous certificate on the TLS connection. | 200 with exact client certificate and effective scope. An exact request replay returns the stored response. |
| `POST /redeem-scoped` | Same authentication and proof, with a mandatory `expectedScope` containing the authorized local tenant, facility and gateway IDs. | Same response after migration 016 verifies the expected binding before fresh issuance or retrieval of an existing response. |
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

The scoped route compares the expected tenant, facility and gateway to the grant under the same lock as redemption. A mismatch uses the generic enrollment refusal and leaves the grant available for its authorized binding. An exact request issued through either route can be reconciled through the scoped route for that binding. The checked-in scoped JSON fixture illustrates the request shape and uses inert sample values.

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

For an approved private site, use the
[enrollment deployment profile](../build-06/PRODUCTION_REFERENCE.md#stage-private-windows-gateway-enrollment)
and retain the site's own certificate and OIDC bindings.

## Native Windows service component

The native client requires migration 016 and reads approved enrollment trust from the administrator-owned service configuration directory. The approved deployment supplies `enrollment-policy.json`, `enrollment-https-authority.cer` and `enrollment-client-authority.cer`. The policy binds `schemaVersion`, `origin`, `tenantId`, `facilityId`, `gatewayId`, `httpsAuthoritySha256`, `httpsCertificateSha256`, `clientAuthoritySha256` and the nullable `priorCertificateSha256`. The client checks the HTTPS hostname, CA and exact approved server certificate. It checks the returned certificate against its approved client issuer, gateway and persistent machine key.

Before sending redemption, the service component persists the exact CSR and signed proof under its Windows identity using DPAPI. A retry uses that exact request and requires the original grant again. The state stores digests of the grant code and nonce. An unexpected scope, trust change or conflicting result stays held. A verified credential is ready for activation by an exact signed assignment.

### Install approved enrollment trust

On the installed Windows gateway, prepare a local directory from the site's
approved provisioning channel. Include `enrollment-policy.json` and the
approved DER files `enrollment-https-authority.cer`,
`enrollment-client-authority.cer`, and `enrollment-https-leaf.cer`. Supply
the corresponding certificate SHA-256 digests in the policy. Make any
required intermediate certificates available in the machine trust
configuration before installation.

From elevated PowerShell, run the installed service executable.

```powershell
$Agent = Join-Path $env:ProgramFiles 'Device Connect/Edge/DeviceConnect.Edge.WindowsService.exe'
& $Agent --install-enrollment-trust $ApprovedTrustDirectory
```

The installer checks the configured HTTPS hostname, certificate chain and
exact leaf digest. It writes the public authorities with the protected
service configuration permissions and publishes the policy last. Repeating
the same bundle is safe. The renewal procedure can update the approved prior
certificate fingerprint through the same command. A different site or
changed authority requires the site's supervised reprovisioning procedure.

### Issue and revoke grants from the operator CLI

Use the approved enrollment OIDC device-code client and enrollment API
audience. Set `DC_ENROLLMENT_OPERATOR_ISSUER`,
`DC_ENROLLMENT_OPERATOR_CLIENT_ID`, `DC_ENROLLMENT_OPERATOR_IDP_IP`,
`DC_ENROLLMENT_OPERATOR_IDP_ROOT`, `DC_ENROLLMENT_OPERATOR_API`,
`DC_ENROLLMENT_OPERATOR_API_IP` and `DC_ENROLLMENT_OPERATOR_API_ROOT` to the
site's approved HTTPS endpoints, addresses and trust roots. Use the separate
site roles granted `enrollment:issue` and `enrollment:revoke`.

After building or obtaining the operator CLI, use these operations from the
approved management workstation. The gateway and certificate arguments must be
the selected values for the test or authorized maintenance case.

```sh
dotnet DeviceConnect.Operator.Cli.dll enrollment-issue "$tenant" "$facility" "$gateway" "$new_grant_file"
dotnet DeviceConnect.Operator.Cli.dll enrollment-renew "$tenant" "$facility" "$gateway" "$prior_sha256" "$renewal_grant_file"
dotnet DeviceConnect.Operator.Cli.dll enrollment-revoke "$tenant" "$facility" "$gateway" "$certificate_sha256"
```

Grant issuance reserves a new restricted JSON file before it requests the
grant. The command prints the device-code sign-in instructions and a success
message. The one-use grant remains in the output file. Deliver only a file
from a successful command through the approved operator-to-gateway channel,
before the grant expires. A refused or interrupted command can leave a reserved
output file. If the issue response may have been lost, let the original
grant expire before requesting another. The gateway's exact redemption retry
continues to require the original grant.

For site rehearsal, issue to a disposable gateway and redeem using
`test-windows-enrollment-channel.ps1 -ApprovedGrantFile`. Verify the
issue-only operator receives a refusal when requesting a different
facility or attempting revocation. Use the separate security operator to
revoke the disposable gateway's exact certificate, then check ingress
refuses its next upload. Carry out the renewal and overlap rehearsal with a
separate disposable credential or before revocation.

### Authorized Windows grant delivery

After installing the signed agent and provisioning the approved trust files,
use an elevated local PowerShell session on the Windows gateway. The installed
service executable exposes status and redemption over a separate local
enrollment pipe. Windows grants that pipe to administrators, SYSTEM and the
service identity. The client verifies the pipe owner before sending the grant.
The service creates the nonexportable key and retains the exact protected
request under its own identity.

```powershell
$Agent = Join-Path $env:ProgramFiles 'Device Connect/Edge/DeviceConnect.Edge.WindowsService.exe'
& $Agent --enrollment-status
Get-Content -LiteralPath $ApprovedOneUseGrantFile -Raw | & $Agent --redeem-enrollment
```

Supply the approved `EnrollmentGrantV2` JSON through redirected standard input
from the site's protected delivery channel. Keep the original grant available
for an eligible exact retry if the connection drops. The command returns only
enrollment progress and, once ready, a certificate fingerprint and expiry.
It does not place the grant or key in command-line arguments.

Run `./scripts/test-windows-enrollment-channel.ps1 -ProbeDll $ServiceProbe`
from the installed test host to verify elevated status, native ACL denial and
malformed input refusal. Add `-ApprovedTrustBundle $ApprovedTrustDirectory`
on a disposable installed gateway to verify repeat installation and service
visibility. On an approved disposable gateway with matching trust,
add `-ApprovedGrantFile $ApprovedOneUseGrantFile` to verify redemption and
exact replay of the same certificate. The engineering probe separately
checks the protected state, proof, and signed-assignment binding. The manual
`windows-enrollment` workflow also installs the development service on a
disposable Windows runner. It exercises protected trust installation,
wrong-pin and changed-facility refusal, elevated readiness, native access
denial for a restricted token, and malformed grant refusal. Site grant
redemption and receipt verification use the separately authorized gateway
and enrollment endpoint.

### Activate the enrolled credential

Include the approved facility UUID as `facilityId` in the signed
`assignment.json`, and set `gatewayCertificateSha256` to the exact fingerprint
reported by the service. The signed tenant, facility and gateway must match
the installed enrollment policy. Use the existing approved assignment
installation procedure and restart the service. When ownership is enabled,
the independently signed ownership grant must bind the same facility and
fingerprint.

The Windows worker checks the signed assignment against its durable enrollment
record before opening the journal and acquisition lane. It opens the issued
leaf through the service-owned machine key for cloud requests. Existing
assignments without `facilityId` use the existing Windows certificate store
binding. Validate activation through the normal service status and a fresh
synthetic acquisition with the expected gateway receipt.
`test-windows-enrollment-channel.ps1` can check the approved fingerprint and
bound assignment with `-ExpectedActivatedCertificateSha256`. Supply
`-CloudReceiptAfterUtc` with the recorded start of the isolated synthetic
acquisition to require fresh journal receipt evidence. Preserve the matching
cloud capture record in the site test. Graphical grant entry and live Windows
activation still require field validation.

### Renew an activated Windows credential

Before changing the protected enrollment policy, check the completed
`--enrollment-status` on the gateway. The site's administrator updates
`priorCertificateSha256` to that exact certificate fingerprint, retaining the
approved origin, certificate pins and tenant, facility and gateway. Install
the updated policy with the same approved trust command. Obtain a
new approved renewal grant for that same fingerprint and deliver it through the
existing administrator-only command.

The Windows service uses the prior machine key for HTTPS client
authentication and persists a new nonexportable key and exact proof before
sending the request. An interrupted attempt requires the original renewal
grant. The original signed assignment can continue using the prior
credential until the cloud-approved overlap ends. The replacement
credential becomes active for acquisition only after the matching signed
assignment and, where required, ownership grant are installed. The operator
should rehearse renewal and assignment cutover inside the overlap on an
isolated site gateway.

For a managed assignment ZIP, stage the replacement inside the approved
overlap. Drain the old acquisition lane and reconcile its in-flight commands
before shutting down the service. The signed replacement uses the same
tenant, facility, gateway, device, assignment ID, transport and profile,
with a higher generation and the new certificate fingerprint. Where ownership
is enabled, the site installs the matching signed ownership grant with a
higher trust epoch and approves the new generation in the cloud.

```powershell
Stop-Service DeviceConnectEdge
./scripts/stage-windows-enrollment-cutover.ps1 -SignedReplacementPackage $ApprovedReplacementZip
Start-Service DeviceConnectEdge
```

On restart, the service checks the renewed credential, the signed binding
and the prior journals. For an ownership-enabled lane it obtains a fresh
signed authorization using the renewed credential and checks it against the
existing ownership checkpoint before replacing the package. Preflight does
not advance the checkpoint. Acquisition obtains its own fresh authorization.
The service retains the old effective ZIP and the old journals
on disk. A held replacement stays staged and the service writes
`ENROLLMENT_CUTOVER_HELD` to its event log. If ownership is enabled, the new
certificate is accepted by the ownership ledger only alongside a fresh cloud
proof and the higher signed generation and trust epoch. The monotonic
checkpoint continues to refuse an older owner.

Use `test-windows-enrollment-channel.ps1` with the renewal grant to check an
exact repeat returns the same renewed certificate. After switching the signed
assignment, check the new effective fingerprint and a fresh cloud receipt.
The Windows enrollment probe also checks that persisted prior and renewed
credentials remain distinct across reload and that the prior credential
cannot be selected at overlap expiry.


### Rehearse against the private site ingress

For an isolated Windows bench running the existing synthetic instrument
simulator, a signed assignment can connect to the private site ingress
instead of the workstation's loopback ingress. Use the approved DNS HTTPS
origin in `cloudOrigin`, the approved facility UUID in `facilityId`, and the
SHA-256 digest of the exact ingress TLS leaf DER in
`cloudTlsServerSha256`. Install the approved ingress trust chain in the
Windows machine trust store through the site process. The worker requires
normal trusted chain and hostname verification in addition to the leaf pin.
A certificate rotation requires a newly approved signed assignment.

Keep the synthetic TCP simulator on the workstation loopback and use the
matching facility-scoped ownership, context, parser and HIS receiving
fixtures. Exercise enrollment, signed activation, freshness, capture and
exact application receipt through the private ingress. Run the same bench
script with a mismatched pin in a separately signed disposable assignment and
`-ExpectIngressTlsRefusal`. Confirm the ownership lane reports a TLS refusal
and the isolated cloud has no receipt for that attempt. If the same disposable
assignment lane already holds a known number of pending V2 captures, add
`-ExpectedPendingCaptureCount N` to verify the local admin probe still reports
that count and a positive byte count during ingress refusal. This checks
already-retained evidence while acquisition is held. The Windows desktop and
its diagnostics show three additional V2 counts from the local journal:
commands awaiting reconciliation, reported uncertain outcomes, and held frames.
These counts remain available after journal reopen. They provide context for
the existing cutover guard and the site's review of retained evidence.
Site instrument
qualification uses the approved instrument's protocol and physical-identity
evidence.
