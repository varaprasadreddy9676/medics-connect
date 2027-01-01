# Direct receiving workspace

The synthetic direct receiver uses the original signed webhook contract,
real OAuth-scoped result retrieval, and a separate operator browser. The
webhook verifies the exact event and selected immutable result before
acknowledging transport. An operator reviews the original values and chooses
**Save result**. The receiver commits its own application record and receipt
outbox in a single SQLite transaction. The receipt reporter authenticates the
exact application outcome to the cloud. A transport response cannot confirm
an application outcome.

Use a fresh disposable Linux reference environment. Follow the Build 01
bootstrap, signed parser, PostgreSQL migration and tenant seed instructions.
Start the base Compose services and run the explicit browser fixture.

```sh
./ops/compose.sh up -d --build
./scripts/demo-e2e.sh --automated --direct-workspace
```

The harness grants access to the exact real OAuth-provisioned synthetic
order. It creates a separate operator certificate, binds the browser listener
inside the consumer's loopback namespace and publishes no container port.
The browser trusts the generated test CA, and Save requires the operator
certificate, same-origin request, antiforgery token and matching event.
The `build-04-direct-web` workflow runs this journey on a fresh runner.

The workspace uses its own private journal. The established automatic
`--synthetic` mode continues to use its separate application database. When
a workspace grant expires, its bound journal can reopen and drain previously
committed receipts. Operator review and new staging stay closed. The
application preserves the original receipt ID and bytes across exact retries.

This direct path demonstrates one synthetic V1 result and an OAuth-authenticated
application receipt. The [private relay reference](RELAY_PRIVATE_REFERENCE.md)
uses a different network path and independently signed target receipts.
The separate Reference HIS capture view exercises request, status and
cancellation on a live synthetic acquisition session. The capture view can now show the original source values of the exact
technically approved revision. The same revision has now been committed by the separate private receiving
application. The corresponding direct receiving path and linked artifact
preview still need their own integrated proof.

## On-demand Reference HIS capture

Use the `build-04-his-capture` selection in the
[verification workflow](../../.github/workflows/verify.yml). It configures
the same synthetic capture and parser fixtures as Build 02, provisions the
reference web client's existing `capture:request` scope and enables the
optional Control endpoints. The fixture supplies the exact authorized
issuance and registered session to the browser. The browser uses Keycloak
authorization code login and the public paths documented in the
[capture command OpenAPI contract](../../contracts/openapi/device-connect-capture-commands-v2.json).

The initiating operator can check persisted state and cancel a
`REQUESTED` command before gateway acceptance and before its server
deadline. Cancellation and gateway acceptance contend on the same
command version. A cancelled command drops out of the gateway queue and
rejects acceptance of an already fetched copy. An elapsed deadline is
reported independently of the stored state. An accepted or executing
command still needs its authoritative outcome.

The fixture drops an actual committed request response. Browser navigation
retains the original synthetic request and its idempotency key in the
same signed-in tab. The retry must match the original command and a fresh
request remains disabled while that command is unresolved. The browser
refreshes the second command after the actual simulator, edge and cloud
have committed the original evidence.

The `--build-04-his-capture` migration and `DC_ENABLE_CAPTURE_OPERATOR_COMMANDS_V2`
Control option enable the owner-only status and cancellation endpoints.
Both are off in the default workflow.

The hosted browser phase at `258ed4f` executed the original request,
dropped-response replay, early cancellation, second real acquisition and
visible final completion. [Reference HIS capture job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53130639011/job/164526147404)

For the originating operator, a completed acquisition may still have no
eligible result. Use **Check eligible result** after technical approval.
The command result reader requires the same active issuance, the
original completed command and immutable eligible publication. The
view preserves the original value strings and shows the exact revision
and representation digest. The command result read does not create a
receiving-system application receipt.

The artifact service tracks a versioned object, scan outcome and
independent actor grant. An artifact preview from a capture requires a verified source link between
that object and the exact command and issuance. An uploaded artifact's opaque source ID or timestamp does not
establish that relationship.

The later hosted phase at `c15c385` verified the same browser cannot read the
result before technical approval and then shows the exact published result.
[Eligible result browser job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53131506429/job/164528853509)

## Direct V2 development fixture

The opt-in direct V2 stack uses the original approved capture event and a
route-bound signed webhook. The receiver retrieves the exact canonical
revision using the approved destination client. The operator workspace uses a
separate client certificate. Save records the evidence and a separately signed
application receipt, which the destination client reports to the cloud.

Prepare the base bootstrap files, signed capture parser and Reference HIS
browser assets for a fresh disposable environment. The helper starts the
reference stack, applies the migrations, seeds its identities and starts the
direct-only destination.

```sh
export COMPOSE_PROJECT_NAME=device-connect-capture-smoke
export DC_HIS_CAPTURE_DIRECT_FIXTURE=1
./scripts/start-capture-direct-reference.sh
```

The capture browser fixture can then use the exact synthetic issuance recorded
in `.dev/capture/direct/fixture.json`. The receiving workspace listens on the
consumer container's loopback at `https://localhost:8457/capture`, using the
separate operator bundle in `.dev/capture/direct/operator`. This V2 path is
awaiting an integrated browser verification run. On the disposable
non-root Linux host, keep the opt-in variables set and run
`./scripts/test-capture-direct-reference.sh`. The probe checks the empty
operator workspace, performs the original browser acquisition and technical
approval, then verifies the separate Save and reconciles its exact signed
receipt against SQLite and PostgreSQL. Install the existing HIS Playwright
dependencies on the reference host before running the probe. The manual
`build-04-his-direct-save` workflow prepares the direct stack and runs the
same probe on a disposable hosted runner.

## Reconcile direct delivery in the operator console

After the direct Control API and receipt migrations are enabled, generate
the private operator profile with `--direct-delivery-status`. In the synthetic
fixture, pass the same option to `ops/web/setup.py`. Sign in with a human
operator assigned to the event's facility and granted `delivery:read`.
Open **Direct HIS delivery**, then enter the exact route and delivery event
UUIDs. This lookup is read-only. It returns the destination, result revision
and representation digest. It reports application confirmation only when
Control has durably recorded the separate signed application receipt.

For the scripted check, use independently recorded receiving evidence from
the approved synthetic site session. Save the route, event, facility,
destination, result, application receipt and cloud acceptance UUIDs under
`routeId`, `eventId`, `facilityId`, `destinationId`, `resultId`,
`applicationReceiptId` and `cloudAcceptanceId`. Add the integer `revision`,
the original `representationSha256` and `evidenceSha256` from the exact
signed receipt envelope. Store the file in the restricted test directory.
The verifier prompts for the short-lived scoped operator token.

```sh
./scripts/test-direct-delivery-evidence.py --origin https://operator.device-connect.invalid \
  --ca /path/to/operator-ca.pem --expected /path/to/independent-receipt-evidence.json
```

The lookup returns 404 for an event outside the selected route or facility.
If the action's outcome remains uncertain, reconcile with the receiving
application before any retry. A transport acknowledgement alone cannot satisfy
the script.

### Record a signed receiving rejection

When the HIS has durably rejected the exact logical event, the receiving
application can report its signed rejection to the same application-receipt
endpoint. The signed body uses type `DIRECT_CAPTURE_APPLICATION_REJECTED`,
identifies the original route, event, attempt, result, revision and
representation digest, and uses a stable `applicationReceiptId` allocated
by the HIS. Omit `externalCommitId` for a rejection. Supply one approved
`rejectionCode` from `TARGET_REJECTED`, `TARGET_CONTEXT_INVALID` or
`TARGET_VALIDATION_FAILED`. The application signer must cover the final
outcome for the logical event, including any retries. Keep upstream text
and patient details in the HIS.

Control retains the exact signed evidence, marks the delivery rejected and
audits the outcome atomically. A replay of the same receipt returns the
original acceptance. A different signed outcome for the same event is a
conflict for the site's reconciliation procedure. A mere HTTP rejection
or timeout cannot establish an application rejection. Exercise these
cases with synthetic records on the selected site receiver. On a separate
fresh disposable direct reference stack, use
`./scripts/test-capture-direct-reference.sh --reject`. This exercises the
browser rejection, repeats it, attempts the conflicting Save, and checks both
journals for the original signed evidence and absence of an application commit.
The manual `build-04-his-direct-reject` workflow runs the same check on a
fresh hosted fixture. Use the ordinary command on a separate fresh stack to
cover Save. For the scripted
reconciliation, include `applicationOutcome` set to `APPLICATION_REJECTED`
and the signed `rejectionCode` in the independent evidence JSON.

## Linked source preview development fixture

Prepare the private artifact backend and application roles described in
[Build 02 artifacts](../build-02/ARTIFACTS.md). In the same disposable project,
set `DC_HIS_CAPTURE_LINKED_ARTIFACT_FIXTURE=1` before running the direct
launcher. Prepare the web assets with the direct fixture opt-in and run
`python3 -B ops/web/setup.py --his-capture --his-artifact-preview`. The launcher
applies the link migration and adds the artifact reference worker and preview routes.

The optional capture fixture uploads the original synthetic source bytes over
the same authenticated gateway. The upload pins the device session, assignment,
content digest and manifest. The gateway can then link the durable artifact
receipt to the original completed capture. The browser previews at most one
small UTF-8 text artifact for that capture after technical eligibility, a clean
scan and the original operator's independent artifact grant. The preview hashes
the exact pinned object bytes and displays them as text. Integrated preview
verification is deferred.

## Record a direct HIS reconciliation case

Use a site-approved operator account with the facility's `delivery:reconcile`
scope. Under the private direct schema, the audit record requires the current
delivery state and exact representation digest. Direct reception and its signed
application outcome remain the authoritative delivery evidence.

For `UNCERTAIN_REVIEWED`, keep the delivery held and record the independent HIS
investigation evidence in the site's approved system. Use expected state
`UNCERTAIN` and omit the expected application receipt ID. For
`HIS_CORRECTION_RECORDED` or `HIS_WITHDRAWAL_RECORDED`, first complete the
site's authorized HIS correction or withdrawal procedure. Use expected state
`APPLICATION_CONFIRMED` and the original signed receipt UUID. Use a fresh opaque
case UUID for each reviewed decision. Attach the evidence inside the site's
approved record store and put only its SHA-256 digest in the request.

The reconciliation case file contains `schemaVersion` of `2.0`, the
`facilityId`, `routeId`, `eventId` and `caseId` UUIDs, `action`,
`expectedState`, `expectedRepresentationSha256`, `siteEvidenceSha256`
and, when applicable, `expectedApplicationReceiptId`. Keep the case file
in the site's protected evidence directory.

```sh
./scripts/record-direct-reconciliation.py --origin https://operator.device-connect.invalid \
  --ca /path/to/operator-ca.pem --case-file /path/to/authorized-case.json --check-replay
```

The command writes a single audit case, optionally repeats the identical
request, and reads it back against the original fields. Keep the same case
file if a response is lost. The API refuses stale delivery evidence and
different cases cannot replace a recorded decision. This audit supports the
site's manual correction procedure. A separate signed receipt still determines
the original application outcome.


Run the synthetic direct reconciliation regression with
`DC_TEST_DIRECT_RECONCILIATION=1 ./scripts/test-build-02.sh capture-worker`
on a disposable Linux host with the existing PostgreSQL test prerequisites.
The manual `build-04-direct-reconciliation` workflow runs the same regression.
It drives real parser and approval evidence into the direct queue, checks
cross-facility and stale-evidence refusal, repeats an exact case concurrently,
then settles the original uncertain attempt with a signed receipt and records
a separate correction case. It checks the audit rows and original delivery
state and attempt count independently.
