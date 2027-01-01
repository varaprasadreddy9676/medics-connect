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
On-demand capture, artifact preview, and correction or retraction need
their own end-to-end receiving evidence.
