# Private synthetic receiving workspace

The synthetic private receiver serves `/workspace` on its configured HTTPS
origin. The reference origin is `https://relay-fixture-receiver:8467`.
The receiver accepts the independently provisioned operator certificate for
this workspace. The relay's own certificate is limited to transport staging
and receipt retrieval. The private target has no published port.

The workspace shows the configured result, original lexical values and units,
delivery identifiers, and the receiving application's durable state. A staged
transport offers **Save result**. Save uses the same receiving application
transaction as the headless fixture. After commit, the workspace shows the
stable signed receipt ID. The relay still submits the original signed receipt
to the cloud separately.

The server renders the page and form without JavaScript or embedded credentials.
The form uses an HTTPS-only, host-only antiforgery cookie, a matching request
token and an exact same-origin check. The receiver accepts no alternate event
or result in the form. The existing headless fixture command remains available
for non-browser integration tests.

## Browser conformance

Use the private fixture with exactly one staged result before a receiving
application Save. The browser runner must be on the fixture's private network,
resolve `relay-fixture-receiver` to the receiver, and have Playwright Chromium,
Node.js and `certutil` available. Supply only the generated synthetic
operator bundle. Provide the site CA to Node in PEM form and retain the
original DER file in the operator bundle for Chromium's isolated NSS profile.

```sh
openssl x509 -inform DER -in /operator/site-ca.cer -out /tmp/relay-site-ca.pem
NODE_EXTRA_CA_CERTS=/tmp/relay-site-ca.pem node ops/browser/relay-receiver.mjs /operator
```

The probe checks the pre-commit state and lexical precision, sends two
same-target CSRF-negative requests, uses the actual Save control, and checks
the same receipt after reload and at a mobile viewport. It performs TLS
validation and presents the operator client certificate only to the reference
origin. The headless relay launcher is unchanged. Runtime browser evidence
requires a separate private-network fixture run.

For a disposable full run, use `./scripts/test-relay-reference.sh --browser`
or the `build-04-receiver-web` verification selection. The browser probe runs
inside the same private network as the target with the fixture-only operator
credentials and no published port. The pinned Playwright test image provides
Chromium, and the locked package supplies the matching harness. [Playwright Docker reference](https://playwright.dev/docs/next/docker)
