# Build 03 extension platform and operating consoles

The [fixed Build 03 gates](../specifications/PRODUCT_ROADMAP.md) include package
publication and rollout, both operator consoles, profile configuration,
fleet deployment, compatibility assessment, incidents and integration bundles.

| Gates | Deliverable |
|---|---|
| B03-01–05, B03-08 | Independently published, approved extension packages and SDK roles, isolated runtime, exact locks, interrupted update safety and rollout evidence. |
| B03-06, B03-07, B03-09–12 | Scoped end-to-end browser and native workflows for acquisition operations, safe discovery, evidence and package management with responsive accessible states. |
| B03-13–16 | Signed integration bundles, safe template rollout, operational incidents and compatibility preflight with actual environment evidence. |

The browser console starts with the verified review, delivery and operations
endpoints. It uses a real Keycloak authorization-code flow with PKCE and
keeps access tokens in session memory. Additional screens connect after their
authorized API contracts and backend implementations are available. The
deployment serves static UI assets and proxies approved APIs on the same HTTPS
origin. Display and runtime verification records include the browser, viewport,
accessibility checks, scope, data source and exact tested commit.

## Disposable console

Run `python3 -B ops/web/setup.py` after base bootstrap and before Keycloak
imports its synthetic realm. If preparing the capture and web overlays
together, prepare capture first and pass `--capture-review` to web setup. Start the base PostgreSQL, identity and
control services using the reference instructions, then run the web overlay.

```sh
./ops/compose.sh -f compose.yaml -f ops/compose.web.yaml up -d --build web
```

Open `https://localhost:8448/` with the generated synthetic TLS CA trusted
by the test browser. Sign in with one of the provisioned synthetic operators.
The console consumes the facility from the authorized control membership.
The optional catalog needs migration `--build-03`, a configured catalog
service, the operator's catalog grant, and `--catalog` on web setup.

The build uses digest-pinned [Node](https://hub.docker.com/_/node) and
[Nginx](https://hub.docker.com/_/nginx) images. The HTTPS proxy verifies
the configured upstream CA and backend hostname.

At the phase boundary, run `node ops/browser/web-console.mjs` on the Linux
reference runner with Chromium, `certutil`, the web overlay, and a V1
synthetic acquisition in facility A. It uses both synthetic operators and
checks the real authorization request, evidence visibility, responsive
layout, theme switch, lookup validation and session removal.

The workflow selection `build-03-web` uses the independently parsed V2
capture as its evidence fixture. Run the browser probe with `--v2` to use
the capture queue and exercise the default policy hold without deployment
or synthetic review overrides.
