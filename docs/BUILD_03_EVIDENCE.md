# Build 03 evidence

| Environment and source | Executed evidence |
|---|---|
| GitHub Ubuntu 24.04 x64 and Chromium, `0747dd4` | The production web build and live Keycloak PKCE sign-in passed with independently provisioned synthetic operators. The test checked tenant-specific capture visibility, default policy hold, the operations screen, desktop/mobile layout, theme switching, validation and sign-out. [Browser job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53122491071/job/164500725200) |

The first run timed out waiting for the operations heading after login. The
rerun added bounded callback diagnostics and passed. The original timeout
cause remains unconfirmed. Native graphical operation and full independent
plugin activation remain separate acceptance gates.
