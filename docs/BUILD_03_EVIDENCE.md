# Build 03 evidence

| Environment and source | Executed evidence |
|---|---|
| GitHub Ubuntu 24.04 x64 and Chromium, `0747dd4` | The production web build and live Keycloak PKCE sign-in passed with independently provisioned synthetic operators. The test checked tenant-specific capture visibility, default policy hold, the operations screen, desktop/mobile layout, theme switching, validation and sign-out. [Browser job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53122491071/job/164500725200) |
| macOS ARM64 and PostgreSQL 18, `080a0b5` | Four exact-lock rollout tests and the scoped enrollment smoke passed. The rollout covered isolation, bounded canaries, stale clock, revoked trust and interrupted compensation. |
| macOS ARM64 and PostgreSQL 18 | The targeted catalog rerun passed signed archive, platform and authority, independent review/replay, facility and tenant RLS, gateway download scope and publisher revocation after including the prerequisite migrations. This smoke also passed after the dependency patch at `da2a441`. |
| GitHub Windows Server 2025 x64, `080a0b5` | Native CNG nonexportable machine key, scoped enrollment proof, approved leaf and exact DPAPI-protected durable state passed. The probe used the runner identity. [Windows job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53123119623/job/164502651348) |
| GitHub Windows Server 2025 x64, `74913c5` | The native signed staging probe passed. It checked exact package bytes and installed generation, independently signed approval, expiry, stale ownership evidence and unavailable measurements. Installed service activation still needs a separate run. [Staging job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53124026281/job/164505527389) |
| GitHub Ubuntu 24.04 x64 and Chromium, `8abc2f1` | The Operations screen passed on desktop and mobile after adding scoped capture-command, policy and relay outcome groups. Chromium confirmed that an unconfigured relay source displays unavailable. Local PostgreSQL smokes also covered active capture, latest hold per raw record and distinct relay outcomes. [Operations job](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53125117037/job/164508914724) |

The first run timed out waiting for the operations heading after login. The
rerun added bounded callback diagnostics and passed. The original timeout
cause remains unconfirmed. Native graphical operation and full independent
plugin activation remain separate acceptance gates.
