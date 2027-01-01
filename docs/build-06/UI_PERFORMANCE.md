# Reference UI timing

| Journey | Environment and measurement | Result |
| --- | --- | --- |
| Desktop Refresh to a new authenticated status sample | Windows Server 2025 build 26100, 920 × 700 window, local unassigned development service. The real WPF control was invoked through UI Automation. Each sample required a distinct authenticated result and included UI Automation polling. | First measured action 47.836 ms. Across 29 subsequent actions, p50 27.407 ms, p95 47.775 ms, p99 63.887 ms. [Windows run and raw timing artifact](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53127320832) |
| Operations to Capture review | Ubuntu 24.04, four logical CPUs, 15.3 GiB memory, headless Chromium 161, 1920 × 1080, real Keycloak sign-in and one synthetic capture. Timing runs from Playwright input through evidence visibility and the next animation frame. | First 826.2 ms. Across 30 warm actions, p50 49.9 ms, p95 50.3 ms, p99 51.0 ms. [Browser run and raw timing artifact](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53127800312) |
| Capture review to Operations | Same browser and fixture. Timing ends with the acquisition summary visible and the next animation frame. | First 35.3 ms. Across 30 warm actions, p50 50.0 ms, p95 50.5 ms, p99 50.5 ms. Chromium reported zero long tasks over the measured navigation window. [Browser run and raw timing artifact](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53127800312) |

Use the `windows-refresh-perf` selection to repeat the synthetic desktop
measurement. It records the first measured Refresh separately from the 29
warm actions. The first Refresh measures an open window, so it does not
measure launch. Device load, slow networks, longer soak, frame pacing and
performance on the supported Windows client baseline require separate
verification.

Use the `web-navigation` selection to reproduce the Keycloak-authenticated
browser sample. The first Capture review transition occurs after login.
The warm sample is within the 300 ms cached navigation target for this
fixture. Launch, LCP, large populations, acquisition load, degraded
network and one-hour soak need their own measurements.
