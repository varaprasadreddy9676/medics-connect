# Reference UI timing

| Journey | Environment and measurement | Result |
| --- | --- | --- |
| Desktop Refresh to a new authenticated status sample | Windows Server 2025 build 26100, 920 × 700 window, local unassigned development service. The real WPF control was invoked through UI Automation. Each sample required a distinct authenticated result and included UI Automation polling. | First measured action 47.836 ms. Across 29 subsequent actions, p50 27.407 ms, p95 47.775 ms, p99 63.887 ms. [Windows run and raw timing artifact](https://github.com/varaprasadreddy9676/medics-connect/actions/runs/53127320832) |

Use the `windows-refresh-perf` selection to repeat the synthetic desktop
measurement. It records the first measured Refresh separately from the 29
warm actions. The first Refresh measures an open window, so it does not
measure launch. Device load, slow networks, longer soak, frame pacing and
performance on the supported Windows client baseline require separate
verification.
