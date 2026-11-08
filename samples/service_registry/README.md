# Service/driver key lifecycle fixtures

All24 events are synthetic. Labels are independent scenario specifications about unauthorized lifecycle investigation, not derived from matching predicates and not production truth.

| IDs | Scenario / expected handling |
|---|---|
| S01–S03 | Unauthorized service-key creation/deletion and driver-key creation: TP3. No registration/execution/removal verified. |
| S04 | Approved backup-service installation: FP. |
| S05 | Approved driver update: FP. |
| S06 | Approved service uninstall: FP. |
| S07–S09 | Authorized nested parameter key, near-miss tree and user-hive key: TN3. |
| S10 | Injected DeleteValue negative action control: TN; not representative key lifecycle telemetry. |
| S11 | Authorized unrelated settings key: TN. |
| S12–S16 | Missing target/action, unmapped numbered ControlSet, damaged action, malformed target: UNKNOWN. Positive scenario labels cannot fill missing telemetry. |
| S17–S19 | Wrong provider, string EventID12 (source unresolved), wrong EventID14. No cross-scope labels. |
| S20–S24 | Existing PowerShell/LSASS/Run/Audit/DLL positive controls with original independent labels preserved. |

New rule:17 routed =16 applicable +1 unresolved-source.11 evaluated/scored,6 incomplete. TP3/TN5/FP3/FN0. Before/after pack24: covered5→21, evaluated5→16; source-unresolved1 stays separate. No aggregate quality matrix across rules.

`python -m tools.compare_service_pack` creates offline HTML/JSON. See [Thai lesson13](../../lessons/13-service-registry.md).
