# Service binary-value scenarios

All26 events are synthetic. Labels are independent scenario specifications about unauthorized service binary-configuration review, not inferred from rule results. They do not establish production accuracy or that Windows consumes every out-of-scope value.

| IDs | Scenario / handling |
|---|---|
| V01–V03 | Unauthorized canonical ImagePath, Parameters/ServiceDll and native driver ImagePath writes: TP3. V03 lacks Details/Image/User, which are optional. |
| V04 | Approved backup installer sets ImagePath: FP. |
| V05 | Approved driver update sets ImagePath: FP. |
| V06 | Approved repair restores ServiceDll: FP. |
| V07–V11 | Authorized Start, alternate Parameters/ImagePath, user hive, injected DeleteValue action control and ImagePathBackup near miss: TN5. V10 is not representative Sysmon13 SetValue telemetry. |
| V12 | Unauthorized direct ServiceDll write outside the declared Parameters/ServiceDll shape: scope-limit FN against the broader scenario review goal. Not evidence Windows consumes this direct value or executes a DLL. |
| V13–V17 | Missing target/action, numbered ControlSet without mapping, null target and empty component: UNKNOWN. Positive labels cannot fill telemetry gaps. |
| V18–V20 | Wrong provider, string EventID13, wrong EventID14; no cross-scope labels. |
| V21–V26 | Existing six-profile positive controls with old labels preserved. V23 is an Event13 Run control routed to both rules; its ground truth under the new rule remains unknown. |

New child19 routed =18 applicable +1 unresolved-source.13 evaluated,12 scored: TP3/TN5/FP3/FN1.6 incomplete and1 evaluated but unlabeled are excluded. Pack coverage23/26 and evaluated19/26 do not change with the seventh rule; event-rule pairs increase28→47. Synthetic unique matched events6→12, but this is not production attack recall.

Targets are matched as flattened canonical strings using the conventional key/value boundary, not a general Registry-object identity parser. No old value is available, so a SetValue event is not proof the value differs from its previous contents. No payload text is executed or expanded.

Run `python -m tools.compare_service_value_pack`; see [Thai lesson14](../../lessons/14-service-binary-values.md).
