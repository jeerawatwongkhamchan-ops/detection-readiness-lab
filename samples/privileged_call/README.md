# Independent script-host privileged-call scenarios

36 synthetic records, no operational calls. Labels independently stipulate authorization of service-call attempts, not inferred from matching or success/failure. They do not claim actual privilege use/elevation.

| IDs | Scenario | New profile result |
|---|---|---|
| K01–K03 | Unauthorized script-host call attempts; failed audit, profiling privilege, optional outcome/service/ProcessId absent | TP3 |
| K04 | Explicitly approved profiling attempt, supplied audit failure | FP |
| K05 | Explicitly approved global-object operations, supplied audit success | FP |
| K06 | Explicitly approved diagnostic attempt, supplied audit failure | FP |
| K07–K10 | Authorized other caller, no named privileges and exact-name/substitution controls | TN4 |
| K11 | Unauthorized Python service-call attempt outside host list | Scope-limit FN |
| K12–K16 | Missing process/privileges, comma list, reserved path, FALSE+UNKNOWN | UNKNOWN5 |
| K17/K19 | Other provider/event type | Not applicable, retained in root inventory |
| K18 | String rather than integer EventID | Source UNKNOWN |
| K20–K36 | Seventeen prior profile controls retaining independent labels | Old results unchanged |

New child routes17:16 applicable+1 source-unknown;11 evaluated/scored,6UNKNOWN excluded. TP3/TN4/FP3/FN1 gives precision50%, recall75%, F1=0.60 only for this deliberately challenging fixture. Some TNs are parser controls, not representative production observations. Authorized attempts can fail; failed audits alone are not unauthorized intent.

Root source coverage17→33, unique evaluated17→28, pairs24→41. K03 lacks caller ProcessId but supplies provider ExecutionProcessID=4; actor PID remains null. EventType/Service/Keywords are context, not inferred success or rule predicates. PrivilegeList '-' never falls back to EnabledPrivilegeList/Message.

Run `python -m tools.compare_call_pack`, open output/privileged-call-comparison/synthetic/after/report.html and inspect FP K04–K06. Public4matches are unscored failed-call observations, not confirmed attacks or FP.
