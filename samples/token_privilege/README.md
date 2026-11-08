# Independent token-privilege scenarios

33 synthetic records with no operational payload. Labels stipulate independently authorized or unauthorized sensitive-token-enablement scenarios; they are not derived from matching and do not claim actual privilege use or successful elevation.

| IDs | Scenario | New profile result |
|---|---|---|
| P01–P03 | Unauthorized Debug/Impersonate/LoadDriver enablement, including absent optional actor context | TP3 |
| P04 | Explicitly approved backup/restore adjustment | FP |
| P05 | Explicitly approved debugger adjustment | FP |
| P06 | Explicitly approved service/WMI adjustment, SYSTEM/svchost context | FP |
| P07 | Disabled-only change; enabled list '-' | TN |
| P08 | Authorized unmonitored ChangeNotify token adjustment | TN |
| P09 | Injected complete-token boundary control outside monitored subset | TN |
| P10 | Enabled list '-' with sensitive name only in Message | TN |
| P11 | Unauthorized SeSecurityPrivilege enablement outside fixed subset | Scope-limit FN |
| P12–P16 | Missing/list/comma/missing Channel/Unicode whitespace | UNKNOWN5 |
| P17/P19 | Other provider or event type | Not applicable, retained in root inventory |
| P18 | String rather than integer EventID | Source UNKNOWN |
| P20–P33 | Fourteen prior profile controls retaining their independent labels | Old results unchanged |

New child routes17 records:16 applicable and1 source-unknown.11 evaluated/scored,6UNKNOWN excluded. TP3/TN4/FP3/FN1 yields precision50%, recall75%, F1=0.60 only on this deliberately constructed fixture. P09 is a parser boundary control, not a claim that its invented privilege name is a real Windows right. This is not a representative production benchmark.

Root coverage14→30; unique evaluated14→25; event-rule pairs20→37. P03 omits ProcessName/ProcessId but supplies ExecutionProcessID=4 to demonstrate provider PID is not the actor. P02 retains original CR/LF/tab list formatting. P07 never counts disabled privileges as enabled.

Run `python -m tools.compare_privilege_pack`, open output/token-privilege-comparison/synthetic/after/report.html, choose the new profile and inspect FP P04–P06. Public inputs have no independent labels; their matches are unscored.
