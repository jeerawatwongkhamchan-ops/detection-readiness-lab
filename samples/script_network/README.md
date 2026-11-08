# Independent locally initiated script-network scenarios

34 synthetic records; no operational payload, connection or lookup. Labels stipulate independently authorized or unauthorized network-activity scenarios, not inferred from matches. They do not claim application success, transfer or C2.

| IDs | Scenario | New profile result |
|---|---|---|
| N01–N03 | Unauthorized script-host local initiation: internal PowerShell, IPv6/UDP WScript, optional endpoint data absent | TP3 |
| N04 | Explicitly approved internal administrative healthcheck | FP |
| N05 | Explicitly approved updater script | FP |
| N06 | Explicitly approved developer loopback test | FP |
| N07–N10 | Authorized other process, remote initiation and exact-name/typed-boolean controls | TN4 |
| N11 | Unauthorized Python network activity outside fixed host list | Scope-limit FN |
| N12–N16 | Missing Image/Initiated, numeric string alias, ADS path, FALSE+UNKNOWN | UNKNOWN5 |
| N17/N19 | Other provider or event type | Not applicable, retained in root inventory |
| N18 | String rather than integer EventID | Source UNKNOWN |
| N20–N34 | Fifteen prior profile controls retaining independent labels | Old results unchanged |

New child routes17 records:16 applicable and1 source-unknown,11 evaluated/scored and6UNKNOWN excluded. TP3/TN4/FP3/FN1 gives precision50%, recall75%, F1=0.60 only for this deliberately challenging fixture; some TNs are parser controls, not production statistics.

Root source coverage15→31, unique evaluated15→26, event-rule pairs25→42. N02 retains IPv6/UDP as supplied. N03 omits endpoint/protocol/ProcessId but includes provider ExecutionProcessID=4: actor PID remains null. Initiated bool and string forms remain unmodified in raw evidence.

Run `python -m tools.compare_network_pack`, open output/script-network-comparison/synthetic/after/report.html, select the new rule and inspect FP N04–N06. Public matches have no independent event labels and remain unscored.
