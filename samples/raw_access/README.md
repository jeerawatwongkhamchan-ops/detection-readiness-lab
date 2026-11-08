# Independent raw-disk read scenarios

35 synthetic records with no operational payload/device access. Labels stipulate independently authorized or unauthorized raw-read scenarios; they do not derive from matching or claim recovered content/credential theft.

| IDs | Scenario | New profile result |
|---|---|---|
| R01–R03 | Unauthorized EXE raw reads including System.exe and absent optional ProcessId | TP3 |
| R04 | Explicitly approved backup application | FP |
| R05 | Explicitly approved forensic acquisition | FP |
| R06 | Explicitly approved disk diagnostics | FP |
| R07 | Independently approved System-context raw read outside EXE subset | TN |
| R08/R10 | Injected non-EXE and final-suffix boundary controls | TN2 |
| R09 | Approved optical-device read outside native disk subset | TN |
| R11 | Unauthorized driver/System-context raw read outside EXE subset | Scope-limit FN |
| R12–R16 | Missing image/device, unsupported alias, ADS path, FALSE+UNKNOWN | UNKNOWN5 |
| R17/R19 | Other provider/event type | Not applicable, retained in root inventory |
| R18 | String rather than integer EventID | Source UNKNOWN |
| R20–R35 | Sixteen prior profile controls retaining independent labels | Old results unchanged |

New child routes17:16 applicable+1 source-unknown;11 evaluated/scored and6UNKNOWN excluded. TP3/TN4/FP3/FN1 yields precision50%, recall75%, F1=0.60 only on this deliberately challenging fixture. Some TNs are parser controls, not representative production observations. R07/R11 illustrate identical recorded image/device predicates can need opposite labels from independent authorization evidence.

Root coverage16→32, unique evaluated16→27, event-rule pairs27→44. System is an out-of-scope pseudoimage, System.exe remains a candidate filename; neither name alone establishes authorization. R03 supplies provider ExecutionProcessID=4 while omitting actor ProcessId; reported actor PID remains null.

Run `python -m tools.compare_raw_pack`, open output/raw-access-comparison/synthetic/after/report.html, choose the new rule and inspect FP R04–R06. Public9 evaluable nonmatches remain unscored, not confirmed TNs.
