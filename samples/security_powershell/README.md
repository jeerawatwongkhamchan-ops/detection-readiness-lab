# Independent Security4688 encoded-startup scenarios

37 synthetic records; SAMPLE/NOT_BASE64 are inert marker tokens, never decoded or executed. Labels independently stipulate authorization of PowerShell encoded-startup shapes, not payload behavior or rule-derived truth.

| IDs | Scenario | New profile result |
|---|---|---|
| U01–U03 | Unauthorized Windows PowerShell encoded startup; quoted path/non-Base64 marker and absent optional child identity/PID | TP3 |
| U04 | Explicitly approved administrative healthcheck | FP |
| U05 | Explicitly approved backup automation | FP |
| U06 | Explicitly approved software management | FP |
| U07 | Injected exact executable-name boundary control | TN |
| U08–U10 | Authorized no-encoded launch, File script argument, Command-body marker | TN3 |
| U11 | Unauthorized PowerShell Core pwsh encoded launch outside fixed Windows PowerShell profile | Scope-limit FN |
| U12–U16 | Missing NewProcessName/CommandLine, empty collection field, ADS path, FALSE+UNKNOWN | UNKNOWN5 |
| U17/U19 | Other provider/event type | Not applicable, retained in root inventory |
| U18 | String rather than integer EventID | Source UNKNOWN |
| U20–U37 | Eighteen prior profile controls retaining independent labels | Old results unchanged |

New child routes17:16 applicable+1 source-unknown;11 evaluated/scored,6UNKNOWN excluded. TP3/TN4/FP3/FN1 gives precision50%, recall75%, F1=0.60 only for the deliberately challenging fixture. Some TNs are parser controls; this is not a production benchmark. U02 demonstrates a marker token need not be valid Base64 to match recorded startup shape, without asserting script success.

Root source coverage18→34, unique evaluated18→29, pairs26→43. U01 child NewProcessId0x100 differs from creator ProcessId0x200 and provider ExecutionProcessID4. U03 lacks child PID/target name: never borrow creator PID/provider PID/creator account. U14 empty CommandLine remains UNKNOWN rather than negative.

Run `python -m tools.compare_security_ps_pack`, open output/security-powershell-comparison/synthetic/after/report.html and inspect FP U04–U06. Public one match is unscored; Security/Sysmon records may describe the same process and are not automatically deduplicated into incidents.
