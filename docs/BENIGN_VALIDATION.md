# Authorized activity FP stress set

45 manually authored synthetic scenarios; no production logs, no scripts executed. Approval/purpose/provenance are supplied before evaluation. Labels are negative for all source-applicable rules, independently of rule outcomes.

This deliberately stressful set contains authorized behavior that broad rules match. It is not a random sample or an estimate of organizational FPR. No rule was narrowed to improve this result.All40 rules now have at least one scored applicable negative; all45 events have enough required fields. The reporter still returns N/A if a future/custom set has no denominator.

| Rule | FP | TN | Scored negatives |
|---|---:|---:|---:|
| PowerShell Encoded Startup Argument - Detlab v2 | 1 | 2 | 3 |
| LSASS Access With Memory Read Rights - Detlab | 1 | 0 | 1 |
| Registry Run or RunOnce Value Set - Detlab | 1 | 1 | 2 |
| Windows Security Audit Log Cleared - Detlab | 1 | 0 | 1 |
| Reported Unsigned DLL Loaded From User or Temp Path - Detlab | 1 | 1 | 2 |
| Service or Driver Registry Key Created or Deleted - Detlab | 1 | 0 | 1 |
| Service ImagePath or ServiceDll Value Set - Detlab | 1 | 1 | 2 |
| Sensitive Registry Key Value Query Used - Detlab | 1 | 0 | 1 |
| Sensitive Registry Query Handle Requested - Detlab | 1 | 0 | 1 |
| PowerShell Module New-Object WebClient - Detlab | 1 | 0 | 1 |
| Script Host DNS Query - Detlab | 1 | 0 | 1 |
| WFP Permitted Outbound Script Host Connection - Detlab | 1 | 0 | 1 |
| WFP Permitted Script Host Wildcard Bind - Detlab | 1 | 0 | 1 |
| Script File Created or Overwritten in User or Temp Folders - Detlab | 1 | 0 | 1 |
| Monitored Sensitive Token Privileges Enabled - Detlab | 1 | 0 | 1 |
| Locally Initiated Script Host Network Activity - Detlab | 1 | 0 | 1 |
| Raw Disk Reads From Recorded Executable Images - Detlab | 1 | 0 | 1 |
| Script Host Privileged System Service Call Attempt - Detlab | 1 | 0 | 1 |
| Security4688 Windows PowerShell Encoded Startup Argument - Detlab | 1 | 0 | 1 |
| Script Host Named Pipe Connection - Detlab | 1 | 0 | 1 |
| Cross Process Handle Duplication Attempt - Detlab | 1 | 0 | 1 |
| Legacy PowerShell800 Encoded Host Startup Context - Detlab | 1 | 0 | 1 |
| Script Host Handle Closure - Detlab | 1 | 0 | 1 |
| Script File Deleted in User or Temp Folders - Detlab | 1 | 0 | 1 |
| Monitored Special Privileges Assigned To New Logon - Detlab | 1 | 0 | 1 |
| PowerShell Provider Started With Encoded Host Context - Detlab | 1 | 0 | 1 |
| Script Host Named Pipe Creation - Detlab | 1 | 0 | 1 |
| Script Host Process Terminated - Detlab | 1 | 1 | 2 |
| Successful Network Logon Session - Detlab | 1 | 0 | 1 |
| Security Audit Script Host Process Exited - Detlab | 1 | 0 | 1 |
| Network Logon Session Ended - Detlab | 1 | 0 | 1 |
| Administrators SID In Logon Group Membership - Detlab | 1 | 0 | 1 |
| Token Object Permissions Changed - Detlab | 1 | 0 | 1 |
| WebClient And DownloadData Markers In Script Block - Detlab | 1 | 1 | 2 |
| Engine Ready Encoded - Detlab | 1 | 0 | 1 |
| Console Start - Detlab | 1 | 0 | 1 |
| Console Ready - Detlab | 1 | 0 | 1 |
| Powershell Ipc - Detlab | 1 | 0 | 1 |
| Wmi Provider Start - Detlab | 1 | 0 | 1 |
| Tcp Wildcard Listen - Detlab | 1 | 0 | 1 |

Examples include approved encoded inventory, endpoint scanner LSASS access, updater Run entries, service changes, unsigned developer DLLs, policy-test scripts, IPC, loopback/service logons and documentation-only download markers. Matching these is evidence of false-alert pressure, not a reason to automatically trust process names, SYSTEM, paths or comments.

Run `python -m tools.benign_benchmark`. Openoutput/benign/report.html, choose a rule andfilterFP; inspect raw data and independent scenario approval. summary.json reports per-rule denominators andnull for undefined rates. Reports and generatedlabels are ignored; hand-authored source scenarios/events are versioned.

Next validation should collect independently reviewed real authorized telemetry from representative environments and reserve a separate holdout dataset before tuning. No production effectiveness claim is supported by these45scenarios.
