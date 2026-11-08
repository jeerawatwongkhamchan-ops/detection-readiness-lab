# Sysmon3 locally initiated script-host network profile

User delegates rule choice, implementation and tests. From527 unsupported original public events select Sysmon3/10 complete records, followed by9 raw-access records;4658/223,800/126 and4690/112 still need correlation or absent payload for useful behavior detection.

Canonical Microsoft-Windows-Sysmon integer3. Fixed Image|script_host=PowerShell/WSH/HTA AND Initiated|sysmon_initiated=Local. Reuse unchanged DNS script_host validator: exact ASCII basename powershell.exe/pwsh.exe/wscript.exe/cscript.exe/mshta.exe, supported bare or lexical drive path, no binary authenticity proof. Initiated accepts only actual bool or exact ASCII true/false strings, case-insensitive; numeric1/0, aliases, whitespace, malformed/non-string data UNKNOWN. Do not change Signed boolean parser or any old profile. Any required UNKNOWN blocks match, including FALSE+UNKNOWN.

Required source/EventID/Image/Initiated only. Protocol/endpoints/ports/ProcessGuid/User are optional raw context. Local initiation includes internal, external and loopback communication, TCP/UDP metadata; no endpoint-classification, assumed HTTP from port80, application success, transfer, authorization or C2 proof. Sysmon3 is network observation, distinct from WFP permission. No network/lookup/socket/firewall operation or automatic DNS/WFP/event correlation or incident deduplication.

Report source/destination IP/port/hostname, Protocol, Initiated, Image, ProcessGuid as supplied. No provider ExecutionProcessID actor inference. Low severity; authorized scripts produce expected noise, no blanket whitelist. Public labels absent means quality N/A, matched events not confirmed attacks. Synthetic positive/negative scenarios independent of rule output, include authorized FP, outside-host scopeFN and missing/malformed data. Preserve old15 snapshots/results/labels/input hash.

Slices: failing typed/operator tests; small network helper/source/check/report integration;34-event fixture and15/16-rule comparator; full tests/browser/review; lesson23/docs/manifest/CI/version0.16.0/isolated packaging verification. Keep existing pack maximum16 unchanged; current pack reaches the documented cap.

Source: [Sysmon Event3](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
