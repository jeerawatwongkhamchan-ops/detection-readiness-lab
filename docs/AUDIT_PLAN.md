# Security Audit Log clearing contract

User-authorized scope: add a fourth rule for Audit Log clearing, preserve all three existing rule outcomes, compare source coverage and explain labeled false positives plus unknown real-data truth. No log-clearing command is executed; Windows logs are never modified.

- Canonical raw Windows source contract: Microsoft-Windows-Eventlog, integer EventID1102. Logsource is the local `{product: windows, category: audit_log_clear, service: security}` profile. Do not silently alias Microsoft-Windows-Security-Auditing or infer identity from Message text.
- Fixed detection: selection_event EventID|equals1102 AND selection_channel Channel|equalsSecurity. EventID appears in routing and explicit rule logic so both source scope and YAML semantics are visible. Missing/invalid channel is UNKNOWN; a known different channel is a non-match. IDs104/1100/1104/1105 and other providers remain outside this rule.
- SubjectUserName/DomainName/Sid/LogonId, host and timestamp are optional investigation context. Missing actor data does not suppress an otherwise valid clear event; no Administrator/SYSTEM whitelist or invented authorization.
- Independently labeled scenarios include unauthorized clears, authorized maintenance/incident-response exercises, near misses, missing/malformed source/channel, and unchanged PowerShell/LSASS/Registry cases. Labels express investigation policy, not merely the observed clear behavior.
- Reuse the existing comparison helper with parameters for the before/after rules and added-rule result name. Require identical event bytes, shared-rule snapshots and shared results/labels before publishing. No previous audit rule means no previous audit score, not zero FP/TN.
- Validate focused red/green tests, full regression suite, source-boundary/HTML evidence/browser checks, then build/install v0.4.0 and add Thai lesson11. Real-data labels remain unknown; only measured source coverage may be compared.

Primary reference (raw XML provider, channel, EventID and actor fields): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102
