# Event11 script-file profile contract

Scope: one canonical Microsoft-Windows-Sysmon integer EventID11 record. A low severity visibility signal for script artefacts created or overwritten, not execution or maliciousness. Chosen from563 unsupported original public events:25 complete Event11 records. Larger4658/800/4690 groups need correlation or missing payload before defensible behavior detection.

Required fields: source, EventID, TargetFilename. Two fixed AND checks on the same target:

- candidate_script_location=UserTemp: drive-rooted Users/PROFILE/AppData, Downloads or Desktop descendants; Windows/Temp descendants; drive-root Temp descendants. Exact path components, case-insensitive ASCII folder tokens, Unicode profile names allowed. Locations imply no actual ACL or ownership.
- script_extension=PowerShell/WSH/HTA/Batch: final ASCII .ps1/.psm1/.vbs/.vbe/.js/.jse/.hta/.bat/.cmd suffix, case-insensitive. No .py or other languages; suffix is not content verification.

Reuse the existing DNS/WFP lexical validator via windows_path_parts without changing their diagnostics/results. Reject controls, reserved devices, dot/empty components, ADS, trailing dot/space and unsupported namespaces. Bare filenames lack location evidence: UNKNOWN. UNC/device/environment-rooted paths require explicit normalization upstream with provenance; no guessing. Percent signs within a drive-rooted path remain literal Windows filename text, never variable expansion. Missing/invalid target is listed once although both predicates retain their evidence rows. FALSE+UNKNOWN remains UNKNOWN. No filesystem access or script execution.

Creator Image/ProcessGuid and CreationUtcTime are optional raw context. CreationUtcTime is not verified historical creation time. Policy-test names are never automatically exempt; approvals/contents/provenance require independent evidence.

Implementation slices: (1) failing parser/contract tests; (2) lexical helper/profile/report integration; (3) independent32-event fixture and thirteen/fourteen-rule comparator; (4) full tests, offline browser checks, read-only review; (5) lesson, packaging and installed CLI verification. Preserve old rule snapshots/results/labels and immutable input hash. No general Sigma engine or automatic event correlation added.

Sources: [Sysmon Event11](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [PowerShell application control and policy-test files](https://learn.microsoft.com/en-us/powershell/scripting/security/app-control/application-control).
