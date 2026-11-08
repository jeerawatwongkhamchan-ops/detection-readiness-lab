# Registry Run/RunOnce contract

User-authorized scope: add a Registry Run/RunOnce rule, compare two vs three rules on identical snapshots, test FP/near-miss/incomplete cases and explain the code in Thai. Existing commands, labels and two-rule samples remain unchanged.

- Source: Windows Sysmon registry_set, integer EventID 13. EventType must equal SetValue. Event12 create/delete and Event14 rename remain outside this rule; do not count all registry events as covered.
- TargetObject must identify a value directly below Software\Microsoft\Windows\CurrentVersion\Run or RunOnce, optionally Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run/RunOnce. Case-insensitive path components; exact component boundaries. HKLM/HKCU long and short aliases, HKU SID-shaped user hives and equivalent native \REGISTRY\MACHINE/USER paths are supported explicitly. No expansion of arbitrary abbreviations or slash substitution.
- RunOnceEx, Policies paths and value names merely containing Run are not broadened into this target. Nested-looking targets are UNKNOWN: Registry value names can contain backslashes, so a flattened TargetObject cannot distinguish them from subkeys. A key-only target, malformed path, unknown hive spelling, missing fields or invalid types also yield UNKNOWN where parsing cannot decide. Details and Image are investigation context; a value change does not establish successful startup, authorization or maliciousness.
- New fixed local operators: TargetObject|registry_run_value: Run/RunOnce and EventType|equals: SetValue under AND. Not standard Sigma compatibility. No registry writes or payload execution.
- Steps: failing unit tests; implement path parser/profile/report context; add independent synthetic labels; compare matched source/label hashes and old-rule results; browser/full-suite verification; lesson10 and source-tree distribution checks.
- Original 3,362 public records remain the baseline. New rule metrics require independent per-rule labels; no-label real alerts stay N/A. Old packs without a registry rule have no registry score, not zero FP or TN. Shared old/new rules must retain identical evidence/predictions/scores.

References: https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys and https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
