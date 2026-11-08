# Next rule: reported-unsigned DLL from candidate user/Temp locations

User authorized selecting and implementing a useful high-coverage next rule, inventorying remaining types and comparing/test/explaining the result. Four-rule baseline: 3,362 total, 1,605 covered/evaluated, 1,757 without a rule. Largest uncovered types: Sysmon12 registry objects433, Sysmon7 image loads332, Security4658 handle-close223. Choose image-load analysis to add a distinct investigation family; do not equate event volume with threat coverage.

Local profile: Windows/Sysmon/image_load, integer EventID7. Fixed two predicates: ImageLoaded|candidate_dll_location: UserTemp and Signed|boolean_equals: false. Record-level Signed accepts only boolean or exact case-insensitive string true/false; integers, absent/error/unknown values remain UNKNOWN. SignatureStatus is context, not guessed truth.

Path model: case-insensitive fully drive-rooted Windows paths; accept slash spelling and explicit extended local \\?\ prefix. Require .dll suffix and directory-component boundaries. Candidate directories: Users\PROFILE\AppData, Downloads or Desktop; Windows\Temp; drive-root Temp. These are recorded-path heuristics, not ACL verification or proof of malicious loading. Known UNC paths are outside this local-location target. Relative, device/environment, dot-component, ADS or malformed paths are UNKNOWN. Preserve original evidence; no DLL loading or payload execution.

Steps: failing path/signature tests; implement bounded helper/profile/context; independently labeled unauthorized and authorized developer/updater/installer fixtures; reuse controlled four-v-five comparator; verify snapshots, shared rule outputs and label isolation; run full tests/browser/packaging and write lesson12. Inventory all remaining source families with counts before/after. Real recordings remain unlabeled; absence of candidate matches or recorded signature flags does not prove safety or production effectiveness.

References: Microsoft Sysmon Event7 (image load/signatures), Microsoft guidance on unsigned/unexpected modules, and MITRE DLL techniques. This rule does not claim complete side-loading detection or a complete Sigma engine.
