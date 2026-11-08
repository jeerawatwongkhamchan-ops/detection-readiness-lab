# Registry development fixtures

18 synthetic events, authored as scenarios rather than recorded incidents. No registry write, command or payload is executed. Labels express investigation policy including explicit authorization, not encoding/key-presence alone. Scenario notes are not detection inputs.

- R01–R03: unauthorized direct Run/RunOnce value writes.
- R04/R05/R14: authorized updater, setup completion and 32-bit-view application registration. These deliberately remain FPs under the investigation policy.
- R06/R08: RunOnceEx and RunTime are outside this specific target, not a general statement of benignness.
- R07: approved nested settings write, but flattened TargetObject could also denote a value name containing backslashes. UNKNOWN/excluded, not a guessed TN.
- R09–R12: missing target, unsupported hive mapping, missing action and key-only evidence. UNKNOWN/excluded.
- R13: Sysmon12 key creation, outside this Sysmon13 value-set rule.
- R15/R16: unchanged PowerShell/LSASS regression cases.
- R17/R18: another provider and invalid string EventID. R18 source applicability remains unresolved; do not coerce types or use labels to repair it.

Three-rule inventory: total18, covered15, no-rule2, unresolved1, evaluated10, incomplete6, matched8. Registry child: 14 routed, 13 confirmed applicable, 8 evaluated/scored, 6 incomplete, TP3/TN2/FP3/FN0. The old two-rule pack has no Registry score, not zero Registry FP/TN.

Run `python -m tools.compare_registry_pack` from the checkout to create before/after reports and comparison.json. Public data is optional and kept separate with `--public`; labels for real recordings remain unknown.
