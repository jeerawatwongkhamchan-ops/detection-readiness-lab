# Two-rule synthetic demo

These 16 events are independently defined scenarios, not recorded incidents. No payload is executed. Labels express an investigation policy including scenario authorization, not simply behavior presence. The evaluator does not read scenario notes when making decisions.

P01–P04 test PowerShell; L01–L08 test LSASS access. U01/U02/U04 have no applicable shipped rule. U03 has no provider and remains source-unresolved; it is not mislabeled as an unsupported-source negative. SourceImage helps investigation but does not determine authorization and is not a required predicate.

Expected accounting: 16 total, 12 confirmed covered, 3 no-rule, 1 unresolved; 13 event-rule evaluations; 9 unique evaluated events; 4 events with incomplete evidence; 5 unique events with matches. PowerShell scores TP1/TN1/FP1/FN0. LSASS scores TP2/TN3/FP1/FN0; L05/L06 and U03 are not scored. There is deliberately no global confusion matrix.

LSASS granted access includes PROCESS_VM_READ (0x0010) in L01/L03/L07. L03 is a deliberately visible authorized-scanner FP; no blanket scanner/user whitelist is added. Query-only L02 does not match. These fixture metrics are not production effectiveness estimates.
