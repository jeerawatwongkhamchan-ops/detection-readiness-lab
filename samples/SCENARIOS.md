# Synthetic log scenarios

All six records are handwritten learning fixtures, not collected attack telemetry. Commands and payload placeholders are inert strings: the tool reads data and never executes these commands. No encoded payload or example.ps1 is supplied.

The source and EventID fields describe the intended normalized Sysmon Process Creation format; event_id is our dataset's unique ID, not the Sysmon EventID. Future real-log import must assign unique dataset IDs and preserve provenance.

| ID | Scenario intent | Intended future test |
|---|---|---|
| E-001 | A controlled target-behavior scenario using the exact encoded-command marker | TP |
| E-002 | An ordinary Notepad launch | TN |
| E-003 | An authorized administrator scenario using the same encoded-command marker | FP |
| E-004 | A controlled target-behavior scenario using a script file rather than the marker | FN |
| E-005 | A target scenario whose CommandLine was deliberately omitted | Insufficient data |
| E-006 | A marker-matching scenario with unknown authorization/context | Unlabeled |

These are scenario intentions defined before rule evaluation, not verdicts obtained from reading these command lines. In particular, the command line alone cannot establish E-001 as malicious or E-003 as authorized; those meanings come from the synthetic scenario setup. Independent labels and rationales are now in labels.json (Lesson 4); SCENARIO-01 through SCENARIO-05 correspond to E-001 through E-005. E-006 intentionally has no ground truth. The inspect commands only read/validate records and labels, and assign no TP/TN/FP/FN classifications.

The evaluation target in this toy dataset is the scenario-defined target PowerShell activity, including a script-file scenario; the encoded-command rule is a deliberately narrow proxy. expected_positive does not mean "contains this rule's literal string". Authorized activity E-003 remains negative despite the marker, and E-004 remains positive despite lacking it. If the target is redefined in a future dataset, label rationale and scope must be reviewed independently of observed rule scores.

These six records exercise program behavior; they do not measure detection quality in production.
