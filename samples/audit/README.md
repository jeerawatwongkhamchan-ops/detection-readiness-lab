# Security Audit Log clearing fixtures

18 synthetic records; no Windows log-clearing command or API is executed. Labels are independent scenario investigation-policy decisions, not the rule's output. Scenario notes are not detection inputs.

- A01–A03: unauthorized clears, including an Administrator account and a case without structured actor fields.
- A04/A05/A18: explicitly approved maintenance after archival, isolated incident-response exercise and training reset. These intentionally remain investigation-policy FPs even though the observed clearing behavior is real in the scenario.
- A06/A07: **injected wrong-channel negative controls**, not examples of legitimate Windows1102 records. They exercise the exact Security condition; their TN counts do not estimate a production benign population or prove safety.
- A08/A09: missing/invalid channel, excluded as UNKNOWN.
- A10–A13: different provider or other event types; no silent source alias, no confusion between clearing, shutdown and log full.
- A14: string EventID, unresolved applicability; labels do not repair source typing.
- A15–A17: unchanged existing PowerShell/LSASS/Registry cases.

After four rules: total18, covered13, no-rule4, unresolved1, evaluated11, incomplete3, matched9. Audit child: 11 routed, 10 confirmed applicable, 8 evaluated/scored, 3 incomplete, TP3/TN2/FP3/FN0. Before three rules: covered/evaluated3 and no Audit score, not zero Audit FP/TN.

The same account name appears in unauthorized A02 and approved A04; approval is not inferable from that name. If operational policy requires investigating every Security1102, the approved clear scenarios become behavior-positive under a separately declared labeling policy. Do not change labels merely to improve scores.
