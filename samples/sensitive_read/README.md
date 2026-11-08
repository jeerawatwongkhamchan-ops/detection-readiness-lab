# Sensitive Registry query fixtures

All26 events are synthetic, not captured attack positives. Independent labels describe whether the scenario calls for unauthorized sensitive-Registry query investigation. No queried data or recovered credentials are inferred.

| IDs | Scenario / handling |
|---|---|
| A01–A03 | Unauthorized LSA, SAM and SECURITY queries: TP3. A03 omits optional process/actor context. |
| A04 | Approved SAM backup query: FP. |
| A05 | Approved LSA security audit: FP. |
| A06 | Approved SECURITY endpoint scan: FP. |
| A07–A10 | Authorized environment query, injected File object-type control, injected no-query-bit control and LsaBackup near miss: TN4. A08/A09 are boundary controls, not representative real Registry query operations. |
| A11 | Unauthorized query of another credential-provider configuration tree: scope-limit FN against the broader review goal. No claim secrets exist there or were recovered. |
| A12–A16 | Missing/damaged target, mask, type, hive and empty components: UNKNOWN. Labels cannot repair evidence. |
| A17–A19 | Wrong provider, string4663 and wrong4656; no cross-scope labels. |
| A20–A26 | Seven previous-profile positive controls with original independent labels preserved. Two Event13 controls are routed to both Run and service-value rules; do not copy labels across rules. |

New rule17 routed =16 applicable +1 unresolved source.11 scored/evaluated,6 incomplete: TP3/TN4/FP3/FN1. Pack26: covered7→23, evaluated7→18, event-rule pairs9→26; source unknown0→1 (new provider candidate becomes visible). No aggregate matrix across rules.

All monitored numbered control sets are in scope as recorded; no active-set equivalence is assumed. ObjectType Key is required before interpreting bit0x1 as KEY_QUERY_VALUE. No Registry APIs, credential tools, service configuration or audit configuration changes are run.

Run `python -m tools.compare_sensitive_pack`. See [Thai lesson15](../../lessons/15-sensitive-registry-read.md).
