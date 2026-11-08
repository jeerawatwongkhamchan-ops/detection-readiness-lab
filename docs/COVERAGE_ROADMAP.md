# Coverage inventory and proposed next scope

Read-only inventory of the pinned normalized public inputs on 2026-11-06. This document proposes future work; it does not claim these features or extra detection rules are implemented.

## What the current counts mean

All 3,362 events were parsed and checked for applicability. The current PowerShell rules inspect detection predicates on the 69 Sysmon EventID 1 events. The other 3,293 were classified outside that rule's logsource/event-type scope. They were not silently dropped, and they are neither negatives nor missed attacks.

| Provider / event family | Events |
|---|---:|
| Sysmon 1 — process creation | 69 |
| Sysmon 10 — process access | 1,406 |
| Sysmon 12 / 13 — registry create/delete and value set | 562 |
| Sysmon 7 — image load | 332 |
| Sysmon 22 — DNS query | 55 |
| Other Sysmon events | 55 |
| Microsoft-Windows-Security-Auditing | 657 |
| PowerShell and Microsoft-Windows-PowerShell | 224 |
| Microsoft-Windows-WMI-Activity and Microsoft-Windows-Eventlog | 2 |
| Total | 3,362 |

Counts were computed from data/external/normalized/otrf-empire.jsonl, otrf-http.jsonl and splunk-encoded.jsonl, without executing their contents. Provider and EventID are a combined key: the same numeric ID under another provider is not the same event type. [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) defines these Sysmon event families. Source hashes and licenses remain in tools/public_log_sources.json.

## A useful public project

Recommended direction: retain Detection Readiness Lab as a reproducible offline detection-validation tool. Users supply supported telemetry, a rule pack and optional independent ground truth, then receive coverage, field-readiness, rule outcomes, evidence and version comparisons. It is useful for analysts testing rules before deployment and for contributors submitting regression cases. Current v2 YAML uses local operators; sharing the project does not make that YAML standard Sigma-compatible.

Two separate goals must be reported:

1. **Account for every input event:** source/type inventory, normalization outcome and original evidence; distinguish supported, unsupported and malformed data explicitly.
2. **Apply relevant detection logic:** route events to compatible rules. Report evaluated/matched/not-matched/insufficient-data per rule, and explicitly identify event families with no rule. Adding an event-counting rule does not establish meaningful threat coverage.

A clean event with no matches is not proven benign. An event with no applicable rule is not an FN. Missing fields must not be filled from labels. Attack coverage, telemetry coverage and labeled-data quality are separate measurements.

## Proposed implementation order

1. **Reusable import and inventory.** Formalize supported JSONL/XML mappings, source/provider identity and field contracts. Retain hashes, native IDs and unknown fields. Account for every event, including unsupported types. Existing public adapters are dataset-specific; general import is new work. EVTX and live ingestion are later extensions.
2. **Multiple rules with strict dispatch.** Select rules by provider, EventID and declared fields. Preserve old rule behavior and reject unsupported syntax explicitly. Keep local Detlab extensions distinct from any explicitly supported standard Sigma subset; do not claim full Sigma support. [Sigma documentation](https://sigmahq.io/docs/basics/rules.html) separates logsource, detection and metadata.
3. **Small reviewed rule pack.** Retain encoded PowerShell; add candidate rules for access to LSASS, registry Run/RunOnce changes, and audit-log clearing. Specify each rule's behavior, required fields and limitations before implementing. An LSASS access, persistence-key modification or log clear is an investigation signal, not by itself proof of maliciousness. Do not alert on every record just to increase coverage.
4. **Rule-specific tests and truth.** Add positive, representative benign, near-miss, incomplete and unsupported-source cases per rule; keep tuning and held-out evaluation separate. Multi-rule labels need rule ID plus event ID (or a separately defined correlation unit), not one universal event-level boolean. Keep legacy labels backward compatible. Report metrics per rule; count unique events separately from event-rule evaluations.
5. **Reviewable reports and release.** Show inventory by event family, rules attempted, missing fields, unmatched/unsupported events and evidence. Publish installation instructions, one-command demo, pinned sample provenance/licenses, reproducible comparisons and CI results. Existing local checks do not establish remote CI results. Partition or paginate evidence before claiming support for substantially larger inputs.
6. **Later investigation context.** Link related process/network/DNS/registry events using compatible host, time and process identity fields where available. Declare correlation assumptions and gaps; lack of a related event is not proof of absence. Some events may be contextual evidence without a dedicated alerting rule.

## Acceptance criteria for the next release

- Every input event appears in the accounting report; counts reconcile to source totals.
- Each shipped rule has a declared supported logsource, required-field validation, traceable predicates and independent regression fixtures.
- No-label data retains N/A quality metrics. Missing/unsupported data remains separate from negatives.
- Adding rules cannot change the preserved legacy comparison results silently.
- Sharing/installing from a clean checkout reproduces the documented demo without private learner files or pre-existing ignored outputs.
- Coverage gaps remain visible; no claim that processing all events detects all attacks.

The next concrete implementation slice should be inventory plus multi-rule dispatch, then one additional reviewed rule end-to-end. This proposal does not promise that all 3,362 events should generate alerts or that every event type needs its own alerting rule.
