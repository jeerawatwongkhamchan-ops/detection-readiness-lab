# Report format — schema 1.0

One report represents one rule evaluated against one input set. HTML and JSON are rendered from the same Python object.

| Key | Contents |
|---|---|
| schema_version | String `1.0`; consumers should reject unsupported major schemas |
| tool | Program name and version |
| run | UTC generation timestamp and evaluation unit |
| inputs | rule/events/optional labels: resolved path, SHA-256 and byte count; labels is null if absent |
| rule | ID, title, supported logsource/detection, rule-content hash and original YAML text |
| policy | Profile-specific comparison, incomplete-data, scoring and undefined-rate policies |
| summary.counts | Total/applicable/evaluated/scored/labels/exclusions and prediction counts |
| summary.confusion_matrix | TP/TN/FP/FN counts on scored events only |
| summary.metrics | Precision, recall, F1, FPR, FNR objects with value, numerator, denominator, formula |
| summary.coverage | Evaluation and scoring fractions, including confirmed-applicable denominator |
| readiness | Supported subset, required fields, missing/invalid field counts and source contract |
| events | Ordered per-event evidence and outcomes |
| limitations | Scope and interpretation limits |

Each event has `event_id`, `source_line`, `raw_line` (line ending omitted), `raw_event`, optional context values, `source_checks`, `checks`, `status`, nullable `matched`, missing/invalid field lists, reason, nullable label/classification, excluded_reason and investigation_steps.

Checks preserve selection/field/operator/expected/actual/result/reason. Result is true, false or null. `status` is `evaluated`, `insufficient_data`, or `not_applicable`. Classification is TP/TN/FP/FN or null; exclusion reason is insufficient_data/not_applicable/unlabeled or null. A null label means unknown truth, never negative. Suggested investigation steps are recommendations, not observations.

Legacy detection operators remain endswith/contains. The v2 local profile emits win_basename/powershell_encoded_switch and a matching policy.detection_comparison description; consumers should display operator/reason from the trace rather than assume substring semantics. Unsupported or ambiguous v2 startup syntax yields UNKNOWN/insufficient_data with CommandLine in invalid_fields. The schema structure is unchanged; these local operators are not standard Sigma modifiers.

Metric values are fractions in [0,1], not percentages. A zero denominator yields value=null; clients should display N/A. For example F1 can have numerator=2 and denominator=4; do not assume every numerator is an event count.

Counts of labeled/unlabeled events cover all inputs. Scored is the subset of evaluated events with known labels. `coverage.labeled_evaluated` uses scored/evaluated, not all labeled/evaluated. Applicability unknown is separate from confirmed applicable and known not-applicable.

```python
import json
from pathlib import Path

report = json.loads(Path("output/demo/report.json").read_text(encoding="utf-8"))
assert report["schema_version"] == "1.0"
false_negatives = [event for event in report["events"] if event["classification"] == "FN"]
for event in false_negatives:
    print(event["event_id"], event["source_line"], event["reason"])
```

The report contains the supplied raw evidence. Review/redact sensitive fields before sharing a report. The application does not upload inputs or report content.
