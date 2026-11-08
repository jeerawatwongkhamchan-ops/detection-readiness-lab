import base64
import hashlib
import html
import json
from pathlib import Path
from string import Template


TEMPLATES = Path(__file__).with_name("templates")


def _h(value) -> str:
    return html.escape(str(value), quote=True)


def _json(value) -> str:
    return _h(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False))


def _percent(rate: dict) -> str:
    return "N/A" if rate["value"] is None else f"{rate['value']:.1%}"


def _badge(text: str) -> str:
    known = {"TP", "TN", "FP", "FN", "TRUE", "FALSE", "UNKNOWN", "MATCH", "NO MATCH"}
    style = text.lower().replace(" ", "-") if text in known else "neutral"
    return f'<span class="badge {style}">{_h(text)}</span>'


def _checks(checks: list[dict], label: str) -> str:
    if not checks:
        return '<p class="muted">Not run. See the event reason.</p>'
    rows = []
    for check in checks:
        state = "UNKNOWN" if check["result"] is None else str(check["result"]).upper()
        rows.append(f'<tr><th scope="row">{_h(check["field"])}</th><td>{_h(check["operator"])}</td>'
                    f'<td><code>{_json(check["expected"])}</code></td><td><code>{_json(check["actual"])}</code></td>'
                    f'<td>{_badge(state)}<br><small>{_h(check["reason"])}</small></td></tr>')
    return (f'<div class="table-scroll" tabindex="0" role="region" aria-label="{_h(label)}">'
            '<table class="checks"><thead><tr><th scope="col">Field</th><th scope="col">Operator</th>'
            '<th scope="col">Expected</th><th scope="col">Actual</th><th scope="col">Result / reason</th></tr></thead>'
            '<tbody>' + ''.join(rows) + '</tbody></table></div>')


def _events(report: dict) -> str:
    groups = []
    for index, event in enumerate(report["events"]):
        label = event["label"]
        truth = "UNLABELED" if label is None else "POSITIVE" if label["expected_positive"] else "NEGATIVE"
        outcome = "MATCH" if event["matched"] is True else "NO MATCH" if event["matched"] is False else event["status"].replace("_", " ").upper()
        verdict = event["classification"] or event["excluded_reason"].replace("_", " ").upper()
        evidence = '<p>No independent ground truth supplied. This event is excluded from quality metrics.</p>' if label is None else (
            f'<dl><dt>Expected positive</dt><dd>{_h(label["expected_positive"])}</dd>'
            f'<dt>Source</dt><dd>{_h(label["source"])}</dd><dt>Rationale</dt><dd>{_h(label["rationale"])}</dd></dl>')
        issues = ''.join(f'<li>{_h(kind)}: {_h(", ".join(event[kind]) or "none")}</li>' for kind in ("missing_fields", "invalid_fields"))
        steps = ''.join(f'<li>{_h(step)}</li>' for step in event["investigation_steps"])
        context = ''.join(f'<div><dt>{_h(key.replace("_", " "))}</dt><dd>{"Not supplied" if value is None else _json(value)}</dd></div>'
                          for key, value in event["context"].items())
        source_evidence = _checks(event["source_checks"], f"Source evidence event {index + 1}: {event['event_id']}")
        detection_evidence = _checks(event["checks"], f"Detection evidence event {index + 1}: {event['event_id']}")
        groups.append(f'''<tbody class="event-group" data-status="{_h(event['status'])}" data-classification="{_h(event['classification'] or '')}" data-labeled="{str(label is not None).lower()}" data-matched="{str(event['matched']).lower()}">
<tr class="event-summary"><th scope="row" data-label="Event"><code>{_h(event['event_id'])}</code></th>
<td data-label="Location">Line {_h(event['source_line'])}</td><td data-label="Rule result">{_badge(outcome)}</td>
<td data-label="Ground truth">{_badge(truth)}</td><td data-label="Assessment">{_badge(verdict)}</td></tr>
<tr class="event-detail"><td colspan="5"><details id="event-{index}"><summary>Inspect evidence <span class="muted">for {_h(event['event_id'])}</span></summary>
<div class="detail-content"><p class="event-reason">{_h(event['reason'])}</p><dl class="event-context">{context}</dl><ul class="issues">{issues}</ul>
<h3>Source applicability</h3>{source_evidence}
<h3>Detection conditions</h3>{detection_evidence}
<div class="detail-grid"><section><h3>Independent ground truth</h3>{evidence}</section>
<section><h3>Suggested investigation</h3><ol>{steps}</ol><p class="muted">These are suggested next steps, not additional findings.</p></section></div>
<details class="raw"><summary>Original JSONL line and parsed event</summary><p>Source line {_h(event['source_line'])}; original line ending omitted.</p>
<pre>{_h(event['raw_line'])}</pre><pre>{_json(event['raw_event'])}</pre></details></div></details></td></tr></tbody>''')
    return ''.join(groups)


def render_html(report: dict) -> str:
    summary = report["summary"]
    counts = summary["counts"]
    routed = "input_scope" in report["run"]
    stats = ''.join(f'<div><dt>{label}</dt><dd>{counts[key]}</dd></div>' for label, key in [
        ("Routed events" if routed else "Input events", "total"), ("Scored events", "scored"), ("Excluded from scoring", "unscored"), ("Data incomplete", "insufficient_data")])
    names = {"precision": "Precision", "recall": "Recall", "f1": "F1 score", "false_positive_rate": "False positive rate", "false_negative_rate": "False negative rate"}
    metrics = ''.join(f'<tr><th scope="row">{names[key]}</th><td class="metric-value">{_percent(rate)}</td>'
                      f'<td>{rate["numerator"]} / {rate["denominator"]}</td><td><code>{_h(rate["formula"])}</code></td></tr>'
                      for key, rate in summary["metrics"].items())
    coverage_names = {"evaluated_applicable": "Applicable events evaluated", "labeled_evaluated": "Evaluated events with labels",
                      "evaluated_total": "All events evaluated", "scored_total": "All events scored"}
    if routed:
        coverage_names.update({"evaluated_total": "Routed events evaluated", "scored_total": "Routed events scored"})
    coverage = ''.join(f'<div><dt>{coverage_names[key]}</dt><dd>{_percent(rate)} <small>{rate["numerator"]} / {rate["denominator"]}</small></dd></div>'
                       for key, rate in summary["coverage"].items())
    matrix = ''.join(f'<button type="button" class="matrix-cell {key.lower()}" data-outcome="{key}" aria-label="{key} {summary["confusion_matrix"][key]}: filter events">'
                     f'<span>{key}</span> <strong>{summary["confusion_matrix"][key]}</strong></button>' for key in ("TP", "FN", "FP", "TN"))
    missing = report["readiness"]["missing_fields"]
    invalid = report["readiness"]["invalid_fields"]
    readiness = (f'<p><strong>Required:</strong> {_h(", ".join(report["readiness"]["required_fields"]))}</p>'
                 f'<p><strong>Confirmed applicable:</strong> {counts["applicable"]} · <strong>Source unknown:</strong> {counts["applicability_unknown"]} · '
                 f'<strong>Not applicable:</strong> {counts["not_applicable"]}</p>'
                 f'<p><strong>Missing fields:</strong> {_h(", ".join(f"{k} ({v})" for k, v in missing.items()) or "none")}</p>'
                 f'<p><strong>Invalid fields:</strong> {_h(", ".join(f"{k} ({v})" for k, v in invalid.items()) or "none")}</p>'
                 f'<p><strong>Matched:</strong> {counts["matched"]} · <strong>Not matched:</strong> {counts["not_matched"]} · '
                 f'<strong>Unlabeled:</strong> {counts["unlabeled"]}</p>')
    inputs = ''.join(f'<tr><th scope="row">{_h(role)}</th><td>{_h(item["path"])}</td><td><code>{_h(item["sha256"])}</code></td></tr>'
                     for role, item in report["inputs"].items() if item is not None)
    limitations = ''.join(f'<li>{_h(item)}</li>' for item in report["limitations"])
    script = (TEMPLATES / "report.js").read_text(encoding="utf-8")
    script_hash = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    input_scope = (f'<p class="run-meta" id="input-scope">Original input events: {_h(report["run"]["input_total"])} · '
                   f'Routed events: {counts["total"]}. {_h(report["run"]["input_scope"])}</p>') if routed else ''
    scope = report["rule"]["logsource"]
    rule_scope = f'{scope["product"]} / {scope["service"]} / {scope["category"]} (integer EventID {report["readiness"]["source_contract"]["EventID"]})'
    return Template((TEMPLATES / "report.html").read_text(encoding="utf-8")).substitute(
        title=_h(report["rule"]["title"]), rule_id=_h(report["rule"]["id"]), timestamp=_h(report["run"]["timestamp_utc"]),
        version=_h(report["tool"]["version"]), total=counts["total"], scored=counts["scored"], stats=stats,
        metrics=metrics, coverage=coverage, matrix=matrix, readiness=readiness, events=_events(report),
        inputs=inputs, limitations=limitations, policy=_h(report["policy"]["incomplete_data"]),
        rule_scope=_h(rule_scope), comparison=_h(report["policy"]["detection_comparison"]), input_scope=input_scope,
        selector_count="two" if len(report["rule"]["detection"]) == 3 else str(len(report["rule"]["detection"]) - 1),
        rule_source=_h(report["rule"]["source_text"]), css=(TEMPLATES / "report.css").read_text(encoding="utf-8"),
        script=script, script_hash=script_hash,
    )
