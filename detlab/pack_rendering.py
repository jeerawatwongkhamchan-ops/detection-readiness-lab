"""Offline inventory rendering; dynamic evidence is inserted as text, never HTML."""
import base64
import hashlib
import json
from string import Template

from detlab.rendering import TEMPLATES, _h, _percent


def render_pack_html(report: dict) -> str:
    counts = report["summary"]
    stats = ''.join(f'<div><dt>{label}</dt><dd>{counts[key]}</dd></div>' for key, label in [
        ("total", "Input events"), ("covered", "Applicable rule exists"), ("no_applicable_rule", "No applicable rule"),
        ("source_unknown", "Source unresolved"), ("matched_events", "Events with matches")])
    inventory = ''.join(f'<tr><th scope="row">{_h(f["provider"])}<small>Event ID {_h(f["event_type_label"])}</small></th>'
        f'<td>{f["count"]}</td><td>{f["covered"]}</td><td>{f["no_applicable_rule"]}</td><td>{f["source_unknown"]}</td></tr>'
        for f in report["inventory"])
    if not inventory:
        inventory = '<tr><td colspan="5">No input events. All counts are zero.</td></tr>'
    rules = []
    for entry in report["rules"]:
        child = entry["report"]
        summary, rule = child["summary"], child["rule"]
        link = (f'<a href="{_h(entry["report_href"])}">Open rule evidence: {_h(rule["title"])}</a>'
                if entry["report_href"] else '<span>Detail report not exported</span>')
        rules.append(f'<article class="rule-card"><h3>{_h(rule["title"])}</h3><p class="muted">'
            f'Event ID {child["readiness"]["source_contract"]["EventID"]} · {summary["counts"]["evaluated"]} evaluated · '
            f'{summary["counts"]["insufficient_data"]} incomplete · <strong>{summary["counts"]["matched"]} matched</strong></p>'
            f'<p>Precision {_percent(summary["metrics"]["precision"])} · Recall {_percent(summary["metrics"]["recall"])}'
            f' · {summary["counts"]["scored"]} scored</p><p>{link}</p></article>')
    provenance = ''.join(f'<tr><th scope="row">{_h(role)}</th><td>{_h(value["path"])}</td>'
        f'<td><code>{_h(value["sha256"])}</code></td></tr>' for role, value in report["inputs"].items() if value is not None)
    data = {"events": report["events"], "inventory": report["inventory"],
            "rules": [{"id": e["report"]["rule"]["id"], "title": e["report"]["rule"]["title"],
                       "href": e["report_href"]} for e in report["rules"]]}
    payload = json.dumps(data, ensure_ascii=False, allow_nan=False).replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e')
    script = (TEMPLATES / "pack.js").read_text(encoding="utf-8")
    script_hash = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    return Template((TEMPLATES / "pack.html").read_text(encoding="utf-8")).substitute(
        total=counts["total"], stats=stats, inventory=inventory, rules=''.join(rules), inputs=provenance,
        rule_count=counts["rules"], evaluations=counts["event_rule_evaluations"], evaluated=counts["evaluated_events"],
        incomplete=counts["incomplete_events"], timestamp=_h(report["timestamp_utc"]), version=_h(report["tool"]["version"]),
        limitations=''.join(f'<li>{_h(item)}</li>' for item in report["limitations"]), data=payload,
        css=(TEMPLATES / "report.css").read_text(encoding="utf-8") + (TEMPLATES / "pack.css").read_text(encoding="utf-8"),
        script=script, script_hash=script_hash)
