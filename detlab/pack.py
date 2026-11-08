"""Shared-snapshot rule dispatch and unique-event coverage accounting."""
import io
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from detlab import __version__
from detlab.detection import check_source, validate_supported_rule
from detlab.inputs import _json_data, parse_events, parse_labels, parse_rule
from detlab.report import _snapshot, assemble_report

MAX_RULES = 64


def build_pack(rule_paths: list[Path], events_path: Path, labels_path: Path | None = None) -> dict:
    if not 1 <= len(rule_paths) <= MAX_RULES:
        raise ValueError(f"A pack requires 1 to {MAX_RULES} rule files")
    rules, ids, inputs = [], set(), {}
    for index, path in enumerate(rule_paths):
        text, snapshot = _snapshot(path)
        rule = parse_rule(text, path)
        validate_supported_rule(rule)
        if rule["id"] in ids:
            raise ValueError(f"Duplicate rule ID: {rule['id']}")
        ids.add(rule["id"])
        inputs[f"rule_{index}"] = snapshot
        rules.append((rule, text, snapshot))
    events_text, inputs["events"] = _snapshot(events_path)
    events = parse_events(events_text, events_path)
    lines = list(io.StringIO(events_text, newline=None))
    routed = [[] for _ in rules]
    confirmed = [set() for _ in rules]
    records, families = [], {}
    for event in events:
        data = event["data"]
        candidates, applicable = [], []
        for index, (rule, _, _) in enumerate(rules):
            checks = check_source(rule, data)
            if not any(c["result"] is False for c in checks):
                routed[index].append(event)
                candidates.append(rule["id"])
            if all(c["result"] is True for c in checks):
                applicable.append(rule["id"])
                confirmed[index].add(data["event_id"])
        status = "covered" if applicable else "source_unknown" if candidates else "no_applicable_rule"
        event_type = data.get("EventID")
        type_label = str(event_type) if type(event_type) is int else f"{json.dumps(event_type)} [invalid {type(event_type).__name__}]"
        records.append({"event_id": data["event_id"], "source_line": event["source_line"],
            "provider": data.get("source"), "event_type": event_type, "event_type_label": type_label, "coverage_status": status,
            "applicable_rule_ids": applicable, "candidate_rule_ids": candidates,
            "raw_event": data, "raw_line": lines[event["source_line"] - 1].rstrip("\n")})
        key = json.dumps([data.get("source"), data.get("EventID")], sort_keys=True)
        family = families.setdefault(key, {"provider": data.get("source"), "event_type": data.get("EventID"),
            "family_id": len(families), "event_type_label": type_label,
            "count": 0, "covered": 0, "source_unknown": 0, "no_applicable_rule": 0})
        records[-1]["family_id"] = family["family_id"]
        family["count"] += 1
        family[status] += 1
    inputs["labels"] = None
    label_sets = {}
    if labels_path is not None:
        label_text, inputs["labels"] = _snapshot(labels_path)
        label_sets = _json_data(label_text)
        if not isinstance(label_sets, dict) or not set(label_sets) <= ids:
            raise ValueError(f"{labels_path}: pack labels must be an object keyed by known rule IDs")
    reports, results = [], {e["data"]["event_id"]: [] for e in events}
    for index, (rule, text, snapshot) in enumerate(rules):
        labels = parse_labels(json.dumps(label_sets.get(rule["id"], {})), labels_path or Path("<no labels>"), confirmed[index])
        model = assemble_report(text, snapshot, events_text, inputs["events"], routed[index], labels, inputs["labels"])
        model["run"].update({"input_total": len(events), "input_scope": "Routed compatible or unresolved-source events only; all other events remain in pack inventory."})
        model["policy"]["label_scope_rule_id"] = rule["id"]
        reports.append({"report": model, "report_href": None})
        for result in model["events"]:
            results[result["event_id"]].append((rule["id"], result))
    for record in records:
        related = results[record["event_id"]]
        for field, predicate in [
            ("matched_rule_ids", lambda r: r["matched"] is True),
            ("evaluated_rule_ids", lambda r: r["status"] == "evaluated"),
            ("incomplete_rule_ids", lambda r: r["status"] == "insufficient_data"),
        ]:
            record[field] = [rule_id for rule_id, result in related if predicate(result)]
    counts = Counter(r["coverage_status"] for r in records)
    return {
        "report_type": "rule_pack", "schema_version": "1.0",
        "tool": {"name": "Detection Readiness Lab", "version": __version__},
        "timestamp_utc": datetime.now(timezone.utc).isoformat(), "inputs": inputs,
        "summary": {"total": len(events), "rules": len(rules),
            **{name: counts[name] for name in ("covered", "no_applicable_rule", "source_unknown")},
            "evaluated_events": sum(bool(r["evaluated_rule_ids"]) for r in records),
            "incomplete_events": sum(bool(r["incomplete_rule_ids"]) for r in records),
            "matched_events": sum(bool(r["matched_rule_ids"]) for r in records),
            "event_rule_evaluations": sum(len(item["report"]["events"]) for item in reports)},
        "inventory": sorted(families.values(), key=lambda f: -f["count"]),
        "rules": reports, "events": records,
        "limitations": ["Coverage means an applicable rule exists, not that attacks are comprehensively detected.",
            "No match does not prove benign activity. Missing source context is not an unsupported-source negative.",
            "Quality metrics are per rule and require independent rule-specific labels; no global matrix is computed.",
            "LSASS read rights do not prove a memory read, credential theft or lack of authorization.",
            "Only documented local rule profiles are supported; this is not a general Sigma engine."],
    }
