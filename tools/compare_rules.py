"""Compare preserved v1 and v2 on identical inputs; never execute log commands."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from detlab.report import build_report, write_reports

ROOT = Path(__file__).resolve().parents[1]


def main():
    output = ROOT / "output/rule-comparison"
    output.mkdir(parents=True, exist_ok=True)
    baseline = json.loads((ROOT / "output/public-logs/benchmark.json").read_text(encoding="utf-8"))
    old_path = ROOT / "rules/powershell_encoded.yml"
    if hashlib.sha256(old_path.read_bytes()).hexdigest() != baseline["rule_sha256"]:
        raise ValueError("Original baseline rule changed; refusing a misleading comparison")
    datasets = [
        ("labeled-fixtures", ROOT / "samples/comparison/events.jsonl", ROOT / "samples/comparison/labels.json", True),
        ("original-lessons", ROOT / "samples/events.jsonl", ROOT / "samples/labels.json", True),
        ("public-process-creation", ROOT / "data/external/normalized/process-creation.jsonl", None, True),
    ]
    for data in baseline["datasets"]:
        path = ROOT / "data/external/normalized" / f"{data['id']}.jsonl"
        if hashlib.sha256(path.read_bytes()).hexdigest() != data["normalized_sha256"]:
            raise ValueError(f"Normalized baseline input changed: {path}")
        datasets.append((data["id"], path, None, False))
    summary = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "datasets": [],
               "policy": "Synthetic labels reflect scenario investigation policy, not proof of encoding alone. Public telemetry has no event-level labels; FP/FN remain unknown. Same development datasets, not held-out validation."}
    for name, events, labels, export in datasets:
        reports = [build_report(path, events, labels) for path in (old_path, ROOT / "rules/powershell_encoded_v2.yml")]
        old, new = reports
        if old["inputs"]["events"] != new["inputs"]["events"] or old["inputs"]["labels"] != new["inputs"]["labels"]:
            raise ValueError("Inputs changed between evaluations; rerun on stable snapshots")
        old_events = {e["event_id"]: e for e in old["events"]}
        changes = []
        for event in new["events"]:
            before = old_events[event["event_id"]]
            if (before["matched"], before["status"]) != (event["matched"], event["status"]):
                changes.append({"event_id": event["event_id"], "old_matched": before["matched"],
                    "new_matched": event["matched"], "old_status": before["status"], "new_status": event["status"],
                    "old_classification": before["classification"], "new_classification": event["classification"],
                    "old_checks": before["checks"], "new_checks": event["checks"], "raw_event": event["raw_event"]})
        entry = {"id": name, "inputs": old["inputs"], "old": old["summary"], "new": new["summary"],
                 "rule_hashes": {"old": old["rule"]["content_sha256"], "new": new["rule"]["content_sha256"]},
                 "changes": changes}
        summary["datasets"].append(entry)
        if export:
            for version, report in zip(("old", "new"), reports):
                write_reports(report, output / name / version, overwrite=True)
        print(name, 'matches', old["summary"]["counts"]["matched"], '->', new["summary"]["counts"]["matched"],
              'matrix', old["summary"]["confusion_matrix"], '->', new["summary"]["confusion_matrix"], flush=True)
    (output / "comparison.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
