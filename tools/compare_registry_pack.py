"""Reproduce two-versus-three-rule development comparisons without executing logs."""
import argparse
import hashlib
import json
import zipfile
from pathlib import Path

from detlab.inputs import MAX_INPUT_BYTES
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.public_log_benchmark import normalize_json

ROOT = Path(__file__).resolve().parents[1]
OLD_RULES = [ROOT / "rules/powershell_encoded_v2.yml", ROOT / "rules/lsass_access.yml"]
NEW_RULES = OLD_RULES + [ROOT / "rules/registry_run.yml"]


def compare(events: Path, labels: Path | None, output: Path, *, before_rules=None, after_rules=None,
            finding_name: str = "registry") -> dict:
    before_rules = OLD_RULES if before_rules is None else before_rules
    after_rules = NEW_RULES if after_rules is None else after_rules
    if len(after_rules) != len(before_rules) + 1:
        raise ValueError("Comparison requires exactly one added rule")
    after = build_pack(after_rules, events, labels)
    output.mkdir(parents=True, exist_ok=True)
    before_labels = None
    if labels is not None:
        # Preserve independently supplied labels, never derive truth from rule outcomes.
        subset = {entry["report"]["rule"]["id"]: {e["event_id"]: e["label"] for e in entry["report"]["events"] if e["label"] is not None}
                  for entry in after["rules"][:len(before_rules)]}
        before_labels = output / "before-labels.json"
        before_labels.write_text(json.dumps(subset, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    before = build_pack(before_rules, events, before_labels)
    if before["inputs"]["events"] != after["inputs"]["events"]:
        raise ValueError("Input changed between runs; comparison aborted")
    for old, new in zip(before["rules"], after["rules"]):
        if old["report"]["inputs"]["rule"] != new["report"]["inputs"]["rule"]:
            raise ValueError("Shared rule snapshot changed; comparison aborted")
        if old["report"]["events"] != new["report"]["events"] or old["report"]["summary"] != new["report"]["summary"]:
            raise ValueError("A shared rule changed its outcomes or labels; comparison aborted")
    write_pack_reports(before, output / "before", overwrite=True)
    write_pack_reports(after, output / "after", overwrite=True)
    added = after["rules"][-1]["report"]
    total = after["summary"]["total"]
    result = {"events_input": after["inputs"]["events"], "before": before["summary"], "after": after["summary"],
        "inventory_before": before["inventory"], "inventory_after": after["inventory"],
        "before_inputs": before["inputs"], "after_inputs": after["inputs"], "shared_rule_results_unchanged": True,
        "coverage_delta": after["summary"]["covered"] - before["summary"]["covered"],
        "evaluated_delta": after["summary"]["evaluated_events"] - before["summary"]["evaluated_events"],
        "coverage_fraction_before": before["summary"]["covered"] / total if total else None,
        "coverage_fraction_after": after["summary"]["covered"] / total if total else None,
        f"{finding_name}_summary": added["summary"],
        f"{finding_name}_matches": [{"event_id": e["event_id"], "source_line": e["source_line"], "checks": e["checks"]} for e in added["events"] if e["matched"]],
        "false_positive_event_ids": [e["event_id"] for e in added["events"] if e["classification"] == "FP"] if labels else None,
        "limits": "No previous added rule means no previous score for that behavior, not zero FP/TN. Public data has no event labels; matches are not confirmed attacks."}
    (output / "comparison.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(output.name, 'covered', before["summary"]["covered"], '->', after["summary"]["covered"],
          'evaluated', before["summary"]["evaluated_events"], '->', after["summary"]["evaluated_events"],
          finding_name + ' matches', added["summary"]["counts"]["matched"], flush=True)
    return result


def public_inputs() -> tuple[Path, Path]:
    baseline = json.loads((ROOT / "output/public-logs/benchmark.json").read_text(encoding="utf-8"))
    normalized = ROOT / "data/external/normalized"
    parts = []
    for dataset in baseline["datasets"]:
        raw = (normalized / f"{dataset['id']}.jsonl").read_bytes()
        if hashlib.sha256(raw).hexdigest() != dataset["normalized_sha256"]:
            raise ValueError("Pinned normalized input changed; rerun original benchmark")
        parts.append(raw)
    combined = b"".join(parts)
    if len(combined) > MAX_INPUT_BYTES:
        raise ValueError("Combined input exceeds lab limit")
    original = normalized / "public-original-3362.jsonl"
    original.write_bytes(combined)
    catalog = json.loads((ROOT / "tools/public_log_sources.json").read_text(encoding="utf-8"))
    source = next(e for e in catalog if e["local"] == "otrf/registry_run_elevated.zip")
    archive = ROOT / "data/external" / source["local"]
    raw = archive.read_bytes()
    if len(raw) != source["bytes"] or hashlib.sha256(raw).hexdigest() != source["sha256"]:
        raise ValueError("Registry archive hash/size mismatch")
    member = "empire_persistence_registry_modification_run_keys_elevated_user_2020-07-22001847.json"
    with zipfile.ZipFile(archive) as z:
        if z.getinfo(member).file_size > MAX_INPUT_BYTES:
            raise ValueError("ZIP member exceeds lab limit")
        payload = z.read(member)
    rows = normalize_json(payload.decode("utf-8-sig"), "otrf-registry-run")
    payload_hash = hashlib.sha256(payload).hexdigest()
    for row in rows:
        row["external_provenance"].update({"source_sha256": source["sha256"], "member": member, "payload_sha256": payload_hash})
    registry = normalized / "otrf-registry-run.jsonl"
    registry.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8", newline="\n")
    return original, registry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", action="store_true", help="Also compare pinned public inputs after downloading the source catalog and running the original benchmark")
    args = parser.parse_args()
    output = ROOT / "output/registry-comparison"
    results = {"synthetic": compare(ROOT / "samples/registry/events.jsonl", ROOT / "samples/registry/labels.json", output / "synthetic")}
    if args.public:
        original, registry = public_inputs()
        results["original_public"] = compare(original, None, output / "original-public")
        results["registry_lab"] = compare(registry, None, output / "registry-lab")
    (output / "comparison.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
