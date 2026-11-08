"""Compare three versus four rules without clearing logs or executing telemetry."""
import argparse
import hashlib
import json

from detlab.inputs import MAX_INPUT_BYTES
from tools.compare_registry_pack import NEW_RULES as BEFORE, ROOT, compare

AFTER = BEFORE + [ROOT / "rules/audit_log_clear.yml"]


def original_public_input():
    baseline = json.loads((ROOT / "output/public-logs/benchmark.json").read_text(encoding="utf-8"))
    folder = ROOT / "data/external/normalized"
    parts = []
    for entry in baseline["datasets"]:
        raw = (folder / f"{entry['id']}.jsonl").read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["normalized_sha256"]:
            raise ValueError("Normalized public source changed; rerun the pinned benchmark")
        parts.append(raw)
    combined = b"".join(parts)
    if len(combined) > MAX_INPUT_BYTES:
        raise ValueError("Combined public input exceeds lab limit")
    events = folder / "public-original-3362.jsonl"
    events.write_bytes(combined)
    return events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", action="store_true", help="Also use original pinned3362 inputs prepared by public_log_benchmark")
    args = parser.parse_args()
    output = ROOT / "output/audit-comparison"
    results = {"synthetic": compare(ROOT / "samples/audit/events.jsonl", ROOT / "samples/audit/labels.json",
        output / "synthetic", before_rules=BEFORE, after_rules=AFTER, finding_name="audit")}
    if args.public:
        events = original_public_input()
        results["original_public"] = compare(events, None, output / "original-public",
            before_rules=BEFORE, after_rules=AFTER, finding_name="audit")
    (output / "comparison.json").write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
