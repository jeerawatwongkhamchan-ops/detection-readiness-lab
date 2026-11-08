"""Reproduce multi-rule validation on pinned public lab data, never commands."""
import hashlib
import json
import zipfile
from pathlib import Path

from detlab.inputs import MAX_INPUT_BYTES
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.public_log_benchmark import normalize_json

ROOT = Path(__file__).resolve().parents[1]
RULES = [ROOT / "rules/powershell_encoded_v2.yml", ROOT / "rules/lsass_access.yml"]


def main():
    baseline = json.loads((ROOT / "output/public-logs/benchmark.json").read_text(encoding="utf-8"))
    normalized = ROOT / "data/external/normalized"
    parts = []
    for entry in baseline["datasets"]:
        raw = (normalized / f"{entry['id']}.jsonl").read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["normalized_sha256"]:
            raise ValueError("Normalized public input changed; rerun the pinned baseline first")
        parts.append(raw)
    combined = b"".join(parts)
    if len(combined) > MAX_INPUT_BYTES:
        raise ValueError("Combined input exceeds the existing lab limit")
    events = normalized / "public-original-3362.jsonl"
    events.write_bytes(combined)
    original = build_pack(RULES, events)
    write_pack_reports(original, ROOT / "output/multi-public", overwrite=True)
    catalog = json.loads((ROOT / "tools/public_log_sources.json").read_text(encoding="utf-8"))
    entry = next(e for e in catalog if e["local"] == "otrf/psh_lsass_memory_dump_comsvcs.zip")
    archive_path = ROOT / "data/external" / entry["local"]
    raw = archive_path.read_bytes()
    if len(raw) != entry["bytes"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise ValueError("LSASS source archive hash or size mismatch")
    member = "psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json"
    with zipfile.ZipFile(archive_path) as archive:
        if archive.getinfo(member).file_size > MAX_INPUT_BYTES:
            raise ValueError("LSASS ZIP member exceeds the lab limit")
        payload = archive.read(member)
    rows = normalize_json(payload.decode("utf-8-sig"), "otrf-lsass-comsvcs")
    for row in rows:
        row["external_provenance"].update({"source_sha256": entry["sha256"], "member": member,
            "payload_sha256": hashlib.sha256(payload).hexdigest()})
    events = normalized / "otrf-lsass-comsvcs.jsonl"
    events.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8", newline="\n")
    lsass = build_pack(RULES, events)
    write_pack_reports(lsass, ROOT / "output/multi-lsass-public", overwrite=True)
    results = {"original_public": {"summary": original["summary"], "inputs": original["inputs"]},
        "lsass_public": {"summary": lsass["summary"], "source": entry, "inputs": lsass["inputs"]}}
    (ROOT / "output/multi-public/validation.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print("Original public inputs:", original["summary"])
    print("Separate LSASS lab:", lsass["summary"])
    print("No per-event ground truth supplied; all public quality metrics are N/A.")


if __name__ == "__main__":
    main()
