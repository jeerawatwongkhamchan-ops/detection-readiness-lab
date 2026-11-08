"""Development-only, pinned public telemetry adapters. Never execute log content."""
import hashlib
import json
import platform
import re
import statistics
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from detlab.inputs import _json_data
from detlab.report import build_report, write_reports

ROOT = Path(__file__).resolve().parents[1]
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SOURCES = (
    ("otrf-empire", "otrf/empire_launcher_vbs.zip", "empire_launcher_vbs_2020-09-04160940.json"),
    ("otrf-http", "otrf/psh_powershell_httplistener.zip", "psh_powershell_httplistener_2020-11-0204130683.json"),
    ("splunk-encoded", "splunk/windows-sysmon.log", None),
)


def normalize_json(text, dataset):
    rows = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        row = _json_data(line)
        if not isinstance(row, dict) or any(k in row for k in ("event_id", "source", "external_provenance")):
            raise ValueError("Expected object without reserved adapter fields")
        row["event_id"] = f"{dataset}:{line_number}"
        row["source"] = row.get("SourceName")
        if "Computer" not in row and "Hostname" in row:
            row["Computer"] = row["Hostname"]
        row["external_provenance"] = {"dataset": dataset, "original_line": line_number}
        rows.append(row)
    return rows


def normalize_xml(text, dataset):
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("XML declarations/entities are not supported")
    rows, end = [], 0
    for index, match in enumerate(re.finditer(r"<Event\b.*?</Event>", text, re.S), 1):
        if text[end:match.start()].strip():
            raise ValueError("Unparsed content outside XML events")
        root = ET.fromstring(match.group())
        system = root.find(NS + "System")
        if root.tag != NS + "Event" or system is None:
            raise ValueError("Expected namespaced Windows Event System")
        row = {
            "event_id": f"{dataset}:{index}",
            "source": system.find(NS + "Provider").attrib["Name"],
            "EventID": int(system.findtext(NS + "EventID")),
            "RecordNumber": system.findtext(NS + "EventRecordID"),
            "Computer": system.findtext(NS + "Computer"),
            "timestamp": system.find(NS + "TimeCreated").attrib["SystemTime"],
            "external_provenance": {"dataset": dataset, "original_record_index": index,
                                    "original_character_offset": match.start()},
        }
        for data in root.findall(f"{NS}EventData/{NS}Data"):
            name = data.attrib["Name"]
            if name in row:
                raise ValueError(f"Duplicate/reserved XML field: {name}")
            row[name] = data.text or ""
        rows.append(row)
        end = match.end()
    if text[end:].strip() or not rows:
        raise ValueError("Unparsed or empty XML input")
    return rows


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


def main():
    raw_root = ROOT / "data/external"
    manifest = json.loads((ROOT / "tools/public_log_sources.json").read_text(encoding="utf-8"))
    rule = ROOT / "rules/powershell_encoded.yml"
    output = ROOT / "output/public-logs"
    summary = {"python": platform.python_version(), "platform": platform.platform(),
               "rule_sha256": hashlib.sha256(rule.read_bytes()).hexdigest(),
               "method": "1 warm-up + 7 timed build_report runs; normalization/download/export excluded; local warm-cache, no labels",
               "datasets": [], "warning": "Lab telemetry, not confirmed organizational incidents. No per-event ground truth supplied."}
    scoped = []
    for dataset, local, member in SOURCES:
        entry = next(item for item in manifest if Path(item["local"]).as_posix() == local)
        path = raw_root / local
        raw = path.read_bytes()
        if len(raw) != entry["bytes"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError(f"Source verification failed: {local}")
        if member:
            with zipfile.ZipFile(path) as archive:
                if archive.getinfo(member).file_size > 10 * 1024 * 1024:
                    raise ValueError("ZIP member too large")
                payload = archive.read(member)
            rows = normalize_json(payload.decode("utf-8-sig"), dataset)
        else:
            payload = raw
            rows = normalize_xml(payload.decode("utf-8-sig"), dataset)
        for row in rows:
            row["external_provenance"].update({"source_sha256": entry["sha256"], "member": member,
                "payload_sha256": hashlib.sha256(payload).hexdigest()})
        normalized = raw_root / "normalized" / f"{dataset}.jsonl"
        normalized.parent.mkdir(parents=True, exist_ok=True)
        normalized.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8", newline="\n")
        report = build_report(rule, normalized)
        durations = []
        for _ in range(7):
            start = time.perf_counter()
            report = build_report(rule, normalized)
            durations.append((time.perf_counter() - start) * 1000)
        start = time.perf_counter()
        write_reports(report, output / dataset, overwrite=True)
        export_ms = (time.perf_counter() - start) * 1000
        scoped.extend(r for r in rows if r.get("source") == "Microsoft-Windows-Sysmon" and type(r.get("EventID")) is int and r["EventID"] == 1)
        findings = []
        for event in report["events"]:
            row = event["raw_event"]
            if event["status"] == "evaluated" and str(row.get("Image", "")).lower().split("\\")[-1] == "powershell.exe":
                findings.append({"event_id": row["event_id"], "native_record_id": row.get("RecordNumber"),
                    "image": row["Image"], "matched": event["matched"], "checks": event["checks"]})
        summary["datasets"].append({"id": dataset, "source": entry, "normalized": str(normalized),
            "normalized_sha256": report["inputs"]["events"]["sha256"], "counts": report["summary"]["counts"],
            "metrics": report["summary"]["metrics"], "build_report_ms": durations,
            "median_build_report_ms": statistics.median(durations), "export_ms": export_ms,
            "powershell_exact_basename_review": findings})
        print(dataset, report["summary"]["counts"], f"median={statistics.median(durations):.2f}ms", flush=True)
    scoped_path = raw_root / "normalized/process-creation.jsonl"
    scoped_path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in scoped), encoding="utf-8", newline="\n")
    report = build_report(rule, scoped_path)
    write_reports(report, output / "process-creation", overwrite=True)
    summary["scoped_report"] = {"counts": report["summary"]["counts"], "note": "Only Sysmon EventID 1; all other source events remain in per-dataset reports."}
    save_json(output / "benchmark.json", summary)


if __name__ == "__main__":
    main()
