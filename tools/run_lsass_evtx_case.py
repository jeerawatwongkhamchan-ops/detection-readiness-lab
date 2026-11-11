"""Evaluate the LSASS rule on independently labeled synthetic Sysmon 10 XML."""

import argparse
import hashlib
import json
from pathlib import Path

from detlab.evtx import normalize_sysmon_xml
from detlab.report import build_report, write_reports

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "samples/lsass_evtx_case"


def run_case(output: Path) -> dict:
    source = (CASE / "source.xml").read_bytes()
    rows, _ = normalize_sysmon_xml(source.decode("utf-8"), hashlib.sha256(source).hexdigest(), event_id=10)
    for row in rows:
        provenance = row["external_provenance"]
        provenance["source_format"] = "synthetic-windows-event-xml"
        row["event_id"] = f"synthetic-lsass-evtx:{provenance['record_id']}"

    output.mkdir(parents=True, exist_ok=True)
    events = output / "events.jsonl"
    events.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    report = build_report(ROOT / "rules/lsass_access.yml", events, CASE / "labels.json")
    write_reports(report, output, overwrite=True)
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("output/evtx-lsass-case"),
                        help="Directory for generated inputs and reports (replaced on rerun)")
    args = parser.parse_args()
    summary = run_case(args.output)["summary"]
    print(f"LSASS: {summary['confusion_matrix']}; UNKNOWN: {summary['counts']['insufficient_data']}")
    print(f"Report: {args.output / 'report.html'}")


if __name__ == "__main__":
    main()
