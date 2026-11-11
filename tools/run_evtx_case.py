"""Compare PowerShell rules on independently labeled synthetic Windows Event XML."""

import argparse
import base64
import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from detlab.evtx import NS, PROVIDER, normalize_sysmon_xml
from detlab.report import build_report, write_reports

ROOT = Path(__file__).resolve().parents[1]


def run_case(output: Path) -> dict:
    scenarios = json.loads((ROOT / "samples/evtx_case/scenarios.json").read_text(encoding="utf-8"))
    payload = base64.b64encode("Write-Output 'Detlab lab marker'".encode("utf-16-le")).decode("ascii")
    root = ET.Element("Events")
    for record, scenario in scenarios.items():
        event = ET.SubElement(root, NS + "Event")
        system = ET.SubElement(event, NS + "System")
        ET.SubElement(system, NS + "Provider", Name=PROVIDER)
        ET.SubElement(system, NS + "EventID").text = "1"
        ET.SubElement(system, NS + "EventRecordID").text = record
        ET.SubElement(system, NS + "Channel").text = "Microsoft-Windows-Sysmon/Operational"
        ET.SubElement(system, NS + "Computer").text = "DETLAB-SYNTHETIC"
        data = ET.SubElement(event, NS + "EventData")
        ET.SubElement(data, NS + "Data", Name="Image").text = scenario["image"]
        if scenario["arguments"] is not None:
            command = scenario["arguments"].format(payload=payload)
            ET.SubElement(data, NS + "Data", Name="CommandLine").text = f"{scenario['image']} {command}"

    xml = ET.tostring(root, encoding="utf-8")
    rows, _ = normalize_sysmon_xml(xml.decode("utf-8"), hashlib.sha256(xml).hexdigest())
    labels = {}
    for row in rows:
        record = str(row["external_provenance"]["record_id"])
        scenario = scenarios[record]
        # The adapter is shared with EVTX, but these bytes are generated XML.
        row["external_provenance"]["source_format"] = "synthetic-windows-event-xml"
        row["event_id"] = f"synthetic-evtx-case:{record}"
        labels[row["event_id"]] = {
            "expected_positive": scenario["expected_positive"],
            "source": "Predefined synthetic lab scenario",
            "rationale": scenario["rationale"],
        }

    output.mkdir(parents=True, exist_ok=True)
    events_path, labels_path = output / "events.jsonl", output / "labels.json"
    (output / "source.xml").write_bytes(xml)
    events_path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    labels_path.write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")

    summary = {"dataset": "Predefined synthetic Windows Event XML", "rules": {}}
    for name, rule in (("v1", "powershell_encoded.yml"), ("v2", "powershell_encoded_v2.yml")):
        report = build_report(ROOT / "rules" / rule, events_path, labels_path)
        write_reports(report, output / name, overwrite=True)
        summary["rules"][name] = report["summary"]
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("output/evtx-case"),
                        help="Directory for generated inputs and reports (replaced on rerun)")
    args = parser.parse_args()
    summary = run_case(args.output)
    for rule, result in summary["rules"].items():
        print(f"{rule}: {result['confusion_matrix']}; UNKNOWN: {result['counts']['insufficient_data']}")
    print(f"Reports: {args.output / 'v1' / 'report.html'} and {args.output / 'v2' / 'report.html'}")


if __name__ == "__main__":
    main()
