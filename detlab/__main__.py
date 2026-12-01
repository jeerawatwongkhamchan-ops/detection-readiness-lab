import argparse
import json
import sys
from pathlib import Path

import yaml

from detlab import __version__
from detlab.console import print_evaluation, safe_text
from detlab.evtx import RULE_FIELDS_BY_EVENT_ID, import_sysmon_evtx
from detlab.inputs import load_events, load_labels, load_rule
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from detlab.report import build_report, write_reports


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(
        prog="detlab",
        description="Detection Readiness Lab: my first cybersecurity project.",
        epilog="Offline single-rule and rule-pack evaluation with HTML and JSON evidence. See README.md for scope.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    commands = parser.add_subparsers(dest="command")
    web_parser = commands.add_parser("web", help="Open the local log upload workspace")
    web_parser.add_argument("--project", type=Path, default=Path.cwd(), help="Checkout containing rules/ and samples/")
    web_parser.add_argument("--port", type=int, default=8765, help="Local port (default: 8765)")
    web_parser.add_argument("--no-browser", action="store_true", help="Print the address without opening a browser")
    inspect_parser = commands.add_parser("inspect", help="Read and list JSONL log events")
    inspect_parser.add_argument("--events", type=Path, required=True, help="Path to a JSONL log file")
    evtx_parser = commands.add_parser("import-evtx", help="Convert archived Sysmon Event 1 or 10 to JSONL on Windows")
    evtx_parser.add_argument("--event-id", type=int, choices=RULE_FIELDS_BY_EVENT_ID, default=1,
                             help="Select one Sysmon Event ID (default: 1)")
    evtx_parser.add_argument("--input", type=Path, required=True, help="Path to an archived .evtx file")
    evtx_parser.add_argument("--output", type=Path, required=True, help="New .jsonl file")
    rule_parser = commands.add_parser("inspect-rule", help="Read a YAML rule (structure only)")
    rule_parser.add_argument("--rule", type=Path, required=True, help="Path to one YAML rule file")
    label_parser = commands.add_parser("inspect-labels", help="Check ground truth against event IDs")
    label_parser.add_argument("--events", type=Path, required=True, help="Path to a JSONL log file")
    label_parser.add_argument("--labels", type=Path, required=True, help="Path to independent JSON labels")
    evaluate_parser = commands.add_parser("evaluate", help="Evaluate one supported rule against JSONL events")
    evaluate_parser.add_argument("--rule", type=Path, required=True, help="Path to one supported YAML rule")
    evaluate_parser.add_argument("--events", type=Path, required=True, help="Path to a JSONL log file")
    evaluate_parser.add_argument("--labels", type=Path, help="Optional independent ground truth JSON")
    evaluate_parser.add_argument("--output", type=Path, help="Write report.html and report.json to this directory")
    evaluate_parser.add_argument("--overwrite", action="store_true", help="Explicitly replace existing report files")
    pack_parser = commands.add_parser("evaluate-pack", help="Inventory all events and evaluate compatible rules")
    pack_parser.add_argument("--rules", type=Path, nargs="+", required=True, help="One to sixteen supported YAML rule files")
    pack_parser.add_argument("--events", type=Path, required=True, help="Normalized JSONL input")
    pack_parser.add_argument("--labels", type=Path, help="Optional labels keyed by rule ID, then event ID")
    pack_parser.add_argument("--output", type=Path, help="Write overview and per-rule HTML/JSON reports")
    pack_parser.add_argument("--overwrite", action="store_true", help="Explicitly replace existing overview files")
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "web":
        from detlab.web import serve
        try:
            if not 0 <= args.port <= 65535:
                parser.error("--port must be between 0 and 65535")
            serve(args.project, args.port, not args.no_browser)
        except (OSError, ValueError) as error:
            parser.error(safe_text(error))
        return 0

    if args.command == "import-evtx":
        try:
            summary = import_sysmon_evtx(args.input, args.output, event_id=args.event_id)
        except ValueError as error:
            parser.error(safe_text(error))
        except OSError as error:
            print(f"detlab: I/O error: {safe_text(error)}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2))
        return 0

    if args.command in ("evaluate", "evaluate-pack"):
        if args.overwrite and args.output is None:
            parser.error("--overwrite requires --output")
        try:
            if args.command == "evaluate-pack":
                report = build_pack(args.rules, args.events, args.labels)
                paths = write_pack_reports(report, args.output, args.overwrite) if args.output is not None else {}
            else:
                report = build_report(args.rule, args.events, args.labels)
                paths = write_reports(report, args.output, args.overwrite) if args.output is not None else {}
        except ValueError as error:
            parser.error(safe_text(error))
        except OSError as error:
            print(f"detlab: I/O error: {safe_text(error)}", file=sys.stderr)
            return 1
        if args.command == "evaluate-pack":
            print_pack(report)
        else:
            print_evaluation(report)
        for kind, path in paths.items():
            print(f"{kind.upper()} report: {path}")
        return 0

    input_path = args.rule if args.command == "inspect-rule" else args.events
    try:
        if args.command == "inspect-rule":
            rule = load_rule(input_path)
        else:
            events = load_events(input_path)
            if args.command == "inspect-labels":
                input_path = args.labels
                event_ids = {event["data"]["event_id"] for event in events}
                labels = load_labels(input_path, event_ids)
    except ValueError as error:
        parser.error(safe_text(error))
    except OSError as error:
        print(f"detlab: cannot read {input_path}: {error}", file=sys.stderr)
        return 1

    if args.command == "inspect-rule":
        print(f"Loaded rule from {input_path}")
        print(f"Title: {safe_text(rule['title'])}")
        print(f"ID: {safe_text(rule['id'])}")
        print("Log source:")
        print(yaml.safe_dump(rule["logsource"], sort_keys=False).rstrip())
        print("Detection:")
        print(yaml.safe_dump(rule["detection"], sort_keys=False).rstrip())
        print("Structure only. No evaluation performed; detection support not checked.")
        return 0

    if args.command == "inspect-labels":
        positive = sum(label["expected_positive"] for label in labels.values())
        negative = len(labels) - positive
        print(f"{len(events)} events: {len(labels)} labeled, {len(events) - len(labels)} unlabeled")
        print(f"Positive: {positive} | Negative: {negative}")
        for event in events:
            event_id = event["data"]["event_id"]
            label = labels.get(event_id)
            if label is None:
                print(f"  {safe_text(event_id)}: UNLABELED")
                continue
            expected = "POSITIVE" if label["expected_positive"] else "NEGATIVE"
            print(f"  {safe_text(event_id)}: {expected}")
            print(f"    Source: {safe_text(label['source'])}")
            print(f"    Rationale: {safe_text(label['rationale'])}")
        print("Ground truth only. No detection or TP/TN/FP/FN scoring performed.")
        return 0

    print(f"Loaded {len(events)} events from {args.events}")
    for event in events:
        data = event["data"]
        print(
            f"  line {event['source_line']}: {safe_text(data['event_id'])} | "
            f"Image={data.get('Image', '<missing>')!r}"
        )
    return 0


def print_pack(report: dict) -> None:
    counts = report["summary"]
    print(f"Input events: {counts['total']} | Rules: {counts['rules']}")
    print(f"Covered: {counts['covered']} | No applicable rule: {counts['no_applicable_rule']} | Source unresolved: {counts['source_unknown']}")
    print(f"Unique events evaluated: {counts['evaluated_events']} | Incomplete: {counts['incomplete_events']} | With matches: {counts['matched_events']}")
    print(f"Event-rule evaluations: {counts['event_rule_evaluations']}")
    for family in report["inventory"]:
        print(f"  {safe_text(family['provider'])} / Event {safe_text(family['event_type'])}: {family['count']}")
    for entry in report["rules"]:
        rule = entry["report"]
        summary = rule["summary"]
        print(f"Rule: {safe_text(rule['rule']['title'])} | Evaluated: {summary['counts']['evaluated']} | Matched: {summary['counts']['matched']}")
        if summary["counts"]["scored"]:
            print("  " + " | ".join(f"{name}: {count}" for name, count in summary["confusion_matrix"].items()))
        else:
            print("  Quality metrics: N/A (no scored ground truth)")
    print("No aggregate TP/TN/FP/FN: quality is reported per rule. A match is not proof of an attack.")


if __name__ == "__main__":
    raise SystemExit(main())
