def safe_text(value) -> str:
    return ''.join(char if char.isprintable() else ascii(char)[1:-1] for char in str(value))


def print_evaluation(report: dict) -> None:
    print(f"Rule: {safe_text(report['rule']['title'])}")
    print(f"Condition: {safe_text(report['rule']['detection']['condition'])}")
    print(f"Policy: {report['policy']['detection_comparison']}; any unknown required field blocks a final decision.")
    for result in report["events"]:
        if result["status"] == "evaluated":
            outcome = "MATCH" if result["matched"] else "NO MATCH"
        else:
            outcome = result["status"].replace("_", " ").upper()
        print(f"\n{safe_text(result['event_id'])} | line {result['source_line']} | {outcome}")
        for group, checks in [("Source checks", result["source_checks"]), ("Detection checks", result["checks"])]:
            print(f"  {group}:")
            if not checks:
                print("    Not run (see reason below)")
            for check in checks:
                state = "UNKNOWN" if check["result"] is None else str(check["result"]).upper()
                print(f"    [{state}] {check['field']} {check['operator']} {check['expected']!r} | actual={check['actual']!r}")
                if check["result"] is None:
                    print(f"      Reason: {safe_text(check['reason'])}")
        print(f"  Reason: {result['reason']}")
        for kind in ("missing_fields", "invalid_fields"):
            if result[kind]:
                print(f"  {kind.replace('_', ' ').capitalize()}: {', '.join(result[kind])}")
        if result["classification"] is not None:
            print(f"  Classification: {result['classification']}")
        if result["label"] is not None:
            print(f"  Ground truth: {result['label']['expected_positive']} | Source: {safe_text(result['label']['source'])}")
        elif report["inputs"]["labels"] is not None:
            print("  Ground truth: UNLABELED (excluded from scoring)")

    counts = report["summary"]["counts"]
    print(f"\nMatched: {counts['matched']} | Not matched: {counts['not_matched']} | Insufficient data: {counts['insufficient_data']} | Not applicable: {counts['not_applicable']}")
    if report["inputs"]["labels"] is None:
        print("No TP/TN/FP/FN scoring performed. A match is not proof of malicious activity.")
    else:
        matrix = report["summary"]["confusion_matrix"]
        print(' | '.join(f"{name}: {matrix[name]}" for name in ("TP", "TN", "FP", "FN")))
        print(f"Scored: {counts['scored']} / {counts['total']} | Excluded: {counts['unscored']}")
        for name, rate in report["summary"]["metrics"].items():
            value = "N/A" if rate["value"] is None else f"{rate['value']:.1%}"
            print(f"  {name}: {value} ({rate['numerator']} / {rate['denominator']})")
