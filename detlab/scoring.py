def classify(result: dict, label: dict | None) -> str | None:
    if result["status"] != "evaluated" or label is None:
        return None
    if label["expected_positive"]:
        return "TP" if result["matched"] else "FN"
    return "FP" if result["matched"] else "TN"


def _rate(numerator: int, denominator: int, formula: str) -> dict:
    return {
        "value": numerator / denominator if denominator else None,
        "numerator": numerator,
        "denominator": denominator,
        "formula": formula,
    }


def summarize(results: list[dict]) -> dict:
    matrix = {name: 0 for name in ("TP", "TN", "FP", "FN")}
    for result in results:
        classification = classify(result, result.get("label"))
        if classification is not None:
            matrix[classification] += 1

    evaluated = sum(r["status"] == "evaluated" for r in results)
    applicable = sum(bool(r["source_checks"]) and all(c["result"] is True for c in r["source_checks"]) for r in results)
    outside = sum(r["status"] == "not_applicable" for r in results)
    scored = sum(matrix.values())
    labeled = sum(r.get("label") is not None for r in results)
    counts = {
        "total": len(results), "applicable": applicable,
        "applicability_unknown": len(results) - applicable - outside,
        "evaluated": evaluated, "insufficient_data": sum(r["status"] == "insufficient_data" for r in results),
        "not_applicable": outside, "matched": sum(r["matched"] is True for r in results),
        "not_matched": sum(r["matched"] is False for r in results),
        "labeled": labeled, "unlabeled": len(results) - labeled,
        "scored": scored, "unscored": len(results) - scored,
    }
    tp, tn, fp, fn = (matrix[key] for key in ("TP", "TN", "FP", "FN"))
    return {
        "counts": counts,
        "confusion_matrix": matrix,
        "metrics": {
            "precision": _rate(tp, tp + fp, "TP / (TP + FP)"),
            "recall": _rate(tp, tp + fn, "TP / (TP + FN)"),
            "f1": _rate(2 * tp, 2 * tp + fp + fn, "2TP / (2TP + FP + FN)"),
            "false_positive_rate": _rate(fp, fp + tn, "FP / (FP + TN)"),
            "false_negative_rate": _rate(fn, fn + tp, "FN / (FN + TP)"),
        },
        "coverage": {
            "evaluated_applicable": _rate(evaluated, applicable, "evaluated / confirmed applicable"),
            "labeled_evaluated": _rate(scored, evaluated, "labeled evaluated / evaluated"),
            "evaluated_total": _rate(evaluated, len(results), "evaluated / all events"),
            "scored_total": _rate(scored, len(results), "scored / all events"),
        },
    }
