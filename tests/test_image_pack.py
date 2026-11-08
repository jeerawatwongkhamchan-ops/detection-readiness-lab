import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_image_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / "samples/image_load/events.jsonl"
LABELS = ROOT / "samples/image_load/labels.json"


class ImagePackTests(unittest.TestCase):
    def test_fixture_counts_fps_and_uncertainty(self):
        model = build_pack(AFTER, EVENTS, LABELS)
        summary = model["summary"]
        self.assertEqual((summary["total"], summary["covered"], summary["no_applicable_rule"], summary["source_unknown"]), (22, 19, 2, 1))
        self.assertEqual((summary["evaluated_events"], summary["incomplete_events"], summary["event_rule_evaluations"]), (14, 6, 23))
        child = model["rules"][-1]["report"]
        self.assertEqual(child["summary"]["confusion_matrix"], {"TP": 3, "TN": 4, "FP": 3, "FN": 0})
        self.assertEqual([e["event_id"] for e in child["events"] if e["classification"] == "FP"], ["D04", "D05", "D06"])
        self.assertEqual(child["summary"]["counts"]["insufficient_data"], 6)

    def test_comparison_keeps_old_rules_and_reports_all_uncovered_types(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            result = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name="image_load")
        self.assertEqual(result["coverage_delta"], 15)
        self.assertEqual(result["evaluated_delta"], 10)
        self.assertTrue(result["shared_rule_results_unchanged"])
        self.assertEqual(sum(f["no_applicable_rule"] for f in result["inventory_after"]), 2)
        self.assertEqual(result["false_positive_event_ids"], ["D04", "D05", "D06"])

    def test_html_context_and_routed_denominators_are_explicit(self):
        child = build_pack(AFTER, EVENTS, LABELS)["rules"][-1]["report"]
        html = render_html(child)
        self.assertIn("integer EventID 7", html)
        self.assertIn("source, EventID, ImageLoaded, Signed", html)
        self.assertIn("Original input events: 22", html)
        self.assertIn("Routed events: 16", html)
        self.assertEqual(child["events"][0]["context"]["signature_status"], "Unavailable")

    def test_unlabeled_results_keep_quality_undefined(self):
        child = build_pack(AFTER, EVENTS)["rules"][-1]["report"]
        self.assertEqual(child["summary"]["counts"]["matched"], 6)
        self.assertEqual(child["summary"]["counts"]["scored"], 0)
        self.assertIsNone(child["summary"]["metrics"]["precision"]["value"])
