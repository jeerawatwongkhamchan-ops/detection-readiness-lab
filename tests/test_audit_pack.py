import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_audit_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / "samples/audit/events.jsonl"
LABELS = ROOT / "samples/audit/labels.json"


class AuditPackTests(unittest.TestCase):
    def test_labeled_fixture_accounts_for_all_events_and_known_maintenance_fps(self):
        model = build_pack(AFTER, EVENTS, LABELS)
        s = model["summary"]
        self.assertEqual((s["total"], s["covered"], s["no_applicable_rule"], s["source_unknown"]), (18, 13, 4, 1))
        self.assertEqual((s["evaluated_events"], s["incomplete_events"], s["matched_events"]), (11, 3, 9))
        audit = model["rules"][3]["report"]
        self.assertEqual(audit["summary"]["confusion_matrix"], {"TP": 3, "TN": 2, "FP": 3, "FN": 0})
        events = {e["event_id"]: e for e in audit["events"]}
        self.assertEqual([k for k, e in events.items() if e["classification"] == "FP"], ["A04", "A05", "A18"])
        self.assertIs(events["A03"]["matched"], True)
        self.assertIsNone(events["A08"]["matched"])

    def test_html_shows_eventlog_source_channel_subject_context_and_routed_scope(self):
        child = build_pack(AFTER, EVENTS, LABELS)["rules"][3]["report"]
        html = render_html(child)
        self.assertIn("integer EventID 1102", html)
        self.assertIn("source, EventID, Channel", html)
        self.assertIn("Original input events: 18", html)
        self.assertIn("Routed events: 11", html)
        self.assertEqual(child["events"][0]["context"]["subject_user_name"], "lab-user")
        self.assertEqual(child["events"][0]["context"]["timestamp_as_supplied"], "2026-11-06T10:00:00Z")
        self.assertIn("Microsoft-Windows-Eventlog", html)

    def test_three_vs_four_comparison_preserves_old_truth_and_public_fp_uncertainty(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            output = Path(folder)
            result = compare(EVENTS, LABELS, output / "labeled", before_rules=BEFORE, after_rules=AFTER, finding_name="audit")
            self.assertEqual(result["coverage_delta"], 10)
            self.assertEqual(result["evaluated_delta"], 8)
            self.assertEqual(result["false_positive_event_ids"], ["A04", "A05", "A18"])
            self.assertTrue(result["shared_rule_results_unchanged"])
            self.assertIn("audit_summary", result)
            self.assertNotIn("registry_summary", result)
            no_truth = compare(EVENTS, None, output / "unlabeled", before_rules=BEFORE, after_rules=AFTER, finding_name="audit")
            self.assertIsNone(no_truth["false_positive_event_ids"])

    def test_old_demo_without_canonical_clear_remains_uncovered_by_audit_rule(self):
        child = build_pack([AFTER[-1]], ROOT / "samples/multi/events.jsonl")["rules"][0]["report"]
        self.assertEqual(child["summary"]["counts"]["total"], 0)
        self.assertIsNone(child["summary"]["metrics"]["precision"]["value"])
