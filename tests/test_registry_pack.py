import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from detlab.pack import build_pack
from detlab.rendering import render_html

ROOT = Path(__file__).resolve().parents[1]
OLD = [ROOT / "rules/powershell_encoded_v2.yml", ROOT / "rules/lsass_access.yml"]
REG = ROOT / "rules/registry_run.yml"


class RegistryPackTests(unittest.TestCase):
    def test_three_rule_fixture_preserves_old_results_and_accounts_for_uncertainty(self):
        report = build_pack(OLD + [REG], ROOT / "samples/registry/events.jsonl", ROOT / "samples/registry/labels.json")
        s = report["summary"]
        self.assertEqual((s["total"], s["covered"], s["no_applicable_rule"], s["source_unknown"]), (18, 15, 2, 1))
        self.assertEqual((s["evaluated_events"], s["incomplete_events"]), (10, 6))
        child = report["rules"][2]["report"]
        self.assertEqual(child["summary"]["confusion_matrix"], {"TP": 3, "TN": 2, "FP": 3, "FN": 0})
        events = {e["event_id"]: e for e in child["events"]}
        self.assertEqual(events["R07"]["status"], "insufficient_data")
        self.assertIsNone(events["R07"]["classification"])
        self.assertEqual([e for e in ("R04", "R05", "R14") if events[e]["classification"] == "FP"], ["R04", "R05", "R14"])
        old = build_pack(OLD, ROOT / "samples/registry/events.jsonl")
        new = build_pack(OLD + [REG], ROOT / "samples/registry/events.jsonl")
        for before, after in zip(old["rules"], new["rules"]):
            self.assertEqual(before["report"]["events"], after["report"]["events"])
            self.assertEqual(before["report"]["summary"], after["report"]["summary"])
        self.assertEqual(old["summary"]["covered"], 2)

    def test_registry_html_has_real_scope_required_fields_context_and_denominator(self):
        report = build_pack(OLD + [REG], ROOT / "samples/registry/events.jsonl", ROOT / "samples/registry/labels.json")
        child = report["rules"][2]["report"]
        html = render_html(child)
        self.assertIn("integer EventID 13", html)
        self.assertIn("TargetObject, EventType", html)
        self.assertIn("Original input events: 18", html)
        self.assertIn("Routed events: 14", html)
        self.assertEqual(child["events"][0]["context"]["details"], r"C:\Lab\agent.exe")
        self.assertIn("registry_run_value", html)

    def test_no_labels_do_not_turn_registry_changes_into_false_positives(self):
        child = build_pack([REG], ROOT / "samples/registry/events.jsonl")["rules"][0]["report"]
        self.assertEqual(child["summary"]["counts"]["matched"], 6)
        self.assertEqual(child["summary"]["counts"]["scored"], 0)
        self.assertIsNone(child["summary"]["metrics"]["precision"]["value"])

    def test_comparison_tool_preserves_labels_and_reports_unscored_public_fp_as_unknown(self):
        from tools.compare_registry_pack import compare
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            output = Path(folder)
            result = compare(ROOT / "samples/registry/events.jsonl", ROOT / "samples/registry/labels.json", output / "labeled")
            self.assertEqual(result["coverage_delta"], 13)
            self.assertEqual(result["evaluated_delta"], 8)
            self.assertEqual(result["false_positive_event_ids"], ["R04", "R05", "R14"])
            self.assertTrue(result["shared_rule_results_unchanged"])
            no_truth = compare(ROOT / "samples/registry/events.jsonl", None, output / "unlabeled")
            self.assertIsNone(no_truth["false_positive_event_ids"])

    def test_comparison_rejects_changed_shared_rule_hash_even_when_results_match(self):
        from tools.compare_registry_pack import compare
        def changed_snapshot(paths, *args):
            model = build_pack(paths, *args)
            if len(paths) == 2:
                model["rules"][0]["report"]["inputs"]["rule"]["sha256"] = "0" * 64
            return model
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            with patch("tools.compare_registry_pack.build_pack", side_effect=changed_snapshot):
                with self.assertRaisesRegex(ValueError, "Shared rule snapshot changed"):
                    compare(ROOT / "samples/registry/events.jsonl", None, Path(folder))
