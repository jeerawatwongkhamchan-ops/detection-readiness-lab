import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detlab.report import build_report, write_reports


ROOT = Path(__file__).resolve().parents[1]


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.folder.cleanup)
        self.output = Path(self.folder.name)

    def sample(self, labels=True):
        return build_report(ROOT / "rules/powershell_encoded.yml", ROOT / "samples/events.jsonl", ROOT / "samples/labels.json" if labels else None)

    def test_model_preserves_evidence_provenance_and_input_hashes(self):
        report = self.sample()
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual(report["inputs"]["events"]["sha256"], hashlib.sha256((ROOT / "samples/events.jsonl").read_bytes()).hexdigest())
        self.assertEqual(report["summary"]["counts"]["scored"], 4)
        self.assertEqual([e["classification"] for e in report["events"]], ["TP", "TN", "FP", "FN", None, None])
        self.assertEqual(report["events"][2]["label"]["source"], "SCENARIO-03")
        self.assertEqual(report["events"][4]["excluded_reason"], "insufficient_data")
        self.assertEqual(report["events"][5]["excluded_reason"], "unlabeled")
        self.assertIn('"event_id":"E-001"', report["events"][0]["raw_line"])
        self.assertTrue(report["events"][0]["investigation_steps"])

    def test_two_exports_share_the_same_model_and_counts(self):
        report = self.sample()
        paths = write_reports(report, self.output)
        saved = json.loads(paths["json"].read_text(encoding="utf-8"))
        html = paths["html"].read_text(encoding="utf-8")
        self.assertEqual(saved, report)
        self.assertIn('data-total="6"', html)
        self.assertIn('data-scored="4"', html)
        self.assertIn("SCENARIO-03", html)
        self.assertIn("CommandLine", html)
        self.assertIn("E-006", html)

    def test_no_labels_has_no_scores_and_explicit_na(self):
        report = self.sample(labels=False)
        paths = write_reports(report, self.output)
        self.assertEqual(report["summary"]["counts"]["scored"], 0)
        self.assertIsNone(report["summary"]["metrics"]["precision"]["value"])
        self.assertIn("N/A", paths["html"].read_text(encoding="utf-8"))

    def test_empty_events_produce_a_readable_report(self):
        empty = self.output / "empty.jsonl"
        empty.write_text("", encoding="utf-8")
        report = build_report(ROOT / "rules/powershell_encoded.yml", empty)
        paths = write_reports(report, self.output / "report")
        self.assertEqual(report["summary"]["counts"]["total"], 0)
        self.assertIn("No events", paths["html"].read_text(encoding="utf-8"))

    def test_log_markup_is_inert_text_and_not_in_executable_script(self):
        event_file = self.output / "hostile.jsonl"
        payload = '<script>window.pwned=1</script><img src=x onerror="window.pwned=2">'
        event = json.loads((ROOT / "samples/events.jsonl").read_text().splitlines()[0])
        event["User"] = payload
        event_file.write_text(json.dumps(event), encoding="utf-8")
        report = build_report(ROOT / "rules/powershell_encoded.yml", event_file)
        paths = write_reports(report, self.output / "report")
        html = paths["html"].read_text(encoding="utf-8")
        self.assertNotIn("<script>window.pwned", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Content-Security-Policy", html)
        self.assertEqual(json.loads(paths["json"].read_text())["events"][0]["raw_event"]["User"], payload)

    def test_existing_reports_require_overwrite(self):
        report = self.sample()
        write_reports(report, self.output)
        original = (self.output / "report.json").read_bytes()
        with self.assertRaisesRegex(ValueError, "overwrite"):
            write_reports(report, self.output)
        self.assertEqual((self.output / "report.json").read_bytes(), original)
        write_reports(report, self.output, overwrite=True)

    def test_output_must_not_replace_an_input_even_with_overwrite(self):
        event_path = self.output / "report.json"
        event_path.write_bytes((ROOT / "samples/events.jsonl").read_bytes())
        original = event_path.read_bytes()
        report = build_report(ROOT / "rules/powershell_encoded.yml", event_path)
        with self.assertRaisesRegex(ValueError, "input"):
            write_reports(report, self.output, overwrite=True)
        self.assertEqual(event_path.read_bytes(), original)

    def test_a_failed_second_publish_restores_previous_exports(self):
        report = self.sample()
        write_reports(report, self.output)
        previous = {name: (self.output / name).read_bytes() for name in ("report.json", "report.html")}
        import os
        real_replace = os.replace
        calls = 0

        def fail_second(source, target):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("simulated disk failure")
            return real_replace(source, target)

        with patch("detlab.report.os.replace", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "simulated disk failure"):
                write_reports(report, self.output, overwrite=True)
        for name, original in previous.items():
            self.assertEqual((self.output / name).read_bytes(), original)

    def test_hash_and_evidence_use_the_same_snapshot_if_file_changes_after_read(self):
        event_file = self.output / "changing.jsonl"
        original = (ROOT / "samples/events.jsonl").read_bytes()
        event_file.write_bytes(original)
        from detlab.inputs import read_input

        def read_then_change(path):
            raw = read_input(path)
            if path == event_file:
                path.write_text("", encoding="utf-8")
            return raw

        with patch("detlab.report.read_input", side_effect=read_then_change):
            report = build_report(ROOT / "rules/powershell_encoded.yml", event_file)
        self.assertEqual(report["summary"]["counts"]["total"], 6)
        self.assertEqual(report["inputs"]["events"]["sha256"], hashlib.sha256(original).hexdigest())

    def test_failed_first_export_batch_leaves_no_partial_report(self):
        report = self.sample()
        import os
        real_link = os.link
        calls = 0

        def fail_second(source, target):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("simulated second publish failure")
            return real_link(source, target)

        with patch("detlab.report.os.link", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "second publish failure"):
                write_reports(report, self.output)
        self.assertFalse((self.output / "report.json").exists())
        self.assertFalse((self.output / "report.html").exists())
