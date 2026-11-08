import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from detlab.report import build_report

ROOT = Path(__file__).resolve().parents[1]


class RuleComparisonTests(unittest.TestCase):
    def test_same_labeled_fixtures_show_recovered_detections_and_new_noise(self):
        reports = [build_report(ROOT / f"rules/{name}.yml", ROOT / "samples/comparison/events.jsonl",
                                ROOT / "samples/comparison/labels.json")
                   for name in ("powershell_encoded", "powershell_encoded_v2")]
        self.assertEqual(reports[0]["summary"]["confusion_matrix"], {"TP": 1, "TN": 6, "FP": 6, "FN": 3})
        self.assertEqual(reports[1]["summary"]["confusion_matrix"], {"TP": 4, "TN": 10, "FP": 2, "FN": 0})
        for report in reports:
            self.assertEqual(report["summary"]["counts"]["scored"], 16)
            self.assertEqual(report["summary"]["counts"]["insufficient_data"], 1)
        old, new = [{event["event_id"]: event for event in report["events"]} for report in reports]
        self.assertEqual(old["C06"]["classification"], "TN")
        self.assertEqual(new["C06"]["classification"], "FP")
        self.assertIn("local operators", reports[1]["policy"]["detection_comparison"])

    def test_original_lesson_labels_are_not_reinterpreted_by_v2(self):
        report = build_report(ROOT / "rules/powershell_encoded_v2.yml", ROOT / "samples/events.jsonl",
                              ROOT / "samples/labels.json")
        self.assertEqual(report["summary"]["confusion_matrix"], {"TP": 1, "TN": 1, "FP": 1, "FN": 1})

    def test_cli_escapes_untrusted_parser_reason_without_executing_content(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            path = Path(folder) / "event.jsonl"
            path.write_text(json.dumps({"event_id": "ESCAPE", "source": "Microsoft-Windows-Sysmon", "EventID": 1,
                "Image": "powershell.exe", "CommandLine": "powershell.exe -unknown\x1b[31m"}), encoding="utf-8")
            result = subprocess.run([sys.executable, "-m", "detlab", "evaluate", "--rule",
                str(ROOT / "rules/powershell_encoded_v2.yml"), "--events", str(path)],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("\x1b", result.stdout)
            self.assertIn("\\x1b", result.stdout)
            self.assertIn("Unsupported startup argument", result.stdout)
