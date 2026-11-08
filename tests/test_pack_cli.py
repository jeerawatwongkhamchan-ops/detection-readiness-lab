import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ["rules/powershell_encoded_v2.yml", "rules/lsass_access.yml"]


class PackCliTests(unittest.TestCase):
    def call(self, *args):
        return subprocess.run([sys.executable, "-m", "detlab", "evaluate-pack", *args], cwd=ROOT,
                              capture_output=True, text=True)

    def test_requires_rules_events_and_output_for_overwrite(self):
        for args in [[], ["--rules", *RULES], ["--events", "samples/events.jsonl"],
                     ["--rules", *RULES, "--events", "samples/events.jsonl", "--overwrite"]]:
            with self.subTest(args=args):
                result = self.call(*args)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("Traceback", result.stderr)

    def test_cli_exports_inventory_and_supports_explicit_overwrite(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            output = Path(folder) / "report with spaces"
            args = ["--rules", *RULES, "--events", "samples/events.jsonl", "--output", str(output)]
            result = self.call(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Input events: 6", result.stdout)
            self.assertIn("No aggregate TP/TN/FP/FN", result.stdout)
            report = json.loads((output / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["covered"], 6)
            self.assertEqual(report["rules"][1]["report"]["summary"]["counts"]["total"], 0)
            self.assertEqual(self.call(*args).returncode, 2)
            self.assertEqual(self.call(*args, "--overwrite").returncode, 0)

    def test_duplicate_rules_and_flat_legacy_labels_fail_without_reports(self):
        for args in [["--rules", RULES[0], RULES[0], "--events", "samples/events.jsonl"],
                     ["--rules", *RULES, "--events", "samples/events.jsonl", "--labels", "samples/labels.json"]]:
            with self.subTest(args=args):
                result = self.call(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)

    def test_missing_file_and_malformed_json_fail_cleanly(self):
        result = self.call("--rules", *RULES, "--events", "absent-pack-input.jsonl")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            bad = Path(folder) / "bad.jsonl"
            bad.write_text("not-json", encoding="utf-8")
            result = self.call("--rules", *RULES, "--events", str(bad))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("Traceback", result.stderr)
