import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def test_help_exits_zero(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "--help"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Detection Readiness Lab", result.stdout)
        self.assertIn("--version", result.stdout)

    def test_version_exits_zero(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "--version"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "detlab 0.38.0")

    def test_unknown_command_exits_two(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "unknown-command"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("unknown-command", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_inspect_reads_sample_events(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "inspect", "--events", "samples/events.jsonl"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Loaded 6 events", result.stdout)
        self.assertIn("line 1: E-001", result.stdout)
        self.assertIn("line 6: E-006", result.stdout)

    def test_inspect_missing_file_exits_one_without_traceback(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "inspect", "--events", "samples/not-found.jsonl"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("not-found.jsonl", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_inspect_invalid_log_exits_two_without_partial_output(self):
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT) as folder:
            path = Path(folder) / "broken logs.jsonl"
            path.write_text('{"event_id":"E-001"}\n{broken}\n', encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "detlab", "inspect", "--events", str(path)],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
            )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("line 2", result.stderr)
        self.assertIn("invalid JSON", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_inspect_requires_events_option(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "inspect"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--events", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_inspect_rule_shows_parsed_conditions_without_evaluation_claim(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "inspect-rule", "--rule", "rules/powershell_encoded.yml"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PowerShell Encoded Command - Learning Rule", result.stdout)
        self.assertIn("Image|endswith: powershell.exe", result.stdout)
        self.assertIn("CommandLine|contains: -EncodedCommand", result.stdout)
        self.assertIn("selection_image and selection_commandline", result.stdout)
        self.assertIn("No evaluation performed", result.stdout)

    def test_inspect_rule_requires_rule_option(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "inspect-rule"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--rule", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_inspect_rule_rejects_invalid_file_without_traceback(self):
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT) as folder:
            path = Path(folder) / "bad rule.yml"
            path.write_text("title: [", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "detlab", "inspect-rule", "--rule", str(path)],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
            )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("invalid YAML", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_inspect_labels_links_labels_without_claiming_detections(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "inspect-labels", "--events", "samples/events.jsonl", "--labels", "samples/labels.json"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("6 events: 5 labeled, 1 unlabeled", result.stdout)
        self.assertIn("Positive: 3 | Negative: 2", result.stdout)
        self.assertIn("E-003: NEGATIVE", result.stdout)
        self.assertIn("E-005: POSITIVE", result.stdout)
        self.assertIn("E-006: UNLABELED", result.stdout)
        self.assertIn("Source: SCENARIO-03", result.stdout)
        self.assertIn("No detection or TP/TN/FP/FN scoring performed", result.stdout)

    def test_inspect_labels_requires_both_inputs(self):
        for options in [[], ["--events", "samples/events.jsonl"], ["--labels", "samples/labels.json"]]:
            with self.subTest(options=options):
                result = subprocess.run(
                    [sys.executable, "-m", "detlab", "inspect-labels", *options],
                    cwd=PROJECT_ROOT,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("required", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_inspect_labels_rejects_unknown_id_without_partial_output(self):
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT) as folder:
            path = Path(folder) / "bad labels.json"
            path.write_text('{"E-999": {"expected_positive": true, "source": "T", "rationale": "Test"}}', encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "detlab", "inspect-labels", "--events", "samples/events.jsonl", "--labels", str(path)],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
            )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("E-999", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_evaluate_shows_per_condition_results_and_summary(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "evaluate", "--rule", "rules/powershell_encoded.yml", "--events", "samples/events.jsonl"],
            cwd=PROJECT_ROOT, capture_output=True, text=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("E-001 | line 1 | MATCH", result.stdout)
        self.assertIn("E-002 | line 2 | NO MATCH", result.stdout)
        self.assertIn("E-005 | line 5 | INSUFFICIENT DATA", result.stdout)
        self.assertIn("[UNKNOWN] CommandLine contains", result.stdout)
        self.assertIn("[TRUE] Image endswith", result.stdout)
        self.assertIn("Matched: 3 | Not matched: 2 | Insufficient data: 1 | Not applicable: 0", result.stdout)
        self.assertIn("No TP/TN/FP/FN scoring performed", result.stdout)

    def test_evaluate_rejects_unsupported_rule_even_with_empty_events(self):
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT) as folder:
            rule = Path(folder) / "unsupported.yml"
            original = (PROJECT_ROOT / "rules/powershell_encoded.yml").read_text(encoding="utf-8")
            rule.write_text(original.replace("selection_image and selection_commandline", "selection_image or selection_commandline"), encoding="utf-8")
            events = Path(folder) / "empty.jsonl"
            events.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "detlab", "evaluate", "--rule", str(rule), "--events", str(events)],
                cwd=PROJECT_ROOT, capture_output=True, text=True,
            )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Unsupported rule", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_evaluate_requires_rule_and_events(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "evaluate"],
            cwd=PROJECT_ROOT, capture_output=True, text=True,
        )

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("required", result.stderr)
        self.assertIn("--rule", result.stderr)
        self.assertIn("--events", result.stderr)

    def test_evaluate_writes_scored_reports_and_refuses_accidental_overwrite(self):
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT) as folder:
            output = Path(folder) / "reports with spaces"
            command = [sys.executable, "-m", "detlab", "evaluate", "--rule", "rules/powershell_encoded.yml",
                       "--events", "samples/events.jsonl", "--labels", "samples/labels.json", "--output", str(output)]
            result = subprocess.run(command, cwd=PROJECT_ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("TP: 1 | TN: 1 | FP: 1 | FN: 1", result.stdout)
            self.assertTrue((output / "report.html").is_file())
            self.assertTrue((output / "report.json").is_file())
            second = subprocess.run(command, cwd=PROJECT_ROOT, capture_output=True, text=True)
            self.assertEqual(second.returncode, 2, second.stderr)
            self.assertIn("overwrite", second.stderr)
            self.assertEqual(second.stdout, "")
            third = subprocess.run(command + ["--overwrite"], cwd=PROJECT_ROOT, capture_output=True, text=True)
            self.assertEqual(third.returncode, 0, third.stderr)

    def test_overwrite_requires_an_output_directory(self):
        result = subprocess.run(
            [sys.executable, "-m", "detlab", "evaluate", "--rule", "rules/powershell_encoded.yml", "--events", "samples/events.jsonl", "--overwrite"],
            cwd=PROJECT_ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--output", result.stderr)
