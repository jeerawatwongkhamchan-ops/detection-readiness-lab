import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detlab.inputs import load_events, load_labels, load_rule


ROOT = Path(__file__).resolve().parents[1]


class StrictInputTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "input.txt"

    def test_duplicate_yaml_keys_are_rejected(self):
        self.path.write_text("title: one\ntitle: two\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            load_rule(self.path)

    def test_duplicate_event_fields_are_rejected(self):
        self.path.write_text('{"event_id":"E-001","Image":"one","Image":"two"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            load_events(self.path)

    def test_nonfinite_numbers_are_not_valid_report_evidence(self):
        for value in ["NaN", "Infinity", "-Infinity", "1e999"]:
            with self.subTest(value=value):
                self.path.write_text('{"event_id":"E-001","value":' + value + '}', encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "finite"):
                    load_events(self.path)

    def test_nonfinite_label_metadata_is_rejected(self):
        self.path.write_text('{"E-001":{"expected_positive":true,"source":"T","rationale":"test","extra":NaN}}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "finite"):
            load_labels(self.path, {"E-001"})

    def test_excessive_json_nesting_is_an_input_error(self):
        self.path.write_text('{"event_id":"E-001","extra":' + '[' * 1500 + '0' + ']' * 1500 + '}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "nesting"):
            load_events(self.path)

    def test_file_and_event_limits_fail_clearly(self):
        self.path.write_text('{"event_id":"E-001"}\n{"event_id":"E-002"}', encoding="utf-8")
        with patch("detlab.inputs.MAX_INPUT_BYTES", 5):
            with self.assertRaisesRegex(ValueError, "limit"):
                load_events(self.path)
        with patch("detlab.inputs.MAX_EVENTS", 1):
            with self.assertRaisesRegex(ValueError, "event lab limit"):
                load_events(self.path)

    def test_excessive_yaml_nesting_is_an_input_error(self):
        self.path.write_text("extra: " + "[" * 100 + "0" + "]" * 100, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "nesting"):
            load_rule(self.path)
