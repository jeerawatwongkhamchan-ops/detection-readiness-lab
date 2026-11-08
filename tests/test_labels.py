import json
import tempfile
import unittest
from pathlib import Path

from detlab.inputs import load_labels


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class LabelInputTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=PROJECT_ROOT)
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "example labels.json"
        self.label = {
            "expected_positive": True,
            "source": "TEST-01",
            "rationale": "Controlled target scenario",
        }

    def test_preserves_labels_and_leaves_unlabeled_events_absent(self):
        data = {"E-001": self.label}
        self.path.write_text(json.dumps(data), encoding="utf-8")

        result = load_labels(self.path, {"E-001", "E-002"})

        self.assertEqual(result, data)
        self.assertNotIn("E-002", result)

    def test_no_label_path_means_no_ground_truth(self):
        self.assertEqual(load_labels(None, {"E-001"}), {})

    def test_empty_label_mapping_is_allowed(self):
        self.path.write_text("{}", encoding="utf-8")
        self.assertEqual(load_labels(self.path, {"E-001"}), {})

    def test_unknown_event_id_is_rejected(self):
        self.path.write_text(json.dumps({"E-999": self.label}), encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "E-999.*not found"):
            load_labels(self.path, {"E-001"})

    def test_positive_label_must_be_a_json_boolean(self):
        for value in ["true", "false", 1, 0, None]:
            with self.subTest(value=value):
                label = {**self.label, "expected_positive": value}
                self.path.write_text(json.dumps({"E-001": label}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "E-001.*expected_positive.*boolean"):
                    load_labels(self.path, {"E-001"})

    def test_negative_label_is_preserved(self):
        label = {**self.label, "expected_positive": False}
        self.path.write_text(json.dumps({"E-001": label}), encoding="utf-8")

        self.assertIs(load_labels(self.path, {"E-001"})["E-001"]["expected_positive"], False)

    def test_label_entries_and_provenance_are_required(self):
        cases = [None, [], {}, {**self.label, "source": ""}, {**self.label, "rationale": " "}]
        for value in cases:
            with self.subTest(value=value):
                self.path.write_text(json.dumps({"E-001": value}), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "E-001"):
                    load_labels(self.path, {"E-001"})

    def test_non_object_document_is_rejected(self):
        for value in [[], None, "text", 3]:
            with self.subTest(value=value):
                self.path.write_text(json.dumps(value), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "JSON object"):
                    load_labels(self.path, {"E-001"})

    def test_invalid_json_reports_file_line_and_column(self):
        self.path.write_text('{\n"E-001": broken\n}', encoding="utf-8")

        with self.assertRaises(ValueError) as caught:
            load_labels(self.path, {"E-001"})

        message = str(caught.exception)
        self.assertIn(str(self.path), message)
        self.assertIn("line 2", message)
        self.assertIn("column", message)

    def test_duplicate_keys_are_rejected_instead_of_overwriting_labels(self):
        for text in [
            '{"E-001": {}, "E-001": {}}',
            '{"E-001": {"expected_positive": true, "expected_positive": false}}',
        ]:
            with self.subTest(text=text):
                self.path.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "duplicate key"):
                    load_labels(self.path, {"E-001"})

    def test_utf8_bom_and_unicode_rationale_are_preserved(self):
        label = {**self.label, "rationale": "สถานการณ์จำลอง"}
        self.path.write_text(json.dumps({"E-001": label}, ensure_ascii=False), encoding="utf-8-sig")

        self.assertEqual(load_labels(self.path, {"E-001"})["E-001"]["rationale"], "สถานการณ์จำลอง")

    def test_missing_label_file_raises_file_error(self):
        with self.assertRaises(FileNotFoundError):
            load_labels(self.path, {"E-001"})
