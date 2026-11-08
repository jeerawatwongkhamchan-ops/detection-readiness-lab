import json
import tempfile
import unittest
from pathlib import Path

from detlab.inputs import load_events


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class LogInputTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=PROJECT_ROOT)
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "example logs.jsonl"

    def test_preserves_data_and_original_line_numbers(self):
        first = {"event_id": "E-001", "Image": r"C:\Program Files\แอป\app.exe"}
        second = {"event_id": "E-002", "CommandLine": None}
        self.path.write_text(
            json.dumps(first, ensure_ascii=False) + "\n\n" + json.dumps(second),
            encoding="utf-8",
        )

        self.assertEqual(
            load_events(self.path),
            [{"source_line": 1, "data": first}, {"source_line": 3, "data": second}],
        )

    def test_missing_detection_fields_are_kept_for_later_readiness_checks(self):
        self.path.write_text('{"event_id": "E-001"}\n', encoding="utf-8")

        self.assertEqual(load_events(self.path)[0]["data"], {"event_id": "E-001"})

    def test_empty_file_returns_no_events(self):
        self.path.write_text("\n  \n", encoding="utf-8")

        self.assertEqual(load_events(self.path), [])

    def test_invalid_json_reports_path_and_line(self):
        self.path.write_text('{"event_id": "E-001"}\n\n{broken}\n', encoding="utf-8")

        with self.assertRaises(ValueError) as caught:
            load_events(self.path)

        self.assertIn(str(self.path), str(caught.exception))
        self.assertIn("line 3", str(caught.exception))
        self.assertIn("invalid JSON", str(caught.exception))

    def test_non_object_event_is_rejected(self):
        for value in [[], None, "text", 5]:
            with self.subTest(value=value):
                self.path.write_text(json.dumps(value), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "line 1.*JSON object"):
                    load_events(self.path)

    def test_invalid_event_ids_are_rejected(self):
        for data in [{}, {"event_id": ""}, {"event_id": "  "}, {"event_id": 1}]:
            with self.subTest(data=data):
                self.path.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "line 1.*event_id"):
                    load_events(self.path)

    def test_duplicate_ids_are_rejected_with_both_lines(self):
        self.path.write_text(
            '{"event_id": "E-001"}\n\n{"event_id": "E-001"}\n', encoding="utf-8"
        )

        with self.assertRaisesRegex(ValueError, "line 3.*E-001.*line 1"):
            load_events(self.path)

    def test_missing_file_raises_file_error(self):
        with self.assertRaises(FileNotFoundError):
            load_events(self.path)
