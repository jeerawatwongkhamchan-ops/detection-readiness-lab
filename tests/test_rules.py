import tempfile
import unittest
from pathlib import Path

from detlab.inputs import load_rule


PROJECT_ROOT = Path(__file__).resolve().parents[1]
VALID_RULE = """title: Demo rule
id: demo-rule
logsource:
  product: windows
  category: process_creation
detection:
  selection_image:
    Image|endswith: powershell.exe
  selection_commandline:
    CommandLine|contains: '-EncodedCommand'
  condition: selection_image and selection_commandline
"""


class RuleInputTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=PROJECT_ROOT)
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "example rule.yml"

    def test_loads_nested_rule_without_changing_its_values(self):
        self.path.write_text(VALID_RULE, encoding="utf-8")

        rule = load_rule(self.path)

        self.assertEqual(rule["title"], "Demo rule")
        self.assertEqual(rule["logsource"]["category"], "process_creation")
        self.assertEqual(rule["detection"]["selection_image"], {"Image|endswith": "powershell.exe"})
        self.assertEqual(rule["detection"]["selection_commandline"]["CommandLine|contains"], "-EncodedCommand")
        self.assertEqual(rule["detection"]["condition"], "selection_image and selection_commandline")

    def test_empty_or_non_mapping_document_is_rejected(self):
        for text in ["", "# comment only", "[]", "plain text", "null", "42"]:
            with self.subTest(text=text):
                self.path.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "YAML mapping"):
                    load_rule(self.path)

    def test_invalid_yaml_reports_file_line_and_column(self):
        self.path.write_text("title: Demo\ndetection: [\n", encoding="utf-8")

        with self.assertRaises(ValueError) as caught:
            load_rule(self.path)

        message = str(caught.exception)
        self.assertIn(str(self.path), message)
        self.assertIn("invalid YAML", message)
        self.assertIn("line", message)
        self.assertIn("column", message)

    def test_python_object_tag_is_rejected(self):
        self.path.write_text("!!python/tuple [1, 2]", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "invalid YAML"):
            load_rule(self.path)

    def test_required_strings_are_nonempty(self):
        for field, original in [("title", "Demo rule"), ("id", "demo-rule")]:
            for value in ["''", "42", "null"]:
                with self.subTest(field=field, value=value):
                    self.path.write_text(VALID_RULE.replace(f"{field}: {original}", f"{field}: {value}"), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, field + ".*non-empty string"):
                        load_rule(self.path)

    def test_required_sections_and_condition_are_validated(self):
        for text, message in [
            ("title: Demo\nid: demo\ndetection: {}", "logsource.*non-empty mapping"),
            ("title: Demo\nid: demo\nlogsource: {}\ndetection: {}", "logsource.*non-empty mapping"),
            ("title: Demo\nid: demo\nlogsource: {product: windows}\ndetection: []", "detection.*non-empty mapping"),
            ("title: Demo\nid: demo\nlogsource: {product: windows}\ndetection: {selection: {Image: test}}", "condition.*non-empty string"),
        ]:
            with self.subTest(message=message):
                self.path.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, message):
                    load_rule(self.path)

    def test_reads_utf8_bom_and_unicode_title(self):
        self.path.write_text(VALID_RULE.replace("Demo rule", "กฎตัวอย่าง"), encoding="utf-8-sig")

        self.assertEqual(load_rule(self.path)["title"], "กฎตัวอย่าง")

    def test_multiple_documents_are_rejected(self):
        self.path.write_text(VALID_RULE + "\n---\n" + VALID_RULE, encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "invalid YAML"):
            load_rule(self.path)

    def test_missing_rule_file_raises_file_error(self):
        with self.assertRaises(FileNotFoundError):
            load_rule(self.path)
