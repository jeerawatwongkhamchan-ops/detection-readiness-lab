import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detlab.pack import build_pack
from detlab.pack_rendering import render_pack_html
from detlab.pack_export import write_pack_reports
from detlab.rendering import render_html

ROOT = Path(__file__).resolve().parents[1]
RULES = [ROOT / "rules/powershell_encoded_v2.yml", ROOT / "rules/lsass_access.yml"]


class PackExportTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.events = self.root / "events.jsonl"
        self.events.write_text(json.dumps({"event_id": "<script>window.pwned=1</script>", "source": "Other",
            "EventID": 10, "note": '<img src="https://example.invalid/leak" onerror="window.pwned=2">'}), encoding="utf-8")
        self.report = build_pack(RULES, self.events)

    def test_export_links_to_complete_per_rule_reports_and_preserves_inputs(self):
        paths = write_pack_reports(self.report, self.root / "out")
        model = json.loads(paths["json"].read_text(encoding="utf-8"))
        self.assertEqual(model["report_type"], "rule_pack")
        for entry in model["rules"]:
            child = paths["html"].parent / entry["report_href"]
            self.assertTrue(child.exists())
            self.assertTrue(child.with_suffix(".json").exists())
        with self.assertRaisesRegex(ValueError, "already exists"):
            write_pack_reports(self.report, self.root / "out")
        old_child = paths["html"].parent / model["rules"][0]["report_href"]
        write_pack_reports(self.report, self.root / "out", overwrite=True)
        self.assertTrue(old_child.exists())
        self.assertIsNone(self.report["rules"][0]["report_href"])

    def test_hostile_evidence_is_inert_in_embedded_json_and_html(self):
        html = render_pack_html(self.report)
        self.assertNotIn("<script>window.pwned=1</script>", html)
        self.assertNotIn('<img src="https://example.invalid/leak"', html)
        self.assertIn("\\u003cscript", html)
        self.assertIn("Content-Security-Policy", html)

    def test_protects_input_and_old_root_if_child_export_fails(self):
        collision = self.root / "collision"
        collision.mkdir()
        copied = collision / "report.json"
        copied.write_bytes(self.events.read_bytes())
        model = build_pack(RULES, copied)
        with self.assertRaisesRegex(ValueError, "input file"):
            write_pack_reports(model, collision, overwrite=True)
        output = self.root / "out"
        paths = write_pack_reports(self.report, output)
        before = paths["html"].read_bytes()
        with patch("detlab.pack_export.write_reports", side_effect=OSError("child failed")):
            with self.assertRaisesRegex(OSError, "child failed"):
                write_pack_reports(self.report, output, overwrite=True)
        self.assertEqual(before, paths["html"].read_bytes())

    def test_child_html_describes_actual_lsass_and_powershell_profiles(self):
        model = build_pack(RULES, ROOT / "samples/multi/events.jsonl")
        lsass_html = render_html(model["rules"][1]["report"])
        self.assertIn("integer EventID 10", lsass_html)
        self.assertIn("Comparison:</strong> Detlab local process-access profile", lsass_html)
        ps_html = render_html(model["rules"][0]["report"])
        self.assertIn("Comparison:</strong> Detlab v2 local operators", ps_html)

    def test_child_html_distinguishes_routed_subset_from_original_input(self):
        model = build_pack(RULES, ROOT / "samples/multi/events.jsonl")
        html = render_html(model["rules"][1]["report"])
        self.assertIn("Original input events: 16", html)
        self.assertIn("Routed events: 9", html)
        self.assertIn("Routed events evaluated", html)
