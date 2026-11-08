import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detlab.pack import build_pack

ROOT = Path(__file__).resolve().parents[1]
PS = ROOT / "rules/powershell_encoded_v2.yml"
LS = ROOT / "rules/lsass_access.yml"
PS_ID = "2e3cda32-932c-4b16-9300-60ae4036991a"
LS_ID = "62c1d5e8-b0f1-4b35-a361-d3ba13e5eb84"


class PackTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.path = self.root / "events.jsonl"
        self.labels = self.root / "labels.json"
        self.rows = [
            {"event_id": "P", "source": "Microsoft-Windows-Sysmon", "EventID": 1, "Image": "powershell.exe", "CommandLine": "powershell.exe -enc ABC"},
            {"event_id": "L", "source": "Microsoft-Windows-Sysmon", "EventID": 10, "TargetImage": "lsass.exe", "GrantedAccess": "0x1410"},
            {"event_id": "U", "source": "Microsoft-Windows-Sysmon", "EventID": 22, "QueryName": "example.test"},
            {"event_id": "M", "source": "Microsoft-Windows-Sysmon", "EventID": 10, "TargetImage": "lsass.exe"},
            {"event_id": "X", "EventID": 10, "TargetImage": "lsass.exe", "GrantedAccess": "0x10"},
        ]
        self.save()

    def save(self):
        self.path.write_text("".join(json.dumps(r) + "\n" for r in self.rows), encoding="utf-8")

    def test_inventory_reconciles_unique_events_and_dispatches_by_source(self):
        report = build_pack([PS, LS], self.path)
        counts = report["summary"]
        self.assertEqual((counts["total"], counts["covered"], counts["no_applicable_rule"], counts["source_unknown"]), (5, 3, 1, 1))
        self.assertEqual(counts["event_rule_evaluations"], 4)
        self.assertEqual(counts["matched_events"], 2)
        self.assertEqual(sum(f["count"] for f in report["inventory"]), 5)
        ps, ls = [r["report"] for r in report["rules"]]
        self.assertEqual([e["event_id"] for e in ps["events"]], ["P"])
        self.assertEqual([e["event_id"] for e in ls["events"]], ["L", "M", "X"])
        self.assertEqual(ls["readiness"]["required_fields"], ["source", "EventID", "TargetImage", "GrantedAccess"])
        self.assertEqual(ls["events"][0]["source_line"], 2)
        self.assertEqual(json.loads(ls["events"][0]["raw_line"])["event_id"], "L")
        self.assertIsNone(ls["summary"]["metrics"]["precision"]["value"])

    def test_rule_specific_labels_do_not_leak_across_rules(self):
        self.labels.write_text(json.dumps({PS_ID: {"P": {"expected_positive": True, "source": "scenario", "rationale": "target"}},
            LS_ID: {"L": {"expected_positive": False, "source": "scenario", "rationale": "authorized scanner"}}}), encoding="utf-8")
        report = build_pack([PS, LS], self.path, self.labels)
        self.assertEqual(report["rules"][0]["report"]["summary"]["confusion_matrix"]["TP"], 1)
        self.assertEqual(report["rules"][1]["report"]["summary"]["confusion_matrix"]["FP"], 1)
        self.assertIsNone(report["rules"][1]["report"]["events"][1]["label"])

    def test_rejects_duplicate_rules_bad_pack_labels_and_cross_scope_labels(self):
        with self.assertRaisesRegex(ValueError, "Duplicate rule"):
            build_pack([PS, PS], self.path)
        for labels in [{"unknown": {}}, {PS_ID: {"L": {"expected_positive": True, "source": "x", "rationale": "x"}}},
                       {PS_ID: {"P": {"expected_positive": "yes", "source": "x", "rationale": "x"}}}, []]:
            with self.subTest(labels=labels):
                self.labels.write_text(json.dumps(labels), encoding="utf-8")
                with self.assertRaises(ValueError):
                    build_pack([PS, LS], self.path, self.labels)
        for paths in [[], [PS] * 65]:
            with self.assertRaises(ValueError):
                build_pack(paths, self.path)

    def test_unknown_source_values_are_accounted_for_without_type_coercion(self):
        self.rows = [{"event_id": "B", "source": ["bad"], "EventID": True},
                     {"event_id": "S", "source": "Microsoft-Windows-Sysmon", "EventID": "10"}]
        self.save()
        report = build_pack([PS, LS], self.path)
        self.assertEqual(report["summary"]["source_unknown"], 2)
        self.assertEqual(report["summary"]["covered"], 0)
        self.assertEqual(report["summary"]["event_rule_evaluations"], 4)
        self.assertEqual(report["summary"]["evaluated_events"], 0)

    def test_same_event_under_two_rules_is_not_double_counted_as_coverage(self):
        report = build_pack([ROOT / "rules/powershell_encoded.yml", PS], self.path)
        self.assertEqual(report["summary"]["covered"], 1)
        self.assertEqual(report["summary"]["event_rule_evaluations"], 2)
        self.assertEqual(report["summary"]["matched_events"], 1)

    def test_event_snapshot_is_read_once_and_shared_with_all_rules(self):
        from detlab.report import read_input
        counts = []
        def mutate(path):
            raw = read_input(path)
            if path == self.path:
                counts.append(path)
                self.path.write_text("broken", encoding="utf-8")
            return raw
        with patch("detlab.report.read_input", side_effect=mutate):
            report = build_pack([PS, LS], self.path)
        self.assertEqual(len(counts), 1)
        self.assertEqual(report["summary"]["total"], 5)
        self.assertEqual(len({r["report"]["inputs"]["events"]["sha256"] for r in report["rules"]}), 1)

    def test_empty_input_and_rule_without_eligible_events(self):
        self.rows = []
        self.save()
        report = build_pack([PS, LS], self.path)
        self.assertEqual(report["summary"]["total"], 0)
        self.assertEqual(report["inventory"], [])
        self.assertEqual(len(report["rules"]), 2)

    def test_inventory_family_ids_preserve_integer_and_invalid_float_distinction(self):
        self.rows = [{"event_id": "I", "source": "Microsoft-Windows-Sysmon", "EventID": 10},
                     {"event_id": "F", "source": "Microsoft-Windows-Sysmon", "EventID": 10.0}]
        self.save()
        report = build_pack([PS, LS], self.path)
        self.assertEqual(len(report["inventory"]), 2)
        self.assertNotEqual(report["events"][0]["family_id"], report["events"][1]["family_id"])
        self.assertIn("float", report["inventory"][1]["event_type_label"])
