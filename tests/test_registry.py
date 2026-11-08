import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]
TAIL = r"Software\Microsoft\Windows\CurrentVersion"


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / "rules/lsass_access.yml")
        self.rule["logsource"]["category"] = "registry_set"
        self.rule["detection"] = {"selection_path": {"TargetObject|registry_run_value": "Run/RunOnce"},
            "selection_action": {"EventType|equals": "SetValue"}, "condition": "selection_path and selection_action"}
        self.event = {"event_id": "R", "source": "Microsoft-Windows-Sysmon", "EventID": 13,
            "EventType": "SetValue", "TargetObject": "HKLM\\" + TAIL + r"\Run\Updater"}

    def test_direct_values_match_supported_hives_views_and_case(self):
        roots = ["HKLM", "HKEY_LOCAL_MACHINE", "HKCU", "HKEY_CURRENT_USER", r"HKU\S-1-5-21-1-2-3-1001",
                 r"HKEY_USERS\S-1-5-18", r"\REGISTRY\MACHINE", r"\REGISTRY\USER\S-1-5-21-1-2-3-1001"]
        for root in roots:
            for view in [TAIL, TAIL.replace("Software\\", "Software\\Wow6432Node\\")]:
                for key in ["Run", "RunOnce"]:
                    with self.subTest(root=root, view=view, key=key):
                        event = {**self.event, "TargetObject": f"{root}\\{view}\\{key}\\!Updater".lower()}
                        self.assertIs(evaluate_event(self.rule, event)["matched"], True)

    def test_near_misses_do_not_match(self):
        for path in [f"HKLM\\{TAIL}\\RunOnceEx\\App",
                     f"HKCU\\{TAIL}\\NotRun\\App", f"HKCU\\{TAIL}\\RunBackup\\App",
                     r"HKLM\Software\Vendor\Run\App", r"HKLM\Software\Vendor\ValueContainingRun",
                     f"HKCR\\{TAIL}\\Run\\App", r"HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Run\App"]:
            with self.subTest(path=path):
                self.assertIs(evaluate_event(self.rule, {**self.event, "TargetObject": path})["matched"], False)

    def test_missing_ambiguous_or_malformed_evidence_stays_unknown(self):
        for value in [None, "", 13, [], f"HKLM\\{TAIL}\\Run", f"HKLM\\{TAIL}\\Run\\",
                      f"UNKNOWN\\{TAIL}\\Run\\App", f"HKLM\\{TAIL}\\Run\\App\x00", r"HKLM\\Software\Vendor\App",
                      f"HKLM\\{TAIL}\\Run\\Subkey\\App"]:
            with self.subTest(value=value):
                result = evaluate_event(self.rule, {**self.event, "TargetObject": value})
                self.assertIsNone(result["matched"])
                self.assertIn("TargetObject", result["invalid_fields"])
        for field in ["EventType", "TargetObject"]:
            event = dict(self.event)
            del event[field]
            self.assertIn(field, evaluate_event(self.rule, event)["missing_fields"])

    def test_source_action_context_and_immutable_inputs(self):
        for event_id in [12, 14]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, "EventID": event_id})["status"], "not_applicable")
        self.assertIsNone(evaluate_event(self.rule, {**self.event, "EventID": "13"})["matched"])
        self.assertIs(evaluate_event(self.rule, {**self.event, "EventType": "DeleteValue"})["matched"], False)
        self.assertIs(evaluate_event(self.rule, self.event)["matched"], True)  # Details/Image optional, no writes.
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_rejects_unsupported_profile_values_and_logic(self):
        for selection, value in [("selection_path", {"TargetObject|registry_run_value": "RunOnceEx"}),
                                 ("selection_action", {"EventType|equals": "DeleteValue"})]:
            rule = copy.deepcopy(self.rule)
            rule["detection"][selection] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_supported_rule(rule)
