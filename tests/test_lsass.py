import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class LsassTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / "rules/powershell_encoded.yml")
        self.rule["logsource"]["category"] = "process_access"
        self.rule["detection"] = {
            "selection_target": {"TargetImage|win_basename": "lsass.exe"},
            "selection_access": {"GrantedAccess|bitmask_any": "0x0010"},
            "condition": "selection_target and selection_access",
        }
        self.event = {"event_id": "L", "source": "Microsoft-Windows-Sysmon", "EventID": 10,
                      "SourceImage": r"C:\Tools\reader.exe", "TargetImage": r"C:\Windows\System32\lsass.exe",
                      "GrantedAccess": "0x1410"}

    def test_read_bit_matches_instead_of_a_substring_or_exact_mask_list(self):
        for mask in ["0x10", "0X0010", "0x1410", "0x1fffff", 16, 0x1010]:
            with self.subTest(mask=mask):
                result = evaluate_event(self.rule, {**self.event, "GrantedAccess": mask})
                self.assertIs(result["matched"], True)
                self.assertEqual(result["checks"][1]["operator"], "bitmask_any")
        for mask in ["0x1000", "0x1400", "0x100", "0x0", 0, 0x20]:
            with self.subTest(mask=mask):
                self.assertIs(evaluate_event(self.rule, {**self.event, "GrantedAccess": mask})["matched"], False)

    def test_target_is_exact_case_insensitive_basename(self):
        self.assertIs(evaluate_event(self.rule, {**self.event, "TargetImage": "LSASS.EXE"})["matched"], True)
        for target in ["notlsass.exe", "lsass.exe.old", "svchost.exe"]:
            with self.subTest(target=target):
                self.assertIs(evaluate_event(self.rule, {**self.event, "TargetImage": target})["matched"], False)

    def test_invalid_masks_are_unknown_even_with_nonmatching_target(self):
        for mask in [True, False, -1, 1.0, 2**32, "16", "1410", "0xwat", "0x100000000", None, "", []]:
            with self.subTest(mask=mask):
                result = evaluate_event(self.rule, {**self.event, "TargetImage": "notepad.exe", "GrantedAccess": mask})
                self.assertIsNone(result["matched"])
                self.assertEqual(result["status"], "insufficient_data")
                self.assertIn("GrantedAccess", result["invalid_fields"])

    def test_missing_fields_context_source_and_immutability(self):
        for field in ["TargetImage", "GrantedAccess"]:
            event = dict(self.event)
            del event[field]
            self.assertIn(field, evaluate_event(self.rule, event)["missing_fields"])
        event = dict(self.event)
        del event["SourceImage"]
        self.assertIs(evaluate_event(self.rule, event)["matched"], True)
        self.assertEqual(evaluate_event(self.rule, {**self.event, "EventID": 1})["status"], "not_applicable")
        self.assertEqual(evaluate_event(self.rule, {**self.event, "EventID": "10"})["status"], "insufficient_data")
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_rule_rejects_invalid_masks_and_unsupported_logic(self):
        for mask in ["0x0", "0x100000000", "wat", True, []]:
            rule = copy.deepcopy(self.rule)
            rule["detection"]["selection_access"]["GrantedAccess|bitmask_any"] = mask
            with self.subTest(mask=mask), self.assertRaises(ValueError):
                validate_supported_rule(rule)
        self.rule["detection"]["condition"] = "selection_target or selection_access"
        with self.assertRaises(ValueError):
            validate_supported_rule(self.rule)
