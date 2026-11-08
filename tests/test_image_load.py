import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class ImageLoadTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / "rules/lsass_access.yml")
        self.rule["logsource"]["category"] = "image_load"
        self.rule["detection"] = {"selection_path": {"ImageLoaded|candidate_dll_location": "UserTemp"},
            "selection_unsigned": {"Signed|boolean_equals": False}, "condition": "selection_path and selection_unsigned"}
        self.event = {"event_id": "D", "source": "Microsoft-Windows-Sysmon", "EventID": 7,
            "ImageLoaded": r"C:\Users\lab\AppData\Local\Temp\module.dll", "Signed": "false"}

    def test_supported_locations_and_signed_field_types(self):
        paths = [r"C:\Users\lab\AppData\Local\module.dll", r"D:\Users\lab\Downloads\MODULE.DLL",
                 r"C:\Users\lab\Desktop\module.dll", r"C:\Windows\Temp\work\module.dll",
                 r"D:\Temp\module.dll", "C:/Users/lab/AppData/Roaming/module.dll",
                 r"\\?\C:\Users\lab\AppData\Local\module.dll"]
        for path in paths:
            for signed in (False, "false", "FALSE"):
                with self.subTest(path=path, signed=signed):
                    self.assertIs(evaluate_event(self.rule, {**self.event, "ImageLoaded": path, "Signed": signed})["matched"], True)
        for signed in (True, "true", "TRUE"):
            self.assertIs(evaluate_event(self.rule, {**self.event, "Signed": signed})["matched"], False)

    def test_near_miss_locations_and_non_dlls_are_not_candidates(self):
        for path in [r"C:\Windows\System32\module.dll", r"C:\Program Files\Vendor\module.dll",
                     r"C:\Users\lab\AppDataBackup\module.dll", r"C:\Windows\Tempest\module.dll",
                     r"C:\Users\lab\DownloadsOld\module.dll", r"C:\Users\lab\Desktop\module.dll.bak",
                     r"C:\Users\lab\Desktop\tool.exe", r"\\server\share\module.dll"]:
            with self.subTest(path=path):
                self.assertIs(evaluate_event(self.rule, {**self.event, "ImageLoaded": path})["matched"], False)

    def test_ambiguous_paths_and_failed_signature_status_are_unknown(self):
        for path in [r"module.dll", r"C:module.dll", r"%TEMP%\module.dll", r"\Device\HarddiskVolume2\Temp\module.dll",
                     r"C:\Users\lab\AppData\..\module.dll", r"C:\Temp\module.dll:stream", "C:\\Temp\\",
                     "C:\\Temp\\module.dll\x00", r"\\server\share\module.dll:stream"]:
            with self.subTest(path=path):
                result = evaluate_event(self.rule, {**self.event, "ImageLoaded": path})
                self.assertIsNone(result["matched"])
                self.assertIn("ImageLoaded", result["invalid_fields"])
        for signed in (None, 0, 1, "", "-", "failed: Signing queue is full", [], "unsigned"):
            with self.subTest(signed=signed):
                result = evaluate_event(self.rule, {**self.event, "ImageLoaded": r"C:\Windows\System32\module.dll", "Signed": signed})
                self.assertIsNone(result["matched"])
                self.assertIn("Signed", result["invalid_fields"])

    def test_source_missing_fields_optional_context_and_immutability(self):
        self.assertEqual(evaluate_event(self.rule, {**self.event, "EventID": 6})["status"], "not_applicable")
        self.assertIsNone(evaluate_event(self.rule, {**self.event, "EventID": "7"})["matched"])
        for field in ("ImageLoaded", "Signed"):
            event = dict(self.event); del event[field]
            self.assertIn(field, evaluate_event(self.rule, event)["missing_fields"])
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_profile_rejects_unsigned_aliases_and_arbitrary_paths(self):
        for selection, values in (("selection_unsigned", {"Signed|boolean_equals": "false"}),
                                  ("selection_unsigned", {"Signed|boolean_equals": 0}),
                                  ("selection_path", {"ImageLoaded|candidate_dll_location": "Any"})):
            rule = copy.deepcopy(self.rule); rule["detection"][selection] = values
            with self.subTest(values=values), self.assertRaises(ValueError):
                validate_supported_rule(rule)

    def test_forbidden_windows_name_characters_are_unknown_not_alerts(self):
        for character in ['<', '>', '|'] + [chr(i) for i in range(32)]:
            with self.subTest(character=repr(character)):
                event = {**self.event, "ImageLoaded": "C:\\Temp\\bad" + character + "name.dll"}
                result = evaluate_event(self.rule, event)
                self.assertIsNone(result["matched"])
                self.assertIn("ImageLoaded", result["invalid_fields"])
