import copy
import subprocess
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class PowerShellV2Tests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / "rules/powershell_encoded.yml")
        self.rule["detection"]["selection_image"] = {"Image|win_basename": "powershell.exe"}
        self.rule["detection"]["selection_commandline"] = {"CommandLine|powershell_encoded_switch": "EncodedCommand"}
        self.event = {"event_id": "V2", "source": "Microsoft-Windows-Sysmon", "EventID": 1,
                      "Image": r"C:\Windows\powershell.exe", "CommandLine": "powershell.exe -enc ABC"}

    def test_detects_supported_startup_switches_and_quoted_paths(self):
        commands = [
            "powershell.exe -enc ABC", "powershell.exe -EncodedCommand ABC", "powershell -enc ABC",
            "PowerShell.exe -EnC ABC", '"C:\\Program Files\\powershell.exe" -NoP -sta -w 1 -enc ABC',
            'powershell.exe\t-Exec bypass\t"-enc"\t"ABC"',
        ]
        for command in commands:
            with self.subTest(command=command):
                result = evaluate_event(self.rule, {**self.event, "CommandLine": command})
                self.assertIs(result["matched"], True)
                self.assertEqual([c["result"] for c in result["checks"]], [True, True])

    def test_exact_image_basename_rejects_collector_and_similar_names(self):
        for image in ["splunk-powershell.exe", r"C:\bin\evilpowershell.exe", "powershell.exe.old", "pwsh.exe"]:
            with self.subTest(image=image):
                result = evaluate_event(self.rule, {**self.event, "Image": image})
                self.assertIs(result["checks"][0]["result"], False)
                self.assertIs(result["matched"], False)
        for image in ["powershell.exe", "POWERSHELL.EXE", r"C:\bin\powershell.exe", "C:/bin/powershell.exe"]:
            with self.subTest(image=image):
                self.assertIs(evaluate_event(self.rule, {**self.event, "Image": image})["matched"], True)

    def test_does_not_search_script_bodies_or_script_arguments(self):
        for command in [
            'powershell.exe -Command "Write-Output -enc ABC"',
            'powershell.exe -c "Write-Output -EncodedCommand ABC"',
            "powershell.exe -File script.ps1 -enc ABC",
            "powershell.exe -f script.ps1 -EncodedCommand ABC",
            "powershell.exe script.ps1 -enc ABC",
            'powershell.exe -Command "powershell.exe -enc ABC"',
            "powershell.exe -NoProfile", "powershell.exe",
            "cmd.exe -enc ABC",
            'powershell.exe -Command "-enc ABC"',
            "powershell.exe -Command -", "powershell.exe -File -",
        ]:
            with self.subTest(command=command):
                self.assertIs(evaluate_event(self.rule, {**self.event, "CommandLine": command})["matched"], False)

    def test_ambiguous_or_missing_argument_is_unknown(self):
        for command in [
            "powershell.exe -enc", 'powershell.exe -enc ""', "powershell.exe -enc -NoP",
            'powershell.exe -enc "ABC', "powershell.exe -encrypt ABC", "powershell.exe -encABC",
            "powershell.exe -e ABC", "powershell.exe -mystery -enc ABC", "powershell.exe -w",
            "powershell.exe -Command", "powershell.exe -File", "powershell.exe -enc ABC\x00",
        ]:
            with self.subTest(command=command):
                result = evaluate_event(self.rule, {**self.event, "CommandLine": command})
                self.assertEqual(result["status"], "insufficient_data")
                self.assertIsNone(result["matched"])
                self.assertIn("CommandLine", result["invalid_fields"])

    def test_required_fields_and_source_policy_are_preserved(self):
        event = {**self.event, "Image": "notepad.exe"}
        del event["CommandLine"]
        self.assertEqual(evaluate_event(self.rule, event)["status"], "insufficient_data")
        self.assertEqual(evaluate_event(self.rule, {**self.event, "EventID": 3})["status"], "not_applicable")
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(self.event, before)

    def test_v2_profile_rejects_mixed_or_arbitrary_operator_values(self):
        for section, value in [
            ("selection_image", {"Image|win_basename": "pwsh.exe"}),
            ("selection_image", {"Image|endswith": "powershell.exe"}),
            ("selection_commandline", {"CommandLine|powershell_encoded_switch": "whatever"}),
        ]:
            with self.subTest(section=section, value=value):
                rule = copy.deepcopy(self.rule)
                rule["detection"][section] = value
                with self.assertRaises(ValueError):
                    validate_supported_rule(rule)

    def test_tokenizer_round_trips_windows_quoting_without_execution(self):
        from detlab.powershell import split_windows_commandline
        for args in [
            [r"C:\Program Files\powershell.exe", "-enc", "ABC"],
            ["powershell.exe", "", "a b", 'a"b', "a\\", 'a\\"b'],
        ]:
            with self.subTest(args=args):
                self.assertEqual(split_windows_commandline(subprocess.list2cmdline(args)), args)

    def test_tokenizer_matches_documented_quote_and_backslash_examples(self):
        from detlab.powershell import split_windows_commandline
        cases = [
            ('"a b c" d e', ["a b c", "d", "e"]),
            (r'"ab\"c" "\\" d', ['ab"c', "\\", "d"]),
            (r'a\\\b d"e f"g h', [r'a\\\b', 'de fg', 'h']),
        ]
        for command, expected in cases:
            with self.subTest(command=command):
                self.assertEqual(split_windows_commandline(command), expected)
        # Microsoft's permissive EOF example has an unclosed quote. Our contract
        # deliberately treats that evidence as incomplete instead of guessing.
        with self.assertRaisesRegex(ValueError, "Unclosed"):
            split_windows_commandline('a"b"" c d')

    def test_malformed_image_and_missing_command_cannot_be_scored_as_negative(self):
        for image in ['"powershell.exe"', 'powershell.exe\x00']:
            with self.subTest(image=image):
                result = evaluate_event(self.rule, {**self.event, "Image": image})
                self.assertIsNone(result["matched"])
                self.assertIn("Image", result["invalid_fields"])
