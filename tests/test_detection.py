import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_events, load_rule


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(PROJECT_ROOT / "rules/powershell_encoded.yml")
        self.event = {
            "event_id": "TEST-01",
            "source": "Microsoft-Windows-Sysmon",
            "EventID": 1,
            "Image": r"C:\Windows\powershell.exe",
            "CommandLine": "powershell.exe -EncodedCommand SAMPLE",
        }

    def test_sample_predictions_are_independent_of_labels(self):
        events = load_events(PROJECT_ROOT / "samples/events.jsonl")
        results = [evaluate_event(self.rule, event["data"]) for event in events]

        self.assertEqual([result["matched"] for result in results], [True, False, True, False, None, True])
        self.assertEqual([result["status"] for result in results], ["evaluated"] * 4 + ["insufficient_data", "evaluated"])

    def test_trace_contains_actual_expected_operator_and_result(self):
        result = evaluate_event(self.rule, self.event)

        self.assertEqual(result["status"], "evaluated")
        self.assertIs(result["matched"], True)
        self.assertEqual(result["checks"][0], {
            "selection": "selection_image", "field": "Image", "operator": "endswith",
            "expected": "powershell.exe", "actual": self.event["Image"],
            "result": True, "reason": "comparison completed",
        })
        self.assertEqual(result["checks"][1]["operator"], "contains")
        self.assertIs(result["checks"][1]["result"], True)
        self.assertEqual(result["missing_fields"], [])

    def test_comparisons_are_case_insensitive(self):
        self.event["Image"] = r"C:\Program Files\POWERSHELL.EXE"
        self.event["CommandLine"] = "PowerShell.exe -ENCODEDCOMMAND SAMPLE"

        self.assertIs(evaluate_event(self.rule, self.event)["matched"], True)

    def test_changed_rule_value_is_used_instead_of_a_hardcoded_marker(self):
        self.rule["detection"]["selection_commandline"]["CommandLine|contains"] = "-File"
        events = load_events(PROJECT_ROOT / "samples/events.jsonl")

        results = [evaluate_event(self.rule, event["data"])["matched"] for event in events]

        self.assertEqual(results, [False, False, False, True, None, False])

    def test_endswith_is_not_contains(self):
        self.event["Image"] = "powershell.exe.backup"

        result = evaluate_event(self.rule, self.event)

        self.assertIs(result["matched"], False)
        self.assertEqual([check["result"] for check in result["checks"]], [False, True])

    def test_false_first_condition_does_not_hide_second_condition(self):
        self.event["Image"] = "notepad.exe"
        self.event["CommandLine"] = "notepad.exe notes.txt"

        result = evaluate_event(self.rule, self.event)

        self.assertEqual([check["result"] for check in result["checks"]], [False, False])

    def test_missing_field_is_unknown_not_false(self):
        del self.event["CommandLine"]

        result = evaluate_event(self.rule, self.event)

        self.assertEqual(result["status"], "insufficient_data")
        self.assertIsNone(result["matched"])
        self.assertEqual(result["missing_fields"], ["CommandLine"])
        self.assertEqual(result["invalid_fields"], [])
        self.assertEqual([check["result"] for check in result["checks"]], [True, None])
        self.assertEqual(result["checks"][1]["reason"], "field is missing")

    def test_null_empty_and_non_string_values_are_invalid(self):
        for value in [None, "", " ", 12, [], False]:
            with self.subTest(value=value):
                self.event["CommandLine"] = value
                result = evaluate_event(self.rule, self.event)
                self.assertEqual(result["status"], "insufficient_data")
                self.assertIsNone(result["matched"])
                self.assertEqual(result["invalid_fields"], ["CommandLine"])
                self.assertEqual(result["missing_fields"], [])

    def test_false_plus_unknown_uses_conservative_policy(self):
        self.event["Image"] = "notepad.exe"
        del self.event["CommandLine"]

        result = evaluate_event(self.rule, self.event)

        self.assertEqual([check["result"] for check in result["checks"]], [False, None])
        self.assertEqual(result["status"], "insufficient_data")
        self.assertIsNone(result["matched"])

    def test_known_other_source_or_event_type_is_not_applicable(self):
        for changes in [{"source": "Other-Provider"}, {"EventID": 3}]:
            with self.subTest(changes=changes):
                event = {**self.event, **changes}
                del event["CommandLine"]
                result = evaluate_event(self.rule, event)
                self.assertEqual(result["status"], "not_applicable")
                self.assertIsNone(result["matched"])
                self.assertEqual(result["checks"], [])
                self.assertTrue(any(check["result"] is False for check in result["source_checks"]))

    def test_missing_source_context_is_insufficient_data(self):
        for field in ["source", "EventID"]:
            with self.subTest(field=field):
                event = dict(self.event)
                del event[field]
                result = evaluate_event(self.rule, event)
                self.assertEqual(result["status"], "insufficient_data")
                self.assertEqual(result["missing_fields"], [field])
                self.assertEqual(result["checks"], [])

    def test_event_id_type_is_strict(self):
        for value in ["1", True, 1.0, None]:
            with self.subTest(value=value):
                self.event["EventID"] = value
                result = evaluate_event(self.rule, self.event)
                self.assertEqual(result["status"], "insufficient_data")
                self.assertEqual(result["invalid_fields"], ["EventID"])

    def test_known_source_mismatch_takes_priority_over_missing_context(self):
        self.event["source"] = "Other-Provider"
        del self.event["EventID"]

        result = evaluate_event(self.rule, self.event)

        self.assertEqual(result["status"], "not_applicable")
        self.assertEqual(result["missing_fields"], ["EventID"])

    def test_input_data_is_not_mutated(self):
        rule_before = copy.deepcopy(self.rule)
        event_before = dict(self.event)

        evaluate_event(self.rule, self.event)

        self.assertEqual(self.rule, rule_before)
        self.assertEqual(self.event, event_before)

    def test_rejects_unsupported_conditions_and_extra_selections(self):
        for condition in ["selection_image or selection_commandline", "not selection_image", "1 of them"]:
            with self.subTest(condition=condition):
                rule = copy.deepcopy(self.rule)
                rule["detection"]["condition"] = condition
                with self.assertRaisesRegex(ValueError, "Unsupported rule"):
                    validate_supported_rule(rule)
        self.rule["detection"]["filter_admin"] = {"User": "admin"}
        with self.assertRaisesRegex(ValueError, "Unsupported rule"):
            validate_supported_rule(self.rule)

    def test_rejects_unsupported_operators_lists_and_extra_field_checks(self):
        for selection in [
            {"Image|contains": "powershell.exe"},
            {"Image|endswith": ["powershell.exe"]},
            {"Image|endswith": "powershell.exe", "User": "admin"},
            {"Image|endswith": ""},
        ]:
            with self.subTest(selection=selection):
                self.rule["detection"]["selection_image"] = selection
                with self.assertRaisesRegex(ValueError, "Unsupported rule"):
                    evaluate_event(self.rule, self.event)

    def test_rejects_wildcards_instead_of_treating_them_as_literals(self):
        for value in ["*powershell.exe", "powershell?.exe"]:
            with self.subTest(value=value):
                self.rule["detection"]["selection_image"]["Image|endswith"] = value
                with self.assertRaisesRegex(ValueError, "wildcards"):
                    validate_supported_rule(self.rule)

    def test_rejects_unsupported_logsource(self):
        for source in [
            {"product": "linux", "category": "process_creation", "service": "sysmon"},
            {"product": "windows", "category": "process_creation"},
        ]:
            with self.subTest(source=source):
                self.rule["logsource"] = source
                with self.assertRaisesRegex(ValueError, "logsource"):
                    validate_supported_rule(self.rule)
