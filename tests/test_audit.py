import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, required_fields, source_contract, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / "rules/lsass_access.yml")
        self.rule["logsource"] = {"product": "windows", "category": "audit_log_clear", "service": "security"}
        self.rule["detection"] = {"selection_event": {"EventID|equals": 1102},
            "selection_channel": {"Channel|equals": "Security"}, "condition": "selection_event and selection_channel"}
        self.event = {"event_id": "A", "source": "Microsoft-Windows-Eventlog", "EventID": 1102, "Channel": "Security"}

    def test_canonical_clear_matches_without_requiring_actor_or_message(self):
        result = evaluate_event(self.rule, self.event)
        self.assertIs(result["matched"], True)
        self.assertEqual([c["result"] for c in result["checks"]], [True, True])
        self.assertEqual(source_contract(self.rule), {"source": "Microsoft-Windows-Eventlog", "EventID": 1102})
        self.assertEqual(required_fields(self.rule), ["source", "EventID", "Channel"])

    def test_wrong_provider_and_related_event_ids_are_not_clears(self):
        for provider in ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Security-Auditing", "Other"):
            with self.subTest(provider=provider):
                self.assertEqual(evaluate_event(self.rule, {**self.event, "source": provider})["status"], "not_applicable")
        for event_id in (104, 1100, 1104, 1105, 4719):
            with self.subTest(event_id=event_id):
                self.assertEqual(evaluate_event(self.rule, {**self.event, "EventID": event_id})["status"], "not_applicable")
        self.assertIs(evaluate_event(self.rule, {**self.event, "Channel": "System"})["matched"], False)

    def test_invalid_or_missing_source_channel_is_unknown(self):
        for channel in (None, "", 7, [], False):
            with self.subTest(channel=channel):
                result = evaluate_event(self.rule, {**self.event, "Channel": channel})
                self.assertIsNone(result["matched"])
                self.assertIn("Channel", result["invalid_fields"])
        for field in ("Channel", "source", "EventID"):
            event = dict(self.event)
            del event[field]
            self.assertIsNone(evaluate_event(self.rule, event)["matched"])
        for event_id in ("1102", 1102.0, True):
            self.assertEqual(evaluate_event(self.rule, {**self.event, "EventID": event_id})["status"], "insufficient_data")

    def test_admin_actor_is_not_a_whitelist_and_evidence_is_unchanged(self):
        for user in ("Administrator", "SYSTEM", "maintenance-service"):
            self.assertIs(evaluate_event(self.rule, {**self.event, "SubjectUserName": user})["matched"], True)
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_rejects_alternative_ids_channels_or_profile_logic(self):
        for selection, values in (("selection_event", {"EventID|equals": "1102"}),
                                  ("selection_event", {"EventID|equals": 1102.0}),
                                  ("selection_event", {"EventID|equals": True}),
                                  ("selection_event", {"EventID|equals": 104}),
                                  ("selection_channel", {"Channel|equals": "System"})):
            rule = copy.deepcopy(self.rule)
            rule["detection"][selection] = values
            with self.subTest(values=values), self.assertRaises(ValueError):
                validate_supported_rule(rule)
