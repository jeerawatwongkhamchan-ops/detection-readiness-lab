import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event, required_fields, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class TokenPrivilegeTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/token_privilege_enable.yml')
        self.event = {'event_id': 'P', 'source': 'Microsoft-Windows-Security-Auditing',
                      'EventID': 4703, 'Channel': 'Security', 'EnabledPrivilegeList': 'SeDebugPrivilege'}

    def test_monitored_names_complete_tokens_mixed_case_and_whitespace(self):
        names = ['SeDebugPrivilege', 'SeImpersonatePrivilege', 'SeTcbPrivilege', 'SeCreateTokenPrivilege',
                 'SeAssignPrimaryTokenPrivilege', 'SeLoadDriverPrivilege', 'SeBackupPrivilege',
                 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeSystemEnvironmentPrivilege']
        for name in names:
            with self.subTest(name=name):
                r = evaluate_event(self.rule, {**self.event,
                    'EnabledPrivilegeList': f' \tSeChangeNotifyPrivilege\r\n{name.swapcase()} {name}\n'})
                self.assertIs(r['matched'], True)
                self.assertIn(name, r['checks'][1]['reason'])
        self.assertEqual(required_fields(self.rule), ['source', 'EventID', 'Channel', 'EnabledPrivilegeList'])

    def test_empty_sentinel_unmonitored_and_disabled_only_are_not_enabled_matches(self):
        for value in ['-', ' \t-\r\n', 'SeChangeNotifyPrivilege', 'SeSecurityPrivilege', 'SeDebugExtraPrivilege']:
            r = evaluate_event(self.rule, {**self.event, 'EnabledPrivilegeList': value,
                'DisabledPrivilegeList': 'SeDebugPrivilege', 'Message': 'SeDebugPrivilege'})
            self.assertIs(r['matched'], False)

    def test_malformed_mixed_or_non_ascii_lists_remain_unknown_even_with_positive_token(self):
        for value in [None, [], 0, True, '', '  ', 'SeDebugPrivilege,SeBackupPrivilege',
                      'SeDebugPrivilege; SeBackupPrivilege', 'SeDebugPrivilege -', 'SeDebugPrivilege garbage',
                      'SeDebugPrivilege\x00', 'SeDebugPrivilege\vSeBackupPrivilege',
                      'SeDebugPrivilege\u00a0SeBackupPrivilege', 'ſeDebugPrivilege', 'SeDebugPrivilegeExtra',
                      'prefixSeDebugPrivilege', 'SeDebugPrivilege\n-']:
            with self.subTest(value=value):
                r = evaluate_event(self.rule, {**self.event, 'EnabledPrivilegeList': value})
                self.assertIsNone(r['matched'])
                self.assertEqual(r['invalid_fields'], ['EnabledPrivilegeList'])
        r = evaluate_event(self.rule, {**self.event, 'Channel': 'Other', 'EnabledPrivilegeList': None})
        self.assertIsNone(r['matched'])  # FALSE+UNKNOWN policy remains unchanged.

    def test_typed_source_required_channel_missing_fields_and_immutable_input(self):
        self.assertEqual(evaluate_event(self.rule, {**self.event, 'Channel': 'Other'})['matched'], False)
        for updates in [{'EventID': 4672}, {'source': 'Other'}]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, **updates})['status'], 'not_applicable')
        for value in ['4703', 4703.0, True]:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'EventID': value})['matched'])
        for field in ['Channel', 'EnabledPrivilegeList']:
            event = dict(self.event)
            del event[field]
            self.assertEqual(evaluate_event(self.rule, event)['missing_fields'], [field])
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_system_svchost_and_missing_actor_are_not_automatic_exceptions(self):
        for context in [{}, {'ProcessName': r'C:\Windows\System32\svchost.exe', 'SubjectUserSid': 'S-1-5-18'}]:
            r = evaluate_event(self.rule, {**self.event, **context})
            self.assertIs(r['matched'], True)
            self.assertIn('not new user-right assignment', r['checks'][1]['reason'])

    def test_fixed_profile_rejects_relaxed_list_channel_or_condition(self):
        for key, value in [('selection_channel', {'Channel|equals': 'Any'}),
                           ('selection_privilege', {'EnabledPrivilegeList|privilege_any': 'AnyPrivilege'}),
                           ('condition', 'selection_channel or selection_privilege')]:
            rule = copy.deepcopy(self.rule)
            rule['detection'][key] = value
            with self.assertRaises(ValueError):
                validate_supported_rule(rule)
