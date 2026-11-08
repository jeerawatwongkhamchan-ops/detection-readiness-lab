import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event, required_fields, validate_supported_rule
from detlab.inputs import load_rule
from detlab.token_privileges import privilege_any

ROOT = Path(__file__).resolve().parents[1]


class PrivilegedCallTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/script_host_privileged_call.yml')
        self.event = {'event_id': 'C', 'source': 'Microsoft-Windows-Security-Auditing', 'EventID': 4673,
                      'ProcessName': 'powershell.exe', 'PrivilegeList': 'SeProfileSingleProcessPrivilege'}

    def test_named_privileges_and_exact_script_hosts_both_audit_outcomes(self):
        for image in ['powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe']:
            for outcome in [None, 'AUDIT_SUCCESS', 'AUDIT_FAILURE']:
                r = evaluate_event(self.rule, {**self.event, 'ProcessName': image, 'EventType': outcome,
                    'PrivilegeList': ' SeProfileSingleProcessPrivilege\r\n\tseCreateGlobalPrivilege '})
                self.assertIs(r['matched'], True)
                self.assertIn('service-call attempt', r['checks'][1]['reason'])
        self.assertEqual(required_fields(self.rule), ['source', 'EventID', 'ProcessName', 'PrivilegeList'])

    def test_hyphen_and_non_script_callers_do_not_match_or_substitute_other_fields(self):
        for image in ['conhost.exe', 'python.exe', 'notpowershell.exe', 'powershell.exe.bak', 'powerſhell.exe']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'ProcessName': image})['matched'], False)
        r = evaluate_event(self.rule, {**self.event, 'PrivilegeList': '-',
            'EnabledPrivilegeList': 'SeDebugPrivilege', 'Message': 'SeDebugPrivilege'})
        self.assertIs(r['matched'], False)

    def test_invalid_lists_or_process_paths_are_unknown_before_membership(self):
        for value in [None, [], 1, True, '', ' ', 'SeDebugPrivilege,SeTcbPrivilege', 'SeDebugPrivilege -',
                      'SeDebugPrivilege garbage', 'SeDebugPrivilege\x00', 'SeDebugPrivilege\u00a0SeTcbPrivilege',
                      'SeDebugPrivilege\vSeTcbPrivilege', 'ſeDebugPrivilege', 'prefixSeDebugPrivilege']:
            with self.subTest(value=value):
                r = evaluate_event(self.rule, {**self.event, 'PrivilegeList': value})
                self.assertIsNone(r['matched'])
                self.assertEqual(r['invalid_fields'], ['PrivilegeList'])
        self.assertIsNone(evaluate_event(self.rule, {**self.event, 'ProcessName': 'python.exe', 'PrivilegeList': None})['matched'])
        r = evaluate_event(self.rule, {**self.event, 'ProcessName': r'C:\CON\powershell.exe'})
        self.assertIsNone(r['matched'])
        self.assertIn('ProcessName', r['checks'][0]['reason'])

    def test_typed_source_missing_fields_immutable_data_and_optional_service(self):
        for context in [{}, {'Service': '-', 'EventType': 'AUDIT_FAILURE'}, {'Service': None, 'Keywords': 'unparsed'}]:
            self.assertIs(evaluate_event(self.rule, {**self.event, **context})['matched'], True)
        for update in [{'source': 'Other'}, {'EventID': 4703}]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, **update})['status'], 'not_applicable')
        for value in ['4673', 4673.0, True]:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'EventID': value})['matched'])
        for field in ['ProcessName', 'PrivilegeList']:
            e = dict(self.event)
            del e[field]
            self.assertEqual(evaluate_event(self.rule, e)['missing_fields'], [field])
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_fixed_scope_cannot_relax_host_or_named_privilege_requirements(self):
        for key, value in [('selection_process', {'ProcessName|script_host': 'AnyProcess'}),
                           ('selection_privilege', {'PrivilegeList|privilege_named': 'AnyText'}),
                           ('condition', 'selection_process or selection_privilege')]:
            rule = copy.deepcopy(self.rule)
            rule['detection'][key] = value
            with self.assertRaises(ValueError): validate_supported_rule(rule)

    def test_old_4703_diagnostics_and_scope_are_preserved(self):
        self.assertEqual(privilege_any('-'), (False, 'Standalone hyphen records no enabled privilege names; disabled privileges are not substituted'))
        self.assertEqual(privilege_any('SeDebugPrivilege\x00'), (None, 'EnabledPrivilegeList requires ASCII names separated by spaces, tabs, CR or LF'))
        self.assertEqual(privilege_any('SeDebugPrivilege -'), (None, 'Expected complete Se...Privilege tokens or standalone hyphen; mixed or malformed lists are unsupported'))
        self.assertEqual(privilege_any('SeDebugPrivilege'), (True, 'Matched monitored enabled privilege names: SeDebugPrivilege; recorded token enablement only, not new user-right assignment, actual use, elevation or authorization proof'))
        self.assertIs(privilege_any('SeCreateGlobalPrivilege')[0], False)
