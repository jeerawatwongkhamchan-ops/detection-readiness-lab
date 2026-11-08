import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class ServiceRegistryTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/lsass_access.yml')
        self.rule['logsource']['category'] = 'registry_service_key'
        self.rule['detection'] = {
            'selection_path': {'TargetObject|service_root_key': 'CurrentControlSet'},
            'selection_action': {'EventType|registry_key_action': 'CreateKey/DeleteKey'},
            'condition': 'selection_path and selection_action'}
        self.event = {'event_id': 'S', 'source': 'Microsoft-Windows-Sysmon', 'EventID': 12,
                      'EventType': 'CreateKey', 'TargetObject': r'HKLM\SYSTEM\CurrentControlSet\Services\Example'}

    def test_exact_machine_service_or_driver_keys_create_and_delete(self):
        for root in ['HKLM', 'HKEY_LOCAL_MACHINE', r'\REGISTRY\MACHINE']:
            for action in ['CreateKey', 'DeleteKey']:
                with self.subTest(root=root, action=action):
                    event = {**self.event, 'EventType': action,
                             'TargetObject': (root + r'\SYSTEM\CurrentControlSet\Services\Example Driver').lower()}
                    result = evaluate_event(self.rule, event)
                    self.assertIs(result['matched'], True)
                    self.assertEqual([c['result'] for c in result['checks']], [True, True])

    def test_nested_paths_near_misses_and_known_other_actions_are_negative(self):
        for path in [r'HKLM\SYSTEM\CurrentControlSet\Services',
                     r'HKLM\SYSTEM\CurrentControlSet\Services\Example\Parameters',
                     r'HKLM\SYSTEM\CurrentControlSet\ServicesBackup\Example',
                     r'HKCU\SYSTEM\CurrentControlSet\Services\Example',
                     r'HKLM\Software\Vendor\Services\Example']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'TargetObject': path})['matched'], False)
        for action in ['CreateValue', 'DeleteValue', 'SetValue', 'RenameKey', 'RenameValue']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'EventType': action})['matched'], False)

    def test_unknown_missing_and_unsupported_mapping_are_not_negative(self):
        for value in [None, '', 12, [], r'Unknown\SYSTEM\CurrentControlSet\Services\Example',
                      r'HKLM\SYSTEM\ControlSet001\Services\Example',
                      r'HKLM\\SYSTEM\CurrentControlSet\Services\Example',
                      self.event['TargetObject'] + '\\', self.event['TargetObject'] + '\x00']:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'TargetObject': value})['matched'])
        for action in [None, '', 12, 'Error', 'createkey', 'CreateKey ', True]:
            result = evaluate_event(self.rule, {**self.event, 'EventType': action})
            self.assertIsNone(result['matched'])
            self.assertIn('EventType', result['invalid_fields'])
        for field in ['TargetObject', 'EventType']:
            event = dict(self.event)
            del event[field]
            self.assertIn(field, evaluate_event(self.rule, event)['missing_fields'])
        # Existing readiness policy blocks FALSE + UNKNOWN as well.
        result = evaluate_event(self.rule, {**self.event, 'TargetObject': r'HKLM\Software\Other', 'EventType': 'Error'})
        self.assertIsNone(result['matched'])

    def test_source_type_context_optional_and_input_unchanged(self):
        for eid in [7, 13, 14]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, 'EventID': eid})['status'], 'not_applicable')
        self.assertEqual(evaluate_event(self.rule, {**self.event, 'source': 'Other'})['status'], 'not_applicable')
        self.assertIsNone(evaluate_event(self.rule, {**self.event, 'EventID': '12'})['matched'])
        before = copy.deepcopy(self.event)
        self.assertIs(evaluate_event(self.rule, self.event)['matched'], True)
        self.assertEqual(before, self.event)

    def test_profile_rejects_relaxed_paths_actions_and_logic(self):
        for section, value in [('selection_path', {'TargetObject|service_root_key': 'AllServices'}),
                               ('selection_action', {'EventType|registry_key_action': 'CreateKey'}),
                               ('condition', 'selection_path or selection_action')]:
            rule = copy.deepcopy(self.rule)
            rule['detection'][section] = value
            with self.assertRaises(ValueError):
                validate_supported_rule(rule)

    def test_known_hive_root_alone_is_outside_machine_services_scope(self):
        for path in ['HKCR', 'HKEY_CLASSES_ROOT', 'HKCU', 'HKU', r'\REGISTRY\USER']:
            with self.subTest(path=path):
                result = evaluate_event(self.rule, {**self.event, 'TargetObject': path})
                self.assertEqual(result['status'], 'evaluated')
                self.assertIs(result['matched'], False)
