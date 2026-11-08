import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event, required_fields, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class ScriptNetworkTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/script_host_network.yml')
        self.event = {'event_id': 'N', 'source': 'Microsoft-Windows-Sysmon', 'EventID': 3,
                      'Image': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', 'Initiated': 'true'}

    def test_exact_script_hosts_and_strict_recorded_local_initiation(self):
        for image in ['powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', r'D:\Tools\PWSH.EXE']:
            for flag in [True, 'true', 'TRUE', 'True']:
                self.assertIs(evaluate_event(self.rule, {**self.event, 'Image': image, 'Initiated': flag})['matched'], True)
        self.assertEqual(required_fields(self.rule), ['source', 'EventID', 'Image', 'Initiated'])

    def test_remote_initiation_other_hosts_and_lookalikes_do_not_match(self):
        for flag in [False, 'false', 'FALSE']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'Initiated': flag})['matched'], False)
        for image in ['python.exe', 'notpowershell.exe', 'powershell.exe.bak', 'powerſhell.exe']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'Image': image})['matched'], False)

    def test_malformed_flags_or_paths_stay_unknown_even_with_false_other_predicate(self):
        for flag in [None, [], {}, 1, 0, 1.0, '1', '0', '', ' true', 'true ', 'yes', 'outbound', 'truе']:
            with self.subTest(flag=flag):
                r = evaluate_event(self.rule, {**self.event, 'Initiated': flag})
                self.assertIsNone(r['matched'])
                self.assertEqual(r['invalid_fields'], ['Initiated'])
        self.assertIsNone(evaluate_event(self.rule, {**self.event, 'Image': 'python.exe', 'Initiated': None})['matched'])
        for image in [None, '', [], r'\Device\HarddiskVolume1\powershell.exe',
                      r'C:\Temp\..\powershell.exe', r'C:\CON\powershell.exe', r'C:\Temp\powershell.exe:stream']:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'Image': image})['matched'])

    def test_optional_endpoints_no_externality_protocol_or_application_success_inference(self):
        for context in [{}, {'DestinationIp': '127.0.0.1', 'DestinationPort': '80', 'Protocol': 'tcp'},
                        {'DestinationIp': '10.10.10.5', 'DestinationPort': '80', 'Protocol': 'udp'},
                        {'DestinationIp': None, 'DestinationPort': 'error', 'Protocol': None}]:
            r = evaluate_event(self.rule, {**self.event, **context})
            self.assertIs(r['matched'], True)
            self.assertIn('application success', r['checks'][1]['reason'])

    def test_typed_source_missing_fields_and_input_immutability(self):
        for updates in [{'source': 'Other'}, {'EventID': 5156}]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, **updates})['status'], 'not_applicable')
        for value in ['3', 3.0, True]:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'EventID': value})['matched'])
        for field in ['Image', 'Initiated']:
            event = dict(self.event)
            del event[field]
            self.assertEqual(evaluate_event(self.rule, event)['missing_fields'], [field])
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_fixed_profile_cannot_relax_host_direction_or_condition(self):
        for key, value in [('selection_image', {'Image|script_host': 'AnyProcess'}),
                           ('selection_initiated', {'Initiated|sysmon_initiated': 'AnyDirection'}),
                           ('condition', 'selection_image or selection_initiated')]:
            rule = copy.deepcopy(self.rule)
            rule['detection'][key] = value
            with self.assertRaises(ValueError):
                validate_supported_rule(rule)
