import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event, required_fields, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class SecurityPowerShellTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/security_powershell_encoded.yml')
        self.event = {'event_id': 'S', 'source': 'Microsoft-Windows-Security-Auditing', 'EventID': 4688,
                      'NewProcessName': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
                      'CommandLine': 'powershell.exe -enc SAMPLE'}

    def test_exact_windows_powershell_image_and_supported_encoded_startup(self):
        for image in ['powershell.exe', r'C:\Tools\POWERSHELL.EXE']:
            for cmd in ['powershell.exe -enc SAMPLE', 'powershell -EncodedCommand SAMPLE',
                        '"C:\\Windows\\powershell.exe" -NoP -sta -w 1 -enc SAMPLE']:
                r = evaluate_event(self.rule, {**self.event, 'NewProcessName': image, 'CommandLine': cmd})
                self.assertIs(r['matched'], True)
                self.assertIn('not decoded or executed', r['checks'][1]['reason'])
        self.assertEqual(required_fields(self.rule), ['source', 'EventID', 'NewProcessName', 'CommandLine'])

    def test_other_hosts_lookalikes_and_script_body_markers_do_not_match(self):
        for image in ['pwsh.exe', 'notpowershell.exe', 'powershell.exe.bak', 'powerſhell.exe']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'NewProcessName': image})['matched'], False)
        for cmd in ['powershell.exe -File example.ps1 -enc SAMPLE', 'powershell.exe -Command "echo -enc SAMPLE"',
                    'powershell.exe example.ps1 -enc SAMPLE', 'powershell.exe -NoProfile']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'CommandLine': cmd})['matched'], False)

    def test_missing_empty_or_unsupported_commandline_and_ambiguous_image_are_unknown(self):
        for value in [None, '', ' ', [], 'powershell.exe -enc', 'powershell.exe -unknown SAMPLE',
                      'powershell.exe -enc "unclosed', 'powershell.exe\n-enc SAMPLE']:
            with self.subTest(value=value):
                self.assertIsNone(evaluate_event(self.rule, {**self.event, 'CommandLine': value})['matched'])
        self.assertIsNone(evaluate_event(self.rule, {**self.event, 'NewProcessName': 'conhost.exe', 'CommandLine': None})['matched'])
        for image in [None, '', [], r'\Device\HarddiskVolume1\powershell.exe', r'C:\CON\powershell.exe',
                      r'C:\Temp\..\powershell.exe', r'C:\Temp\powershell.exe:stream']:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'NewProcessName': image})['matched'])

    def test_typed_source_required_fields_no_image_alias_and_immutable_input(self):
        for update in [{'source': 'Microsoft-Windows-Sysmon'}, {'EventID': 1}]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, **update})['status'], 'not_applicable')
        for value in ['4688', 4688.0, True]:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'EventID': value})['matched'])
        for field in ['NewProcessName', 'CommandLine']:
            e = {**self.event, 'Image': 'powershell.exe'}
            del e[field]
            self.assertEqual(evaluate_event(self.rule, e)['missing_fields'], [field])
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_optional_token_subject_and_parent_context_do_not_establish_authorization(self):
        for ctx in [{}, {'TokenElevationType': '%%1936'}, {'SubjectUserSid': 'S-1-5-18', 'ParentProcessName': 'approved.exe'}]:
            self.assertIs(evaluate_event(self.rule, {**self.event, **ctx})['matched'], True)

    def test_fixed_profile_cannot_relax_image_switch_or_condition(self):
        for key, value in [('selection_image', {'NewProcessName|powershell_image': 'AnyProcess'}),
                           ('selection_commandline', {'CommandLine|powershell_encoded_switch': 'AnySwitch'}),
                           ('condition', 'selection_image or selection_commandline')]:
            rule = copy.deepcopy(self.rule)
            rule['detection'][key] = value
            with self.assertRaises(ValueError): validate_supported_rule(rule)
