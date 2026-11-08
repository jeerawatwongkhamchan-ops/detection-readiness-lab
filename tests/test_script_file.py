import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event, required_fields, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class ScriptFileTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/script_file_create.yml')
        self.event = {'event_id': 'F', 'source': 'Microsoft-Windows-Sysmon', 'EventID': 11,
                      'TargetFilename': r'C:\Users\student\AppData\Local\Temp\task.ps1'}

    def test_supported_extensions_locations_and_optional_creator(self):
        for folder in ['Users/student/AppData/Local/Temp', 'Users/นักศึกษา/Downloads', 'Users/%USERNAME%/Desktop',
                       'Users/student/Desktop', 'Windows/Temp', 'Temp/sub']:
            for extension in ['ps1', 'psm1', 'vbs', 'vbe', 'js', 'jse', 'hta', 'bat', 'cmd']:
                with self.subTest(folder=folder, extension=extension):
                    event = {**self.event, 'TargetFilename': f'D:/{folder}/task.{extension.upper()}'}
                    self.assertIs(evaluate_event(self.rule, event)['matched'], True)
        self.assertEqual(required_fields(self.rule), ['source', 'EventID', 'TargetFilename'])
        self.assertIs(evaluate_event(self.rule, {**self.event, 'Image': None})['matched'], True)

    def test_location_boundaries_extensions_and_unicode_lookalikes(self):
        for path in [r'C:\Users\student\NotAppData\task.ps1', r'C:\Windows\Tempest\task.ps1',
                     r'C:\Program Files\App\task.ps1', r'C:\Temp\task.ps1.txt', r'C:\Temp\task.py',
                     r'C:\Uſers\student\Desktop\task.ps1', r'C:\Temp\task.pſ1',
                     r'C:\Users\student\task.ps1', r'C:\Users\student\Downloads.ps1']:
            with self.subTest(path=path):
                self.assertIs(evaluate_event(self.rule, {**self.event, 'TargetFilename': path})['matched'], False)

    def test_ambiguous_paths_and_missing_fields_are_unknown_deduplicated(self):
        for path in [None, [], '', 'task.ps1', r'\Device\HarddiskVolume2\Temp\task.ps1',
                     r'\\server\share\task.ps1', r'%TEMP%\task.ps1', r'C:Temp\task.ps1',
                     r'C:\Temp\..\task.ps1', r'C:\Temp\\task.ps1', r'C:\Temp\task.ps1:stream',
                     r'C:\Temp\CON.ps1', r'C:\Temp\task.ps1.', r'C:\Temp\task.ps1 ',
                     'C:/Temp/task\x00.ps1', '"C:/Temp/task.ps1"']:
            with self.subTest(path=path):
                r = evaluate_event(self.rule, {**self.event, 'TargetFilename': path})
                self.assertIsNone(r['matched'])
                self.assertEqual(r['invalid_fields'], ['TargetFilename'])
                self.assertEqual(len(r['checks']), 2)
        r = evaluate_event(self.rule, {k: v for k, v in self.event.items() if k != 'TargetFilename'})
        self.assertEqual(r['missing_fields'], ['TargetFilename'])

    def test_typed_source_and_input_immutability(self):
        for source in [{'EventID': 12}, {'source': 'Other'}]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, **source})['status'], 'not_applicable')
        for value in ['11', 11.0, True]:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'EventID': value})['matched'])
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_policy_test_names_are_not_automatically_exempt(self):
        r = evaluate_event(self.rule, {**self.event,
            'TargetFilename': r'C:\Users\student\AppData\Local\Temp\__PSScriptPolicyTest_test.ps1'})
        self.assertIs(r['matched'], True)
        self.assertIn('ACL', r['checks'][0]['reason'])
        self.assertIn('execution', r['checks'][1]['reason'])

    def test_fixed_contract_rejects_relaxing_selectors(self):
        for section, value in [('selection_path', {'TargetFilename|candidate_script_location': 'Anywhere'}),
                               ('selection_extension', {'TargetFilename|script_extension': 'AnyScript'}),
                               ('condition', 'selection_path or selection_extension')]:
            rule = copy.deepcopy(self.rule)
            rule['detection'][section] = value
            with self.assertRaises(ValueError):
                validate_supported_rule(rule)
