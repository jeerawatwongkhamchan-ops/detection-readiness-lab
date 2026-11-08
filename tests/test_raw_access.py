import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event, required_fields, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]


class RawAccessTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/raw_disk_executable.yml')
        self.event = {'event_id': 'R', 'source': 'Microsoft-Windows-Sysmon', 'EventID': 9,
                      'Image': r'C:\Lab\reader.exe', 'Device': r'\Device\HarddiskVolume1'}

    def test_recorded_exe_and_exact_native_volume_or_disk_roots(self):
        for image in ['reader.exe', 'System.exe', r'D:\Tools\READER.EXE', r'C:\Users\นักศึกษา\reader.exe']:
            for device in [r'\Device\HarddiskVolume1', r'\DEVICE\HARDDISKVOLUME12', r'\Device\Harddisk0\DR0']:
                self.assertIs(evaluate_event(self.rule, {**self.event, 'Image': image, 'Device': device})['matched'], True)
        self.assertEqual(required_fields(self.rule), ['source', 'EventID', 'Image', 'Device'])

    def test_system_pseudoimage_other_suffix_and_known_cdrom_outside_scope(self):
        for image in ['System', 'SYSTEM', 'reader.dll', 'reader.exe.bak', 'reader.exе']:
            self.assertIs(evaluate_event(self.rule, {**self.event, 'Image': image})['matched'], False)
        self.assertIs(evaluate_event(self.rule, {**self.event, 'Device': r'\Device\CdRom0'})['matched'], False)

    def test_unsupported_or_malformed_paths_remain_unknown(self):
        for device in [None, [], 1, '', r'\\.\PhysicalDrive0', r'C:', '\\Device\\HarddiskVolume1\\',
                       r'\Device\HarddiskVolume1\file.txt', r'\Device\HarddiskVolume1extra',
                       r'\Device\HarddiskVolume١', r'\Device\NamedPipe\disk', ' \\Device\\HarddiskVolume1']:
            with self.subTest(device=device):
                r = evaluate_event(self.rule, {**self.event, 'Device': device})
                self.assertIsNone(r['matched'])
                self.assertEqual(r['invalid_fields'], ['Device'])
        for image in [None, [], '', r'\Device\HarddiskVolume1\reader.exe', r'C:\Temp\..\reader.exe',
                      r'C:\CON\reader.exe', r'C:\Temp\reader.exe:stream']:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'Image': image})['matched'])
        self.assertIsNone(evaluate_event(self.rule, {**self.event, 'Image': 'System', 'Device': None})['matched'])

    def test_no_approval_signer_or_disk_content_inference(self):
        r = evaluate_event(self.rule, {**self.event, 'User': 'NT AUTHORITY\\SYSTEM', 'Signed': True})
        self.assertIs(r['matched'], True)
        self.assertIn('authenticity', r['checks'][0]['reason'])
        self.assertIn('recovered content', r['checks'][1]['reason'])

    def test_source_types_missing_fields_and_immutable_evidence(self):
        for updates in [{'EventID': 10}, {'source': 'Other'}]:
            self.assertEqual(evaluate_event(self.rule, {**self.event, **updates})['status'], 'not_applicable')
        for value in ['9', 9.0, True]:
            self.assertIsNone(evaluate_event(self.rule, {**self.event, 'EventID': value})['matched'])
        for field in ['Image', 'Device']:
            e = dict(self.event)
            del e[field]
            self.assertEqual(evaluate_event(self.rule, e)['missing_fields'], [field])
        before = copy.deepcopy(self.event)
        evaluate_event(self.rule, self.event)
        self.assertEqual(before, self.event)

    def test_fixed_rule_rejects_relaxed_image_device_or_condition(self):
        for key, value in [('selection_image', {'Image|recorded_executable': 'AnyImage'}),
                           ('selection_device', {'Device|raw_disk_device': 'AnyDevice'}),
                           ('condition', 'selection_image or selection_device')]:
            rule = copy.deepcopy(self.rule)
            rule['detection'][key] = value
            with self.assertRaises(ValueError): validate_supported_rule(rule)
