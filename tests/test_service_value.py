import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_rule

ROOT = Path(__file__).resolve().parents[1]
BASE = r'\SYSTEM\CurrentControlSet\Services\Example'


class ServiceValueTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT / 'rules/lsass_access.yml')
        self.rule['logsource']['category'] = 'registry_service_value'
        self.rule['detection'] = {'selection_path': {'TargetObject|service_binary_value':'ImagePath/ServiceDll'},
            'selection_action': {'EventType|equals':'SetValue'}, 'condition':'selection_path and selection_action'}
        self.event = {'event_id':'V', 'source':'Microsoft-Windows-Sysmon', 'EventID':13,
            'EventType':'SetValue', 'TargetObject':'HKLM'+BASE+r'\ImagePath'}

    def test_both_canonical_targets_aliases_and_case(self):
        for root in ['HKLM', 'HKEY_LOCAL_MACHINE', r'\REGISTRY\MACHINE']:
            for tail in [r'\ImagePath', r'\Parameters\ServiceDll']:
                with self.subTest(root=root, tail=tail):
                    result = evaluate_event(self.rule, {**self.event, 'TargetObject':(root+BASE+tail).lower()})
                    self.assertIs(result['matched'], True)
                    self.assertIn('flattened', result['checks'][0]['reason'])
                    self.assertIn('boundary', result['checks'][0]['reason'])

    def test_other_values_and_layouts_do_not_match(self):
        paths = ['HKLM'+BASE+r'\Start', 'HKLM'+BASE+r'\ImagePathBackup', 'HKLM'+BASE+r'\ServiceDll',
            'HKLM'+BASE+r'\Parameters\ImagePath', 'HKLM'+BASE+r'\Nested\ImagePath',
            'HKLM'+BASE+r'\ParametersBackup\ServiceDll', 'HKLM'+BASE+r'\Parameters\ServiceDllBackup',
            'HKCU'+BASE+r'\ImagePath', r'HKLM\SYSTEM\CurrentControlSet\ServicesBackup\Example\ImagePath',
            r'HKLM\Software\Vendor\ImagePath', 'HKCR']
        for path in paths:
            with self.subTest(path=path):
                self.assertIs(evaluate_event(self.rule, {**self.event,'TargetObject':path})['matched'], False)
        self.assertIs(evaluate_event(self.rule, {**self.event,'EventType':'DeleteValue'})['matched'], False)

    def test_unknown_missing_paths_sources_and_action(self):
        for path in [None, '', 13, [], 'Unknown'+BASE+r'\ImagePath', 'HKLM'+BASE,
            r'HKLM\SYSTEM\ControlSet001\Services\Example\ImagePath',
            r'HKLM\\SYSTEM\CurrentControlSet\Services\Example\ImagePath', 'HKLM'+BASE+r'\ImagePath'+'\\',
            'HKLM'+BASE+r'\ImagePath'+'\x00']:
            with self.subTest(path=path):
                self.assertIsNone(evaluate_event(self.rule, {**self.event,'TargetObject':path})['matched'])
        for field in ['TargetObject', 'EventType']:
            event=dict(self.event)
            del event[field]
            self.assertIn(field, evaluate_event(self.rule,event)['missing_fields'])
        for eid in ['13', 13.0, True]:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':eid})['matched'])
        for eid in [12, 14]:
            self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':eid})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventType':None})['matched'])

    def test_payload_actor_and_prior_value_are_not_inferred(self):
        original=copy.deepcopy(self.event)
        for details in [None, '', '(Empty)', 'C:\\Approved\\agent.exe', 'untrusted <script>text</script>', 13]:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Details':details})['matched'],True)
        self.assertIs(evaluate_event(self.rule,self.event)['matched'],True)
        self.assertEqual(original,self.event)

    def test_fixed_profile_cannot_be_relaxed(self):
        for section,value in [('selection_path',{'TargetObject|service_binary_value':'AllValues'}),
            ('selection_action',{'EventType|equals':'DeleteValue'}),('condition','selection_path or selection_action')]:
            rule=copy.deepcopy(self.rule)
            rule['detection'][section]=value
            with self.assertRaises(ValueError):
                validate_supported_rule(rule)
