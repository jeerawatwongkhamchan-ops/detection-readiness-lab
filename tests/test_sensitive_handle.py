import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, comparison_policy, validate_supported_rule
from detlab.inputs import load_rule

ROOT=Path(__file__).resolve().parents[1]


class SensitiveHandleTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/sensitive_registry_read.yml')
        self.rule['logsource']['category']='registry_sensitive_handle'
        self.event={'event_id':'H','source':'Microsoft-Windows-Security-Auditing','EventID':4656,
            'ObjectType':'Key','ObjectName':r'\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa','AccessMask':'0x1'}

    def test_request_source_and_three_predicates_without_grant_or_use_inference(self):
        for keywords in [None,'0x8010000000000000','0x8020000000000000']:
            result=evaluate_event(self.rule,{**self.event,'Keywords':keywords})
            self.assertIs(result['matched'],True)
            self.assertEqual(len(result['checks']),3)
            self.assertIn('requested',result['checks'][2]['reason'])
            self.assertIn('not inferred',result['checks'][2]['reason'])
        self.assertIn('requested',comparison_policy(self.rule))
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':4663})['status'],'not_applicable')

    def test_existing_tree_aliases_masks_and_outside_scope(self):
        for target in [r'HKLM\SAM',r'HKEY_LOCAL_MACHINE\SECURITY\Policy',r'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\JD']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'ObjectName':target,'AccessMask':'0x20019'})['matched'],True)
        for changes in [{'ObjectType':'File'},{'AccessMask':'0x2'},{'ObjectName':r'HKLM\SAMBackup'},
                        {'ObjectType':'File','ObjectName':r'C:\Windows\example.cdf-ms','AccessMask':'0x120089'}]:
            self.assertIs(evaluate_event(self.rule,{**self.event,**changes})['matched'],False)

    def test_missing_invalid_required_fields_and_typed_source_stay_unknown(self):
        for field in ['ObjectType','ObjectName','AccessMask']:
            event=dict(self.event)
            del event[field]
            self.assertIn(field,evaluate_event(self.rule,event)['missing_fields'])
        for changes in [{'EventID':'4656'},{'AccessMask':True},{'ObjectName':r'HKCU\\SAM'},
                        {'ObjectType':'File','AccessMask':None}]:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,**changes})['matched'])
        before=copy.deepcopy(self.event)
        self.assertIs(evaluate_event(self.rule,self.event)['matched'],True)
        self.assertEqual(before,self.event)

    def test_fixed_profile_and_old_used_right_profile_remain_separate(self):
        changed=copy.deepcopy(self.rule)
        changed['detection']['selection_access']={'AccessMask|bitmask_any':'0x2'}
        with self.assertRaises(ValueError):
            validate_supported_rule(changed)
        old=load_rule(ROOT/'rules/sensitive_registry_read.yml')
        self.assertEqual(evaluate_event(old,self.event)['status'],'not_applicable')
        result=evaluate_event(old,{**self.event,'EventID':4663})
        self.assertIs(result['matched'],True)
        self.assertIn('used',comparison_policy(old))
