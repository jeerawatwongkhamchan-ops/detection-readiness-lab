import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event, validate_supported_rule
from detlab.inputs import load_rule

ROOT=Path(__file__).resolve().parents[1]


class SensitiveReadTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/audit_log_clear.yml')
        self.rule['logsource']['category']='registry_sensitive_read'
        self.rule['detection']={'selection_type':{'ObjectType|equals':'Key'},
            'selection_path':{'ObjectName|sensitive_registry_tree':'SAM/SECURITY/LSA'},
            'selection_access':{'AccessMask|bitmask_any':'0x1'},
            'condition':'selection_type and selection_path and selection_access'}
        self.event={'event_id':'Q','source':'Microsoft-Windows-Security-Auditing','EventID':4663,
            'ObjectType':'Key','ObjectName':r'\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa','AccessMask':'0x1'}

    def test_sensitive_machine_trees_aliases_descendants_and_masks(self):
        for root in ['HKLM','HKEY_LOCAL_MACHINE',r'\REGISTRY\MACHINE']:
            for tail in ['SAM',r'SAM\Domains\Account','SECURITY',r'SECURITY\Policy\Secrets',
                r'SYSTEM\CurrentControlSet\Control\Lsa',r'SYSTEM\ControlSet002\Control\Lsa\JD']:
                for mask in ['0x1',1,'0x20019']:
                    with self.subTest(root=root,tail=tail,mask=mask):
                        result=evaluate_event(self.rule,{**self.event,'ObjectName':(root+'\\'+tail).lower(),'AccessMask':mask})
                        self.assertIs(result['matched'],True)
                        self.assertEqual(len(result['checks']),3)
                        self.assertEqual(result['reason'],'All conditions matched.')

    def test_known_other_locations_objects_and_unused_query_bit(self):
        for path in [r'HKLM\SAMBackup',r'HKLM\SECURITYBackup',r'HKLM\SYSTEM\ControlSet001\Control\LsaBackup',
            r'HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment',r'HKCU\SECURITY',
            r'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon','HKCR']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'ObjectName':path})['matched'],False)
        self.assertIs(evaluate_event(self.rule,{**self.event,'ObjectType':'File'})['matched'],False)
        for mask in ['0x0','0x2','0x8',0]:
            self.assertIs(evaluate_event(self.rule,{**self.event,'AccessMask':mask})['matched'],False)

    def test_unknown_paths_and_masks_and_missing_fields_block_final_result(self):
        for path in [None,'',[],r'Unknown\SAM',r'HKLM\\SAM',r'HKCU\\SAM',r'\REGISTRY\USER\\SAM',
                     r'HKLM\SAM'+'\\',r'HKLM\SAM'+'\x00']:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'ObjectName':path})['matched'])
        for mask in [None,True,-1,0x100000000,'1','error','0x100000000',1.0]:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'AccessMask':mask})['matched'])
        for field in ['ObjectType','ObjectName','AccessMask']:
            event=dict(self.event)
            del event[field]
            self.assertIn(field,evaluate_event(self.rule,event)['missing_fields'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'ObjectType':'File','AccessMask':None})['matched'])

    def test_source_contract_optional_context_and_input_unchanged(self):
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':4656})['status'],'not_applicable')
        self.assertEqual(evaluate_event(self.rule,{**self.event,'source':'Microsoft-Windows-Sysmon'})['status'],'not_applicable')
        for eid in ['4663',4663.0,True]:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':eid})['matched'])
        before=copy.deepcopy(self.event)
        self.assertIs(evaluate_event(self.rule,self.event)['matched'],True)
        self.assertEqual(self.event,before)

    def test_fixed_profile_rejects_mask_type_tree_and_logic_changes(self):
        for section,value in [('selection_type',{'ObjectType|equals':'File'}),
            ('selection_path',{'ObjectName|sensitive_registry_tree':'AllRegistry'}),
            ('selection_access',{'AccessMask|bitmask_any':'0x2'}),
            ('condition','selection_type or selection_path or selection_access')]:
            rule=copy.deepcopy(self.rule)
            rule['detection'][section]=value
            with self.assertRaises(ValueError):
                validate_supported_rule(rule)
