import copy
import unittest
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,required_fields,validate_supported_rule
ROOT=Path(__file__).resolve().parents[1]


class HandleDuplicateTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/cross_process_handle.yml')
        self.event={'event_id':'D','source':'Microsoft-Windows-Security-Auditing','EventID':4690,
            'Channel':'Security','SourceProcessId':'0x10','TargetProcessId':'0x20'}

    def test_different_pid_and_numeric_equivalence(self):
        self.assertIs(evaluate_event(self.rule,self.event)['matched'],True)
        for target in [16,'0X10','0x00000010']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'TargetProcessId':target})['matched'],False)
        self.assertEqual(required_fields(self.rule),['source','EventID','Channel','SourceProcessId','TargetProcessId'])

    def test_invalid_pid_types_and_bounds(self):
        for field in ['SourceProcessId','TargetProcessId']:
            for value in [None,True,False,1.0,-1,2**32,'16',' 0x10','0x10 ','0x100000000','0x','x',[]]:
                with self.subTest(field=field,value=value):
                    result=evaluate_event(self.rule,{**self.event,field:value})
                    self.assertIsNone(result['matched'])
                    self.assertEqual(result['invalid_fields'],[field])
        for value in [0,2**32-1,'0x0','0xffffffff']:
            self.assertEqual(evaluate_event(self.rule,{**self.event,'TargetProcessId':value})['status'],'evaluated')

    def test_missing_dependency_identified_once_without_blaming_valid_source(self):
        for field in ['SourceProcessId','TargetProcessId','Channel']:
            e=dict(self.event);del e[field]
            result=evaluate_event(self.rule,e)
            self.assertEqual(result['missing_fields'],[field])
            self.assertEqual(result['invalid_fields'],[])
        e={k:v for k,v in self.event.items() if k not in {'SourceProcessId','TargetProcessId'}}
        self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['SourceProcessId','TargetProcessId'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'Channel':'Other','TargetProcessId':None})['matched'])

    def test_no_identity_inference_source_types_and_immutable_evidence(self):
        e={**self.event,'TargetProcessId':'0x4','ExecutionProcessID':4}
        before=copy.deepcopy(e);result=evaluate_event(self.rule,e)
        self.assertIs(result['matched'],True)
        self.assertIn('no process identity',result['checks'][1]['reason'])
        self.assertEqual(e,before)
        self.assertEqual(evaluate_event(self.rule,{**e,'EventID':4658})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**e,'EventID':'4690'})['matched'])

    def test_fixed_contract(self):
        for key,value in [('selection_source',{'SourceProcessId|pid_different':'OtherField'}),
                          ('selection_target',{'TargetProcessId|pid_valid':'Any'}),('condition','selection_source')]:
            rule=copy.deepcopy(self.rule);rule['detection'][key]=value
            with self.assertRaises(ValueError):validate_supported_rule(rule)
