import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class PipeCreateTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/script_pipe_create.yml')
        self.e={'event_id':'N1','source':'Microsoft-Windows-Sysmon','EventID':17,'Image':'powershell.exe','PipeName':r'\PSHost.sample','EventType':'CreatePipe'}
    def test_positive_negative_and_immutable(self):
        old=copy.deepcopy(self.e);self.assertIs(evaluate_event(self.rule,self.e)['matched'],True);self.assertEqual(old,self.e)
        for patch in [{'Image':'notpowershell.exe'},{'EventType':'ConnectPipe'}]:
            self.assertIs(evaluate_event(self.rule,{**self.e,**patch})['matched'],False)
    def test_anonymous_missing_and_false_unknown(self):
        for name in ['&lt;Anonymous Pipe&gt;','<Anonymous Pipe>',None,r'\..\bad']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'PipeName':name})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.e,'Image':'svchost.exe','PipeName':None})['matched'])
        e=dict(self.e);del e['PipeName'];self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['PipeName'])
    def test_source_and_fixed_contract(self):
        self.assertIsNot(evaluate_event(self.rule,{**self.e,'EventID':18})['matched'],True)
        bad=copy.deepcopy(self.rule);bad['detection']['selection_action']['EventType|equals']='ConnectPipe'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_and_raw_placeholder(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/script_pipe_create.yml'],R/'samples/pipe_create/events.jsonl',R/'samples/pipe_create/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertEqual(report['events'][8]['context']['pipe_name_as_supplied'],'&lt;Anonymous Pipe&gt;')
        self.assertIn('Creation is not a client connection',' '.join(report['events'][0]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
