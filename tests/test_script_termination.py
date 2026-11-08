import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class ScriptTerminationTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/script_termination.yml')
        self.e={'event_id':'T1','source':'Microsoft-Windows-Sysmon','EventID':5,'Image':'wscript.exe'}
    def test_exact_hosts_and_immutability(self):
        old=copy.deepcopy(self.e)
        for image in ['powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'Image':image})['matched'],True)
        self.assertEqual(self.e,old)
        for image in ['whoami.exe','notwscript.exe','wscript.exe.bak']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'Image':image})['matched'],False)
    def test_missing_invalid_source(self):
        for image in [None,True,'',r'C:\CON\wscript.exe']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'Image':image})['matched'])
        e=dict(self.e);del e['Image'];self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['Image'])
        for patch in [{'EventID':1},{'EventID':4689},{'EventID':'5'},{'source':'Other'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.e,**patch})['matched'],True)
    def test_fixed_contract(self):
        bad=copy.deepcopy(self.rule);bad['detection']['selection_image']['Image|script_host']='Any'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_and_optional_context(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/script_termination.yml'],R/'samples/script_termination/events.jsonl',R/'samples/script_termination/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertIsNone(report['events'][0]['context']['process_id'])
        self.assertIn('Ordinary script completion',' '.join(report['events'][0]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
