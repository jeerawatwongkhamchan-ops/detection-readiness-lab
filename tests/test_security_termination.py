import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class SecurityTerminationTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/security_script_termination.yml')
        self.e={'event_id':'X1','source':'Microsoft-Windows-Security-Auditing','EventID':4689,'Channel':'Security','ProcessName':'wscript.exe'}
    def test_hosts_and_immutable(self):
        old=copy.deepcopy(self.e)
        for name in ['powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'ProcessName':name})['matched'],True)
        self.assertEqual(old,self.e)
        for name in ['whoami.exe','notwscript.exe','wscript.exe.bak']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'ProcessName':name})['matched'],False)
    def test_unknown_and_source(self):
        for value in [None,True,'',r'C:\CON\wscript.exe']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'ProcessName':value})['matched'])
        e=dict(self.e);del e['ProcessName'];e['Image']='wscript.exe'
        self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['ProcessName'])
        self.assertIsNone(evaluate_event(self.rule,{**self.e,'Channel':'Other','ProcessName':None})['matched'])
        for patch in [{'EventID':5},{'EventID':'4689'},{'source':'Other'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.e,**patch})['matched'],True)
    def test_fixed_contract(self):
        bad=copy.deepcopy(self.rule);bad['detection']['selection_channel']['Channel|equals']='Other'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_raw_status_no_provider_pid(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/security_script_termination.yml'],R/'samples/security_termination/events.jsonl',R/'samples/security_termination/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertIsNone(report['events'][0]['context']['process_id'])
        self.assertEqual(report['events'][0]['context']['exit_status_as_supplied'],'0x0')
        self.assertIn('application-specific',' '.join(report['events'][0]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
