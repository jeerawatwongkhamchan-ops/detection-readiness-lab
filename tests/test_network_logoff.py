import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class NetworkLogoffTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/network_logoff.yml')
        self.e={'event_id':'A1','source':'Microsoft-Windows-Security-Auditing','EventID':4634,'Channel':'Security','LogonType':'3'}
    def test_typed_values_and_immutability(self):
        old=copy.deepcopy(self.e)
        for value in [3,'3']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'LogonType':value,'IpAddress':'::1'})['matched'],True)
        self.assertEqual(old,self.e)
        for value in [2,'10',0,'4294967295']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'LogonType':value})['matched'],False)
    def test_invalid_missing_false_unknown(self):
        for value in [True,3.0,None,'03',' 3','3 ','-1',-1,2**32,'4294967296']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'LogonType':value})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.e,'Channel':'Other','LogonType':None})['matched'])
        e=dict(self.e);del e['LogonType'];self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['LogonType'])
    def test_fixed_contract_and_source(self):
        for patch in [{'EventID':4625},{'source':'Other'},{'EventID':'4634'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.e,**patch})['matched'],True)
        bad=copy.deepcopy(self.rule);bad['detection']['selection_type']['LogonType|network_logon']='Any'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_and_optional_context(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/network_logoff.yml'],R/'samples/network_logoff/events.jsonl',R/'samples/network_logoff/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertEqual(report['events'][0]['context']['target_logon_id'],'0x100')
        self.assertIsNone(report['events'][0]['context']['process_id'])
        self.assertIn('Ordinary service logoffs',' '.join(report['events'][0]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
