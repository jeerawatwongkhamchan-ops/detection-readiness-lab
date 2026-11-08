import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class AdminMembershipTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/admin_membership.yml')
        self.e={'event_id':'G1','source':'Microsoft-Windows-Security-Auditing','EventID':4627,'Channel':'Security','GroupMembership':'%{S-1-5-32-544}'}
    def test_exact_sid_and_immutable(self):
        old=copy.deepcopy(self.e);self.assertIs(evaluate_event(self.rule,self.e)['matched'],True);self.assertEqual(old,self.e)
        for value in ['%{S-1-5-32-545}','%{S-1-5-32-5440}']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'GroupMembership':value})['matched'],False)
        self.assertIs(evaluate_event(self.rule,{**self.e,'GroupMembership':'\r\n\t%{S-1-1-0} %{S-1-5-32-544}'})['matched'],True)
    def test_invalid_missing_and_false_unknown(self):
        for value in [None,True,'','-','S-1-5-32-544','%{S-1-5-32-544} garbage','%{S-1-5-32-544}\x00']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'GroupMembership':value})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.e,'Channel':'Other','GroupMembership':None})['matched'])
        e=dict(self.e);del e['GroupMembership'];self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['GroupMembership'])
    def test_fixed_contract_and_source(self):
        for patch in [{'EventID':4624},{'EventID':'4627'},{'source':'Other'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.e,**patch})['matched'],True)
        bad=copy.deepcopy(self.rule);bad['detection']['selection_group']['GroupMembership|admin_membership']='Any'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_and_unknown_completeness(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/admin_membership.yml'],R/'samples/admin_membership/events.jsonl',R/'samples/admin_membership/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertIsNone(report['events'][0]['context']['event_total_as_supplied'])
        self.assertIsNone(report['events'][0]['context']['process_id'])
        self.assertIn('not absence from the complete session',' '.join(report['events'][0]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
