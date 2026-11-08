import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class TokenPermissionTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/token_permissions.yml')
        self.e={'event_id':'D1','source':'Microsoft-Windows-Security-Auditing','EventID':4670,'Channel':'Security','ObjectType':'Token'}
    def test_positive_immutable_and_negative(self):
        old=copy.deepcopy(self.e);self.assertIs(evaluate_event(self.rule,self.e)['matched'],True);self.assertEqual(old,self.e)
        for kind in ['File','Key']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'ObjectType':kind})['matched'],False)
    def test_invalid_missing_and_source(self):
        for value in [None,True,'']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'ObjectType':value})['matched'])
        e=dict(self.e);del e['ObjectType'];self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['ObjectType'])
        for patch in [{'EventID':4703},{'EventID':'4670'},{'source':'Other'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.e,**patch})['matched'],True)
    def test_fixed_contract(self):
        bad=copy.deepcopy(self.rule);bad['detection']['selection_object']['ObjectType|equals']='File'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_raw_descriptors(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/token_permissions.yml'],R/'samples/token_permissions/events.jsonl',R/'samples/token_permissions/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertEqual(report['events'][0]['context']['old_sd_as_supplied'],'D:(A;;GA;;;SY)')
        self.assertIsNone(report['events'][0]['context']['process_id'])
        self.assertIn('not decoded',' '.join(report['events'][0]['investigation_steps']))
