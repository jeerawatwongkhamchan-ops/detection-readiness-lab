import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class SpecialLogonTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/special_logon.yml')
        self.e={'event_id':'L1','source':'Microsoft-Windows-Security-Auditing','EventID':4672,'Channel':'Security','PrivilegeList':'SeDebugPrivilege'}
    def test_sensitive_names_and_system_not_exempt(self):
        for name in ['SeDebugPrivilege','SeSecurityPrivilege','SeAuditPrivilege','SeEnableDelegationPrivilege']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'PrivilegeList':name,'SubjectUserSid':'S-1-5-18'})['matched'],True)
    def test_negative_and_unknown(self):
        for name in ['-','SeChangeNotifyPrivilege']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'PrivilegeList':name})['matched'],False)
        for value in [None,True,'','SeDebugPrivilege garbage','SeDebugPrivilege\x00']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'PrivilegeList':value})['matched'])
        e=dict(self.e);del e['PrivilegeList'];e['EnabledPrivilegeList']='SeDebugPrivilege'
        self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['PrivilegeList'])
    def test_source_fixed_contract_and_immutability(self):
        original=copy.deepcopy(self.e);evaluate_event(self.rule,self.e);self.assertEqual(self.e,original)
        for patch in [{'EventID':4703},{'source':'Other'},{'EventID':'4672'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.e,**patch})['matched'],True)
        bad=copy.deepcopy(self.rule);bad['detection']['selection_channel']['Channel|equals']='Other'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_and_no_provider_pid_inference(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/special_logon.yml'],R/'samples/special_logon/events.jsonl',R/'samples/special_logon/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertIsNone(report['events'][0]['context']['process_id'])
        self.assertIn('Routine SYSTEM',' '.join(report['events'][3]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
