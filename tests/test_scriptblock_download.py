import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
class ScriptBlockDownloadTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/scriptblock_download.yml')
        self.e={'event_id':'B1','source':'Microsoft-Windows-PowerShell','EventID':4104,'ScriptBlockText':'System.Net.WebClient DownloadData'}
    def test_literals_case_and_immutable(self):
        old=copy.deepcopy(self.e)
        for text in ['system.NET.webclient DOWNloADdata','# System.Net.WebClient DownloadData']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'ScriptBlockText':text})['matched'],True)
        self.assertEqual(old,self.e)
        for text in ['System.Net.WebClient DownloadString','DownloadData','System.Net.WebClient']:
            self.assertIs(evaluate_event(self.rule,{**self.e,'ScriptBlockText':text})['matched'],False)
    def test_invalid_missing_and_source(self):
        for value in [None,True,'']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'ScriptBlockText':value})['matched'])
        e=dict(self.e);del e['ScriptBlockText'];e['Message']='System.Net.WebClient DownloadData'
        self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['ScriptBlockText'])
        for patch in [{'EventID':4103},{'EventID':'4104'},{'source':'PowerShellCore'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.e,**patch})['matched'],True)
    def test_fixed_contract(self):
        bad=copy.deepcopy(self.rule);bad['detection']['selection_method']['ScriptBlockText|contains']='DownloadString'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_report_matrix_and_fragment_limits(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/scriptblock_download.yml'],R/'samples/scriptblock_download/events.jsonl',R/'samples/scriptblock_download/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertIsNone(report['events'][0]['context']['process_id'])
        self.assertIsNone(report['events'][0]['context']['message_total_as_supplied'])
        self.assertIn('documentation comments',' '.join(report['events'][4]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
