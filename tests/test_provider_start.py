import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule
R=Path(__file__).resolve().parents[1]
MESSAGE='Provider "Registry" is Started. \r\n\r\nDetails: \r\n\tProviderName=Registry\r\n\tNewProviderState=Started\r\n\tSequenceNumber=1\r\n\tHostName=ConsoleHost\r\n\tHostId=sample\r\n\tHostApplication=powershell.exe -enc TEST\r\n'
class ProviderStartTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(R/'rules/provider_start_encoded.yml')
        self.e={'event_id':'P1','source':'PowerShell','EventID':600,'Message':MESSAGE}
    def test_match_immutable_and_nonencoded(self):
        old=copy.deepcopy(self.e);self.assertIs(evaluate_event(self.rule,self.e)['matched'],True);self.assertEqual(old,self.e)
        self.assertIs(evaluate_event(self.rule,{**self.e,'Message':MESSAGE.replace('-enc TEST','-File a.ps1')})['matched'],False)
    def test_reject_ambiguous_and_unsupported(self):
        for m in [MESSAGE+'\tHostApplication=powershell.exe -enc X\n',MESSAGE.replace('ProviderName=Registry','ProviderName=Alias'),MESSAGE.replace('Details:','ข้อมูล:'),MESSAGE.replace('\r\n','\r'),MESSAGE+'\tUnknown=X\n',MESSAGE+'\x00']:
            self.assertIsNone(evaluate_event(self.rule,{**self.e,'Message':m})['matched'])
    def test_missing_source_and_fixed_contract(self):
        e=dict(self.e);del e['Message'];self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['Message'])
        self.assertIsNot(evaluate_event(self.rule,{**self.e,'EventID':800})['matched'],True)
        bad=copy.deepcopy(self.rule);bad['detection']['selection_context']['Message|provider_context']='Any'
        with self.assertRaises(ValueError):validate_supported_rule(bad)
    def test_matrix_and_line_provenance(self):
        from detlab.pack import build_pack
        report=build_pack([R/'rules/provider_start_encoded.yml'],R/'samples/provider_start/events.jsonl',R/'samples/provider_start/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        c=report['events'][0]['context']
        self.assertIsNone(c['process_id'])
        line=c['extracted_provider_context']['host_application_line']
        self.assertEqual(MESSAGE.splitlines()[line-1],'\tHostApplication=powershell.exe -enc TEST')
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
