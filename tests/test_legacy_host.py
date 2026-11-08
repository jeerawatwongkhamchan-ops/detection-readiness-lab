import unittest
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event
ROOT=Path(__file__).resolve().parents[1]


def message(host='powershell.exe -enc SAMPLE',sequence='1',total='1'):
    return ('Pipeline execution details for command line: inert\r\n\r\nContext Information: \r\n'
        f'\tDetailSequence={sequence}\r\n\tDetailTotal={total}\r\n\tHostName=ConsoleHost\r\n'
        f'\tHostApplication={host}\r\n\tCommandLine=inert\r\n\r\nDetails: \r\nCommandInvocation(Test): inert\r\n')


class LegacyHostTests(unittest.TestCase):
    def test_global_duplicate_metadata_and_prefix_are_unknown(self):
        for suffix in ['\tHostName=Other\n','\tDetailSequence=2\n','Pipeline execution details for command line: second\n',
                       '  hostname =spoof\n']:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'Message':message()+suffix})['matched'])

    def setUp(self):
        self.rule=load_rule(ROOT/'rules/legacy_host_encoded.yml')
        self.event={'event_id':'H','source':'PowerShell','EventID':800,'Message':message()}

    def test_encoded_context_and_fragment_context_do_not_claim_body_reassembly(self):
        for seq,total in [('1','1'),('1','2'),('2','2')]:
            r=evaluate_event(self.rule,{**self.event,'Message':message(sequence=seq,total=total)})
            self.assertIs(r['matched'],True)
            self.assertIn('not pipeline body',r['checks'][1]['reason'])

    def test_script_body_or_other_executable_not_host_encoded(self):
        for host in ['powershell.exe -File example.ps1 -enc SAMPLE','cmd.exe /c inert','powershell.exe -NoProfile']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Message':message(host)})['matched'],False)

    def test_duplicate_spoofed_or_incomplete_context_unknown(self):
        s=message()
        for value in [None,'',[],s.replace('Context Information:','Localized:'),s+'\tHostApplication=powershell.exe -enc OTHER\n',
                      s.replace('\tHostName=ConsoleHost','\tHostName=A\r\n\tHostName=B'),
                      s.replace('Details:','Other:'),message(sequence='3',total='2'),s.replace('inert','bad\x00')]:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'Message':value})['matched'])

    def test_source_and_missing_message_no_field_fallback(self):
        e={k:v for k,v in self.event.items() if k!='Message'};e['HostApplication']='powershell.exe -enc SAMPLE'
        self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['Message'])
        self.assertEqual(evaluate_event(self.rule,{**self.event,'source':'Microsoft-Windows-PowerShell'})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':'800'})['matched'])
