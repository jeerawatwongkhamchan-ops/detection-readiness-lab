import copy
import unittest
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event, validate_supported_rule

ROOT=Path(__file__).resolve().parents[1]


class ScriptPipeTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/script_host_pipe.yml')
        self.event={'event_id':'I','source':'Microsoft-Windows-Sysmon','EventID':18,
                    'Image':'powershell.exe','PipeName':r'\example.pipe','EventType':'ConnectPipe'}

    def test_hosts_and_complete_local_names(self):
        for host in ['powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe']:
            for pipe in [r'\example.pipe',r'\nested\example-1',r'\{example}',r'\CON']:
                self.assertIs(evaluate_event(self.rule,{**self.event,'Image':host,'PipeName':pipe})['matched'],True)

    def test_other_host_and_known_other_action_are_negative(self):
        for host in ['wmiprvse.exe','notpowershell.exe','powershell.exe.bak','powerſhell.exe']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Image':host})['matched'],False)
        self.assertIs(evaluate_event(self.rule,{**self.event,'EventType':'CreatePipe'})['matched'],False)

    def test_anonymous_aliases_and_unsupported_names_stay_unknown(self):
        for pipe in [None,[],1,'','<Anonymous Pipe>','&lt;Anonymous Pipe&gt;','example',r'\\.\pipe\example',
                     r'\\server\pipe\example',r'\..\example',r'\a\\b','\\a\x00',r'\unicodeé','\\example ']:
            with self.subTest(pipe=pipe):
                self.assertIsNone(evaluate_event(self.rule,{**self.event,'PipeName':pipe})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'Image':'wmiprvse.exe','PipeName':None})['matched'])

    def test_fields_source_and_evidence_immutable(self):
        for field in ['Image','PipeName','EventType']:
            event=dict(self.event)
            del event[field]
            self.assertEqual(evaluate_event(self.rule,event)['missing_fields'],[field])
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':17})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':'18'})['matched'])
        before=copy.deepcopy(self.event)
        evaluate_event(self.rule,self.event)
        self.assertEqual(before,self.event)

    def test_fixed_contract(self):
        for section,value in [('selection_image',{'Image|script_host':'Any'}),
                              ('selection_pipe',{'PipeName|named_pipe':'Any'}),('condition','selection_image or selection_pipe')]:
            rule=copy.deepcopy(self.rule)
            rule['detection'][section]=value
            with self.assertRaises(ValueError): validate_supported_rule(rule)
