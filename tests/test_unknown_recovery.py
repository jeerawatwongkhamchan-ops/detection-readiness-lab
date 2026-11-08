import unittest,copy
from pathlib import Path
from detlab.detection import evaluate_event
from detlab.inputs import load_rule
from detlab.module_logging import module_check
from detlab.legacy_host import host_context
from tests.test_legacy_host import message
R=Path(__file__).resolve().parents[1]
class UnknownRecoveryTests(unittest.TestCase):
    def test_non_target_pipeline_complete_renderings(self):
        payload='CommandInvocation(Format-Table): "Format-Table"\r\nCommandInvocation(Out-String): "Out-String"\r\nParameterBinding(Format-Table): name="InputObject"; value="a\n\rb"\r\n'
        self.assertIs(module_check(payload,'module_command','New-Object')[0],False)
        self.assertIs(module_check(payload,'module_typename','System.Net.WebClient')[0],False)
        self.assertIsNone(module_check(payload+'truncated','module_command','New-Object')[0])
        self.assertIsNone(module_check(payload+'CommandInvocation(New-Object): "New-Object"\n','module_command','New-Object')[0])
    def test_bare_cr_only_after_details(self):
        m=message()+'\nvalue="a\r..b"'
        self.assertEqual(host_context(m)['HostApplication'],'powershell.exe -enc SAMPLE')
        with self.assertRaises(ValueError):host_context(message().replace('HostApplication=', 'HostApplication=\r'))
    def test_explicit_file_object_is_not_a_registry_path(self):
        rule=load_rule(R/'rules/sensitive_registry_handle.yml')
        e={'event_id':'file','source':'Microsoft-Windows-Security-Auditing','EventID':4656,'ObjectType':'File','ObjectName':r'C:\Windows\file.txt','AccessMask':'0x1'}
        old=copy.deepcopy(e);self.assertIs(evaluate_event(rule,e)['matched'],False);self.assertEqual(old,e)
        self.assertIsNone(evaluate_event(rule,{**e,'ObjectType':'Key'})['matched'])
        self.assertIsNone(evaluate_event(rule,{**e,'ObjectName':'unmapped'})['matched'])
