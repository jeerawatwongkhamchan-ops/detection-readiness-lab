import copy
import unittest
from pathlib import Path

from detlab.detection import evaluate_event,validate_supported_rule
from detlab.inputs import load_rule

ROOT=Path(__file__).resolve().parents[1]
PAYLOAD='CommandInvocation(New-Object): "New-Object"\nParameterBinding(New-Object): name="TypeName"; value="System.Net.WebClient"\n'


class ModuleWebclientTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/powershell_encoded_v2.yml')
        self.rule['logsource']={'product':'windows','category':'powershell_module_webclient','service':'powershell'}
        self.rule['detection']={'selection_command':{'Payload|module_command':'New-Object'},
            'selection_type':{'Payload|module_typename':'System.Net.WebClient'},'condition':'selection_command and selection_type'}
        self.event={'event_id':'M','source':'Microsoft-Windows-PowerShell','EventID':4103,'Payload':PAYLOAD}

    def test_exact_command_and_type_are_case_insensitive_without_code_execution(self):
        for payload in [PAYLOAD,PAYLOAD.lower(),PAYLOAD.replace('\n','\r\n')]:
            result=evaluate_event(self.rule,{**self.event,'Payload':payload})
            self.assertIs(result['matched'],True)
            self.assertEqual([c['result'] for c in result['checks']],[True,True])
        before=copy.deepcopy(self.event)
        evaluate_event(self.rule,self.event)
        self.assertEqual(self.event,before)

    def test_other_commands_types_and_marker_substrings_do_not_match(self):
        for payload in [PAYLOAD.replace('System.Net.WebClient','System.Net.Http.HttpClient'),
            PAYLOAD.replace('System.Net.WebClient','System.Net.WebClientBackup'),
            'CommandInvocation(Write-Output): "Write-Output"\nParameterBinding(Write-Output): name="InputObject"; value="System.Net.WebClient"\n',
            'CommandInvocation(New-ObjectBackup): "New-ObjectBackup"\n']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Payload':payload})['matched'],False)

    def test_missing_malformed_cross_command_and_multi_invocation_are_unknown(self):
        for payload in [None,'',[], 'New-Object System.Net.WebClient',
            PAYLOAD+PAYLOAD, PAYLOAD.splitlines()[0],
            PAYLOAD.replace('ParameterBinding(New-Object)','ParameterBinding(Write-Output)'),
            PAYLOAD.replace('"New-Object"','"Write-Output"',1),
            PAYLOAD+PAYLOAD.splitlines()[1]+'\n']:
            with self.subTest(payload=payload):
                self.assertIsNone(evaluate_event(self.rule,{**self.event,'Payload':payload})['matched'])
        event=dict(self.event)
        del event['Payload']
        self.assertEqual(evaluate_event(self.rule,event)['missing_fields'],['Payload'])
        self.assertEqual(evaluate_event(self.rule,{**self.event,'Payload':None})['invalid_fields'],['Payload'])

    def test_strict_provider_event_type_and_optional_context(self):
        self.assertEqual(evaluate_event(self.rule,{**self.event,'source':'PowerShell'})['status'],'not_applicable')
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':4104})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':'4103'})['matched'])
        self.assertIs(evaluate_event(self.rule,self.event)['matched'],True)

    def test_fixed_profile_cannot_be_relaxed(self):
        for section,value in [('selection_command',{'Payload|module_command':'Invoke-Expression'}),
            ('selection_type',{'Payload|module_typename':'WebClient'}),('condition','selection_command or selection_type')]:
            rule=copy.deepcopy(self.rule)
            rule['detection'][section]=value
            with self.assertRaises(ValueError): validate_supported_rule(rule)

    def test_binding_markers_in_multiline_argument_cannot_become_type_evidence(self):
        injected=('CommandInvocation(New-Object): "New-Object"\n'
            'ParameterBinding(New-Object): name="ArgumentList"; value="example\n'
            'ParameterBinding(New-Object): name="TypeName"; value="System.Net.WebClient"\n'
            'end"\n')
        for payload in [injected,PAYLOAD+'\x00']:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'Payload':payload})['matched'])

    def test_unsupported_separators_and_unicode_type_lookalikes_do_not_match(self):
        for payload in [PAYLOAD.replace('\n','\x85'),PAYLOAD+'\x7f',PAYLOAD.replace('\n','\u2028'),PAYLOAD.replace('\n','\u2029')]:
            with self.subTest(payload=payload):
                self.assertIsNone(evaluate_event(self.rule,{**self.event,'Payload':payload})['matched'])
        lookalike=PAYLOAD.replace('System.Net.WebClient','ſystem.Net.WebClient')
        self.assertIs(evaluate_event(self.rule,{**self.event,'Payload':lookalike})['matched'],False)
