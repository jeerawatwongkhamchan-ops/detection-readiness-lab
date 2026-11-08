import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event,validate_supported_rule
from detlab.inputs import load_rule

ROOT=Path(__file__).resolve().parents[1]


class WfpBindTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/wfp_script_outbound.yml')
        self.rule['logsource']['category']='wfp_script_bind'
        self.rule['detection']={'selection_application':{'Application|wfp_script_host':'PowerShell/WSH/HTA'},
            'selection_address':{'SourceAddress|wildcard_bind':'Unspecified'},'condition':'selection_application and selection_address'}
        self.event={'event_id':'L','source':'Microsoft-Windows-Security-Auditing','EventID':5158,
            'Application':r'\device\harddiskvolume2\windows\system32\powershell.exe','SourceAddress':'0.0.0.0'}

    def test_wildcard_ipv4_ipv6_expanded_and_native_host(self):
        for address in ['0.0.0.0','::','0:0:0:0:0:0:0:0']:
            for app in [self.event['Application'],'pwsh.exe',r'C:\Windows\wscript.exe']:
                r=evaluate_event(self.rule,{**self.event,'Application':app,'SourceAddress':address})
                self.assertIs(r['matched'],True)
                self.assertIn('not proof of listening',r['checks'][1]['reason'])

    def test_concrete_loopback_and_other_apps_do_not_match(self):
        for address in ['127.0.0.1','::1','192.0.2.10','2001:db8::1','::ffff:0.0.0.0']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'SourceAddress':address})['matched'],False)
        for app in ['System','svchost.exe','notpowershell.exe','powershell.exe.bak']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Application':app})['matched'],False)

    def test_invalid_ambiguous_or_scoped_addresses_stay_unknown(self):
        for address in [None,[],0,'','0','00.0.0.0','0.0.0.0 ','[::]','::%1','localhost','http://0.0.0.0','0.0.0.0/0']:
            with self.subTest(address=address):
                self.assertIsNone(evaluate_event(self.rule,{**self.event,'SourceAddress':address})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'Application':'svchost.exe','SourceAddress':None})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'Application':r'\device\harddiskvolume2\CON\powershell.exe'})['matched'])

    def test_optional_port_protocol_source_types_and_immutable_evidence(self):
        for context in [{},{'SourcePort':'0','Protocol':'17'},{'SourcePort':None,'Protocol':'error'}]:
            self.assertIs(evaluate_event(self.rule,{**self.event,**context})['matched'],True)
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':5156})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':'5158'})['matched'])
        before=copy.deepcopy(self.event)
        evaluate_event(self.rule,self.event)
        self.assertEqual(before,self.event)
        for field in ['Application','SourceAddress']:
            e=dict(self.event)
            del e[field]
            self.assertIn(field,evaluate_event(self.rule,e)['missing_fields'])

    def test_fixed_rule_cannot_relax_address_or_host_scope(self):
        for section,value in [('selection_address',{'SourceAddress|wildcard_bind':'AnyAddress'}),
            ('selection_application',{'Application|wfp_script_host':'AnyApplication'}),('condition','selection_application or selection_address')]:
            r=copy.deepcopy(self.rule)
            r['detection'][section]=value
            with self.assertRaises(ValueError): validate_supported_rule(r)
