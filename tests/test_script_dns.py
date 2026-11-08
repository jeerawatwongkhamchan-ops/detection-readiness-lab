import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event,validate_supported_rule
from detlab.inputs import load_rule

ROOT=Path(__file__).resolve().parents[1]


class ScriptDnsTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/powershell_encoded_v2.yml')
        self.rule['logsource']['category']='dns_query_script'
        self.rule['detection']={'selection_image':{'Image|script_host':'PowerShell/WSH/HTA'},
            'selection_query':{'QueryName|dns_name':'ASCII'},'condition':'selection_image and selection_query'}
        self.event={'event_id':'D','source':'Microsoft-Windows-Sysmon','EventID':22,
            'Image':r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe','QueryName':'example.test'}

    def test_exact_hosts_and_local_multilabel_service_query_names(self):
        for host in ['powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe']:
            for name in ['example.test','EXAMPLE.TEST.','localhost','WORKSTATION5','_ldap._tcp.example.test','1.0.0.127.in-addr.arpa']:
                with self.subTest(host=host,name=name):
                    e={**self.event,'Image':'C:/Windows/System32/'+host.upper(),'QueryName':name}
                    self.assertIs(evaluate_event(self.rule,e)['matched'],True)

    def test_queries_are_not_success_connection_or_binary_identity_proof(self):
        for status in [None,0,'0','9501','error']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'QueryStatus':status})['matched'],True)
        for image in ['firefox.exe','notpowershell.exe','powershell.exe.bak','powerſhell.exe']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Image':image})['matched'],False)

    def test_invalid_path_or_query_is_unknown_even_if_other_predicate_false(self):
        for image in [None,'',[],r'\Device\HarddiskVolume1\powershell.exe',r'C:\Temp\..\powershell.exe',
                      r'C:\Temp\powershell.exe:stream',r'C:\Temp\\powershell.exe',r'"C:\Windows\powershell.exe"']:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'Image':image})['matched'])
        for name in [None,'',[],'.','example..test','https://example.test','example.test/path','éxample.test',
                     '-bad.test','bad-.test','example.test..','a'*64+'.test','a\x85.test']:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'QueryName':name})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'Image':'firefox.exe','QueryName':None})['matched'])

    def test_typed_source_missing_fields_and_immutable_input(self):
        for field in ['Image','QueryName']:
            event=dict(self.event)
            del event[field]
            self.assertIn(field,evaluate_event(self.rule,event)['missing_fields'])
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':3})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':'22'})['matched'])
        before=copy.deepcopy(self.event)
        evaluate_event(self.rule,self.event)
        self.assertEqual(before,self.event)

    def test_profile_rejects_relaxing_literal_scope(self):
        for section,value in [('selection_image',{'Image|script_host':'AnyProcess'}),
            ('selection_query',{'QueryName|dns_name':'AnyText'}),('condition','selection_image or selection_query')]:
            r=copy.deepcopy(self.rule)
            r['detection'][section]=value
            with self.assertRaises(ValueError): validate_supported_rule(r)

    def test_reserved_device_components_need_mapping_not_positive_identity(self):
        for component in ['CON','NUL.txt','com1','LPT9.log','COM¹','CON .txt','CONIN$']:
            with self.subTest(component=component):
                image='C:/'+component+'/powershell.exe'
                self.assertIsNone(evaluate_event(self.rule,{**self.event,'Image':image})['matched'])
        self.assertIs(evaluate_event(self.rule,{**self.event,'Image':'C:/COM0/powershell.exe'})['matched'],True)
