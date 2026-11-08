import copy
import unittest
from pathlib import Path
from detlab.detection import evaluate_event,validate_supported_rule
from detlab.inputs import load_rule

ROOT=Path(__file__).resolve().parents[1]


class WfpScriptTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/script_host_dns.yml')
        self.rule['logsource']={'product':'windows','category':'wfp_script_outbound','service':'security'}
        self.rule['detection']={'selection_application':{'Application|wfp_script_host':'PowerShell/WSH/HTA'},
            'selection_direction':{'Direction|wfp_direction':'Outbound'},'condition':'selection_application and selection_direction'}
        self.event={'event_id':'W','source':'Microsoft-Windows-Security-Auditing','EventID':5156,
            'Application':r'\device\harddiskvolume2\windows\system32\powershell.exe','Direction':'%%14593'}

    def test_native_drive_and_bare_hosts_with_exact_outbound_tokens(self):
        for path in [self.event['Application'],r'\Device\HarddiskVolume12\Windows\pwsh.exe',r'C:\Windows\wscript.exe','mshta.exe']:
            for direction in ['%%14593','Outbound','outbound']:
                r=evaluate_event(self.rule,{**self.event,'Application':path,'Direction':direction})
                self.assertIs(r['matched'],True)
        self.assertIn('no drive mapping',evaluate_event(self.rule,self.event)['checks'][0]['reason'])

    def test_other_apps_inbound_and_optional_endpoints_do_not_imply_transfer(self):
        for app in ['System','svchost.exe','notpowershell.exe','powershell.exe.bak']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Application':app})['matched'],False)
        for direction in ['%%14592','Inbound','inbound']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'Direction':direction})['matched'],False)
        self.assertIs(evaluate_event(self.rule,self.event)['matched'],True)
        before=copy.deepcopy(self.event)
        evaluate_event(self.rule,self.event)
        self.assertEqual(before,self.event)

    def test_malformed_namespace_or_direction_keeps_unknown(self):
        for path in [r'\Device\HarddiskVolumeX\powershell.exe',r'\Device\HarddiskVolume2\\powershell.exe',
            r'\Device\HarddiskVolume2\CON\powershell.exe',r'\Device\HarddiskVolume2\Temp\..\powershell.exe',
            r'\Device\HarddiskVolume2\powershell.exe:ADS',r'\??\C:\Windows\powershell.exe']:
            with self.subTest(path=path):
                self.assertIsNone(evaluate_event(self.rule,{**self.event,'Application':path})['matched'])
        for value in [None,True,2,'2','%%99999','Outbound ','ขาออก']:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'Direction':value})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'Application':'svchost.exe','Direction':None})['matched'])

    def test_typed_source_required_fields_and_fixed_profile(self):
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':5158})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':'5156'})['matched'])
        for field in ['Application','Direction']:
            e=dict(self.event)
            del e[field]
            self.assertIn(field,evaluate_event(self.rule,e)['missing_fields'])
        for section,value in [('selection_direction',{'Direction|wfp_direction':'AnyDirection'}),
            ('selection_application',{'Application|wfp_script_host':'AnyApplication'})]:
            r=copy.deepcopy(self.rule)
            r['detection'][section]=value
            with self.assertRaises(ValueError): validate_supported_rule(r)
