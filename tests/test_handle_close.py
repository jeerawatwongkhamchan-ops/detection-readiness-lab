import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event,validate_supported_rule,required_fields
ROOT=Path(__file__).resolve().parents[1]


class HandleCloseTests(unittest.TestCase):
    def setUp(self):
        self.rule=load_rule(ROOT/'rules/script_handle_close.yml')
        self.event={'event_id':'C','source':'Microsoft-Windows-Security-Auditing','EventID':4658,
                    'Channel':'Security','ProcessName':'powershell.exe','HandleId':'0x100'}

    def test_script_hosts_nonzero_uint64_handles(self):
        for image in ['powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe']:
            for handle in [1,2**64-1,'0X100','0xffffffffffffffff']:
                self.assertIs(evaluate_event(self.rule,{**self.event,'ProcessName':image,'HandleId':handle})['matched'],True)
        self.assertEqual(required_fields(self.rule),['source','EventID','Channel','ProcessName','HandleId'])

    def test_known_outside_scope(self):
        for image in ['svchost.exe','notpowershell.exe','powershell.exe.bak']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'ProcessName':image})['matched'],False)
        for handle in [0,'0x0','0x0000']:
            self.assertIs(evaluate_event(self.rule,{**self.event,'HandleId':handle})['matched'],False)

    def test_invalid_data_and_false_unknown(self):
        for value in [None,[],True,1.0,-1,2**64,'256','0x10000000000000000',' 0x1','0x1 ']:
            r=evaluate_event(self.rule,{**self.event,'HandleId':value})
            self.assertIsNone(r['matched']);self.assertEqual(r['invalid_fields'],['HandleId'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'ProcessName':'svchost.exe','HandleId':None})['matched'])
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'ProcessName':r'C:\CON\powershell.exe'})['matched'])

    def test_source_missing_fields_and_immutable_evidence(self):
        for field in ['Channel','ProcessName','HandleId']:
            e=dict(self.event);del e[field]
            self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],[field])
        self.assertEqual(evaluate_event(self.rule,{**self.event,'EventID':4690})['status'],'not_applicable')
        self.assertIsNone(evaluate_event(self.rule,{**self.event,'EventID':'4658'})['matched'])
        before=copy.deepcopy(self.event);evaluate_event(self.rule,self.event);self.assertEqual(before,self.event)

    def test_fixed_contract(self):
        for key,value in [('selection_process',{'ProcessName|script_host':'Any'}),('selection_handle',{'HandleId|handle_nonzero':'Any'}),('condition','selection_process')]:
            rule=copy.deepcopy(self.rule);rule['detection'][key]=value
            with self.assertRaises(ValueError):validate_supported_rule(rule)
