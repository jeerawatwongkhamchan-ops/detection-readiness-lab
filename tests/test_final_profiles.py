import unittest,copy
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event
R=Path(__file__).resolve().parents[1]
class FinalProfilesTests(unittest.TestCase):
    def test_six_profiles_and_source_boundaries(self):
        import json
        for line in (R/'samples/final_profiles/events.jsonl').read_text().splitlines():
            e=json.loads(line)
            if not e['event_id'].endswith('-TP'):continue
            rule=load_rule(R/'rules'/f"{e['fixture_profile']}.yml")
            original=copy.deepcopy(e)
            self.assertIs(evaluate_event(rule,e)['matched'],True)
            self.assertEqual(e,original)
            self.assertIsNot(evaluate_event(rule,{**e,'source':'Other'})['matched'],True)
    def test_fixed_profiles_exist(self):
        for name in ['engine_ready_encoded','console_start','console_ready','powershell_ipc','wmi_provider_start','tcp_wildcard_listen']:
            load_rule(R/'rules'/f'{name}.yml')
    def test_matrices_invalid_numeric_and_ambiguous_engine(self):
        from detlab.pack import build_pack
        from tools.compare_final_pack import AFTER
        p=build_pack(AFTER,R/'samples/final_profiles/events.jsonl',R/'samples/final_profiles/labels.json')
        for child in p['rules'][-6:]:self.assertEqual(child['report']['summary']['confusion_matrix'],{'TP':1,'TN':1,'FP':1,'FN':1})
        rule=load_rule(R/'rules/tcp_wildcard_listen.yml')
        e={'event_id':'invalid','source':'Microsoft-Windows-Security-Auditing','EventID':5154,'Channel':'Security','SourceAddress':'::','Protocol':'6','SourcePort':'8000'}
        for value in [True,6.0,'06',None]:self.assertIsNone(evaluate_event(rule,{**e,'Protocol':value})['matched'])
        from detlab.final_profiles import engine_check
        self.assertIsNone(engine_check('Engine state is changed from None to Available.\nDetails:\n\tHostApplication=x\n\tHostApplication=y')[0])
    def test_fixed_detection_cannot_be_relaxed(self):
        from detlab.detection import validate_supported_rule
        rule=load_rule(R/'rules/console_ready.yml');rule['detection']['selection_message']['Message|equals']='anything'
        with self.assertRaises(ValueError):validate_supported_rule(rule)
