import copy
import unittest
from pathlib import Path
from detlab.inputs import load_rule
from detlab.detection import evaluate_event, validate_supported_rule

ROOT = Path(__file__).resolve().parents[1]

class FileDeleteTests(unittest.TestCase):
    def setUp(self):
        self.rule = load_rule(ROOT/'rules/script_file_delete.yml')
        self.event = {'event_id':'D1','source':'Microsoft-Windows-Sysmon','EventID':23,
                      'TargetFilename':r'C:\Users\Student\AppData\Local\Temp\cleanup.ps1'}

    def test_matches_without_archive_or_image_requirement(self):
        original = copy.deepcopy(self.event)
        self.assertIs(evaluate_event(self.rule,self.event)['matched'],True)
        self.assertEqual(original,self.event)

    def test_paths_and_suffixes(self):
        for path,expected in [(r'C:\Temp\a.PSM1',True),(r'C:\Temp\a.ps1.txt',False),
                              (r'C:\Windows\System32\a.ps1',False)]:
            self.assertIs(evaluate_event(self.rule,{**self.event,'TargetFilename':path})['matched'],expected)

    def test_invalid_and_missing(self):
        for value in [None,True,'',r'C:\CON\a.ps1']:
            self.assertIsNone(evaluate_event(self.rule,{**self.event,'TargetFilename':value})['matched'])
        e=dict(self.event);del e['TargetFilename']
        self.assertEqual(evaluate_event(self.rule,e)['missing_fields'],['TargetFilename'])

    def test_source_and_contract(self):
        for patch in [{'EventID':11},{'EventID':26},{'source':'Other'}]:
            self.assertIsNot(evaluate_event(self.rule,{**self.event,**patch})['matched'],True)
        bad=copy.deepcopy(self.rule);bad['detection']['selection_path']['TargetFilename|candidate_script_location']='Any'
        with self.assertRaises(ValueError):validate_supported_rule(bad)

    def test_report_matrix_context_and_unknown(self):
        from detlab.pack import build_pack
        report=build_pack([ROOT/'rules/script_file_delete.yml'],ROOT/'samples/file_delete/events.jsonl',ROOT/'samples/file_delete/labels.json')['rules'][0]['report']
        self.assertEqual(report['summary']['confusion_matrix'],{'TP':3,'TN':1,'FP':3,'FN':1})
        self.assertIsNone(report['events'][0]['context']['archived_as_supplied'])
        self.assertIn('Routine policy-test cleanup',' '.join(report['events'][4]['investigation_steps']))
        self.assertEqual(sum(e['status']=='insufficient_data' for e in report['events']),2)
