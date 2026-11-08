import unittest
from pathlib import Path
from detlab.pack import build_pack
from tools.compare_duplicate_pack import BEFORE,AFTER
ROOT=Path(__file__).resolve().parents[1]


class DuplicatePackTests(unittest.TestCase):
    def test_matrix_and_old_twenty_results(self):
        p=ROOT/'samples/handle_duplicate/events.jsonl'
        m=build_pack(AFTER,p,ROOT/'samples/handle_duplicate/labels.json')
        self.assertEqual(m['summary']['total'],39)
        self.assertEqual(m['rules'][-1]['report']['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        old=build_pack(BEFORE,p);new=build_pack(AFTER,p)
        self.assertEqual([x['report']['events'] for x in old['rules']],[x['report']['events'] for x in new['rules'][:-1]])

    def test_context_dependency_and_public_unlabeled_quality(self):
        m=build_pack(AFTER,ROOT/'samples/handle_duplicate/events.jsonl')
        c=m['rules'][-1]['report'];e=next(x for x in c['events'] if x['event_id']=='D13')
        self.assertEqual(e['missing_fields'],['TargetProcessId']);self.assertEqual(e['invalid_fields'],[])
        first=c['events'][0]
        self.assertIsNone(first['context']['process_id'])
        self.assertEqual(first['checks'][1]['actual'],{'SourceProcessId':'0x10','TargetProcessId':'0x20'})
        self.assertIsNone(c['summary']['metrics']['precision']['value'])
