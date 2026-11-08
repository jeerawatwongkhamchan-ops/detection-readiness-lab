import unittest
from pathlib import Path
from detlab.pack import build_pack
from tools.compare_close_pack import BEFORE,AFTER
ROOT=Path(__file__).resolve().parents[1]


class ClosePackTests(unittest.TestCase):
    def test_matrix_and_old_twenty_two_results(self):
        p=ROOT/'samples/handle_close/events.jsonl';m=build_pack(AFTER,p,ROOT/'samples/handle_close/labels.json')
        self.assertEqual(m['summary']['total'],41)
        self.assertEqual(m['rules'][-1]['report']['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        old=build_pack(BEFORE,p);new=build_pack(AFTER,p)
        self.assertEqual([x['report']['events'] for x in old['rules']],[x['report']['events'] for x in new['rules'][:-1]])

    def test_uint64_raw_context_missing_actor_and_unscored_quality(self):
        c=build_pack(AFTER,ROOT/'samples/handle_close/events.jsonl')['rules'][-1]['report']
        self.assertEqual(c['events'][1]['context']['handle_id_as_supplied'],'0xffffffffffffffff')
        self.assertIsNone(c['events'][2]['context']['process_id'])
        self.assertIs(c['events'][2]['matched'],True)
        self.assertIn('not a standalone attack alert',' '.join(c['events'][0]['investigation_steps']))
        self.assertIsNone(c['summary']['metrics']['precision']['value'])
