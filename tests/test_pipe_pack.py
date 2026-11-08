import unittest
from pathlib import Path
from detlab.pack import build_pack
from tools.compare_pipe_pack import AFTER, BEFORE

ROOT=Path(__file__).resolve().parents[1]


class PipePackTests(unittest.TestCase):
    def test_matrix_and_old_nineteen_results(self):
        e=ROOT/'samples/script_pipe/events.jsonl'
        m=build_pack(AFTER,e,ROOT/'samples/script_pipe/labels.json')
        self.assertEqual(m['summary']['total'],38)
        self.assertEqual(m['summary']['covered'],35)
        self.assertEqual(m['rules'][-1]['report']['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        old=build_pack(BEFORE,e)
        unlabeled=build_pack(AFTER,e)
        self.assertEqual([x['report']['events'] for x in old['rules']], [x['report']['events'] for x in unlabeled['rules'][:-1]])

    def test_anonymous_placeholder_raw_unknown_and_three_checks(self):
        m=build_pack(AFTER,ROOT/'samples/script_pipe/events.jsonl')
        c=m['rules'][-1]['report']
        x=next(e for e in c['events'] if e['event_id']=='I14')
        self.assertIsNone(x['matched'])
        self.assertEqual(x['context']['pipe_name_as_supplied'],'&lt;Anonymous Pipe&gt;')
        self.assertEqual(len(x['checks']),3)
        self.assertIsNone(c['summary']['metrics']['precision']['value'])
