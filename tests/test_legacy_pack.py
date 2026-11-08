import unittest
from pathlib import Path
from detlab.pack import build_pack
from tools.compare_legacy_pack import BEFORE,AFTER
ROOT=Path(__file__).resolve().parents[1]


class LegacyPackTests(unittest.TestCase):
    def test_matrix_and_old_twenty_one_results(self):
        p=ROOT/'samples/legacy_host/events.jsonl'
        m=build_pack(AFTER,p,ROOT/'samples/legacy_host/labels.json')
        self.assertEqual(m['summary']['total'],40)
        self.assertEqual(m['rules'][-1]['report']['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        old=build_pack(BEFORE,p);new=build_pack(AFTER,p)
        self.assertEqual([x['report']['events'] for x in old['rules']],[x['report']['events'] for x in new['rules'][:-1]])

    def test_extraction_provenance_fragments_and_missing_data(self):
        c=build_pack(AFTER,ROOT/'samples/legacy_host/events.jsonl')['rules'][-1]['report']
        e=c['events'][0];ctx=e['context']['extracted_host_context']
        self.assertEqual(e['raw_event']['Message'].splitlines()[ctx['host_application_line']-1],'\tHostApplication='+ctx['HostApplication'])
        self.assertIsNone(e['context']['process_id'])
        self.assertEqual(c['events'][1]['context']['extracted_host_context']['DetailSequence'],'2')
        self.assertEqual(c['events'][11]['missing_fields'],['Message'])
        self.assertIsNone(c['summary']['metrics']['precision']['value'])
