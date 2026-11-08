import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_handle_pack import BEFORE,AFTER
from tools.compare_registry_pack import compare

ROOT=Path(__file__).resolve().parents[1]
EVENTS=ROOT/'samples/sensitive_handle/events.jsonl'
LABELS=ROOT/'samples/sensitive_handle/labels.json'


class HandlePackTests(unittest.TestCase):
    def test_independent_request_labels_include_approved_fps_and_unknowns(self):
        model=build_pack(AFTER,EVENTS,LABELS)
        s=model['summary']
        self.assertEqual((s['total'],s['covered'],s['no_applicable_rule'],s['source_unknown']),(27,24,2,1))
        self.assertEqual((s['evaluated_events'],s['incomplete_events']),(19,6))
        child=model['rules'][-1]['report']
        self.assertEqual(child['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        self.assertEqual([e['event_id'] for e in child['events'] if e['classification']=='FP'],['H04','H05','H06'])

    def test_eight_old_rule_snapshots_and_outcomes_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder,redirect_stdout(io.StringIO()):
            r=compare(EVENTS,LABELS,Path(folder),before_rules=BEFORE,after_rules=AFTER,finding_name='handle_request')
        self.assertEqual((r['coverage_delta'],r['evaluated_delta']),(16,11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_request_not_used_right_report_context_and_unlabelled_quality(self):
        child=build_pack(AFTER,EVENTS,LABELS)['rules'][-1]['report']
        html=render_html(child)
        for text in ['integer EventID 4656','3 selectors joined by AND','Original input events: 27','Routed events: 17']:
            self.assertIn(text,html)
        self.assertIn('requested',child['policy']['detection_comparison'])
        event=child['events'][1]
        self.assertEqual(event['context']['keywords_as_supplied'],'0x8010000000000000')
        self.assertIn('grant and actual use are not inferred',' '.join(event['investigation_steps']))
        self.assertNotIn('4656 records used',' '.join(event['investigation_steps']))
        unlabelled=build_pack(AFTER,EVENTS)['rules'][-1]['report']
        self.assertEqual(unlabelled['summary']['counts']['scored'],0)
        self.assertIsNone(unlabelled['summary']['metrics']['precision']['value'])
