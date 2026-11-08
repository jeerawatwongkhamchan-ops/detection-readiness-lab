import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_sensitive_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT=Path(__file__).resolve().parents[1]
EVENTS=ROOT/'samples/sensitive_read/events.jsonl'
LABELS=ROOT/'samples/sensitive_read/labels.json'


class SensitivePackTests(unittest.TestCase):
    def test_fixture_matrix_routing_and_independent_authorization_labels(self):
        model=build_pack(AFTER,EVENTS,LABELS)
        s=model['summary']
        self.assertEqual((s['total'],s['covered'],s['no_applicable_rule'],s['source_unknown']),(26,23,2,1))
        self.assertEqual((s['evaluated_events'],s['incomplete_events']),(18,6))
        child=model['rules'][-1]['report']
        self.assertEqual(child['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        self.assertEqual(child['summary']['counts']['insufficient_data'],6)
        self.assertEqual([e['event_id'] for e in child['events'] if e['classification']=='FP'],['A04','A05','A06'])

    def test_comparison_adds_source_coverage_and_preserves_all_seven_rules(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder,redirect_stdout(io.StringIO()):
            result=compare(EVENTS,LABELS,Path(folder),before_rules=BEFORE,after_rules=AFTER,finding_name='sensitive_read')
        self.assertEqual(result['coverage_delta'],16)
        self.assertEqual(result['evaluated_delta'],11)
        self.assertTrue(result['shared_rule_results_unchanged'])

    def test_three_predicate_html_scope_context_and_used_right_caveat(self):
        child=build_pack(AFTER,EVENTS,LABELS)['rules'][-1]['report']
        html=render_html(child)
        self.assertIn('3 selectors joined by AND',html)
        self.assertNotIn('two-selector', ' '.join(child['limitations']))
        for text in ['integer EventID 4663','source, EventID, ObjectType, ObjectName, AccessMask','Original input events: 26','Routed events: 17']:
            self.assertIn(text,html)
        event=child['events'][0]
        self.assertEqual(len(event['checks']),3)
        self.assertIn('Registry',event['checks'][2]['reason'])
        self.assertIn('subject_user_name',event['context'])
        self.assertIn('no queried value', ' '.join(event['investigation_steps']))

    def test_no_labels_keeps_public_quality_undefined(self):
        child=build_pack(AFTER,EVENTS)['rules'][-1]['report']
        self.assertEqual(child['summary']['counts']['matched'],6)
        self.assertEqual(child['summary']['counts']['scored'],0)
        self.assertIsNone(child['summary']['metrics']['precision']['value'])
