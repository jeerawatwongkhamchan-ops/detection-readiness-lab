import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_service_value_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT=Path(__file__).resolve().parents[1]
EVENTS=ROOT/'samples/service_values/events.jsonl'
LABELS=ROOT/'samples/service_values/labels.json'


class ServiceValuePackTests(unittest.TestCase):
    def test_scores_include_authorized_fps_and_an_out_of_scope_fn(self):
        model=build_pack(AFTER,EVENTS,LABELS)
        child=model['rules'][-1]['report']
        self.assertEqual(child['summary']['confusion_matrix'],{'TP':3,'TN':5,'FP':3,'FN':1})
        self.assertEqual(child['summary']['counts']['evaluated'],13)
        self.assertEqual(child['summary']['counts']['scored'],12)
        self.assertEqual(child['summary']['counts']['insufficient_data'],6)
        self.assertEqual([e['event_id'] for e in child['events'] if e['classification']=='FP'],['V04','V05','V06'])
        self.assertEqual([e['event_id'] for e in child['events'] if e['classification']=='FN'],['V12'])

    def test_overlap_is_not_added_to_unique_coverage_and_old_rules_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder,redirect_stdout(io.StringIO()):
            result=compare(EVENTS,LABELS,Path(folder),before_rules=BEFORE,after_rules=AFTER,finding_name='service_value')
        self.assertEqual(result['coverage_delta'],0)
        self.assertEqual(result['evaluated_delta'],0)
        self.assertTrue(result['shared_rule_results_unchanged'])
        self.assertEqual(result['after']['event_rule_evaluations']-result['before']['event_rule_evaluations'],19)
        self.assertEqual(result['before']['total'],26)

    def test_condition_evidence_optional_details_and_no_prior_value_claim(self):
        model=build_pack(AFTER,EVENTS,LABELS)
        child=model['rules'][-1]['report']
        html=render_html(child)
        for text in ['integer EventID 13','source, EventID, TargetObject, EventType','Original input events: 26','Routed events: 19']:
            self.assertIn(text,html)
        first=child['events'][0]
        self.assertEqual([c['result'] for c in first['checks']],[True,True])
        self.assertIn('boundary assumed',first['checks'][0]['reason'])
        self.assertIn('no prior value', ' '.join(first['investigation_steps']))
        event=next(e for e in child['events'] if e['event_id']=='V03')
        self.assertIsNone(event['context']['details'])
        self.assertIs(event['matched'],True)

    def test_public_style_no_labels_has_no_quality_inference(self):
        child=build_pack(AFTER,EVENTS)['rules'][-1]['report']
        self.assertEqual(child['summary']['counts']['scored'],0)
        self.assertIsNone(child['summary']['metrics']['precision']['value'])
