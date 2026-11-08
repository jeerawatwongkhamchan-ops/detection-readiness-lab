import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_service_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / 'samples/service_registry/events.jsonl'
LABELS = ROOT / 'samples/service_registry/labels.json'


class ServicePackTests(unittest.TestCase):
    def test_fixture_matrix_routing_and_fp_evidence(self):
        model = build_pack(AFTER, EVENTS, LABELS)
        s = model['summary']
        self.assertEqual((s['total'], s['covered'], s['no_applicable_rule'], s['source_unknown']), (24, 21, 2, 1))
        self.assertEqual((s['evaluated_events'], s['incomplete_events'], s['event_rule_evaluations']), (16, 6, 26))
        child = model['rules'][-1]['report']
        self.assertEqual(child['summary']['confusion_matrix'], {'TP': 3, 'TN': 5, 'FP': 3, 'FN': 0})
        self.assertEqual([e['event_id'] for e in child['events'] if e['classification']=='FP'], ['S04', 'S05', 'S06'])
        self.assertEqual(child['summary']['counts']['insufficient_data'], 6)

    def test_before_after_comparison_preserves_all_five_rules(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            result = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name='service_key')
        self.assertEqual(result['coverage_delta'], 16)
        self.assertEqual(result['evaluated_delta'], 11)
        self.assertTrue(result['shared_rule_results_unchanged'])
        self.assertEqual(result['false_positive_event_ids'], ['S04', 'S05', 'S06'])

    def test_report_scope_context_and_unknown_quality(self):
        child = build_pack(AFTER, EVENTS, LABELS)['rules'][-1]['report']
        html = render_html(child)
        for text in ['integer EventID 12', 'source, EventID, TargetObject, EventType', 'Original input events: 24', 'Routed events: 17']:
            self.assertIn(text, html)
        self.assertIn('service/driver', child['events'][0]['checks'][0]['reason'])
        self.assertIn('target_object', child['events'][0]['context'])
        unlabelled = build_pack(AFTER, EVENTS)['rules'][-1]['report']
        self.assertEqual(unlabelled['summary']['counts']['scored'], 0)
        self.assertIsNone(unlabelled['summary']['metrics']['precision']['value'])
