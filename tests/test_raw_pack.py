import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_raw_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / 'samples/raw_access/events.jsonl'
LABELS = ROOT / 'samples/raw_access/labels.json'


class RawPackTests(unittest.TestCase):
    def test_matrix_seventeen_rule_scope_and_independent_authorization(self):
        m = build_pack(AFTER, EVENTS, LABELS)
        s = m['summary']
        self.assertEqual(len(AFTER), 17)
        self.assertEqual((s['total'], s['covered'], s['no_applicable_rule'], s['source_unknown']), (35, 32, 2, 1))
        self.assertEqual((s['evaluated_events'], s['incomplete_events']), (27, 6))
        c = m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'], {'TP': 3, 'TN': 4, 'FP': 3, 'FN': 1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification'] == 'FP'], ['R04', 'R05', 'R06'])

    def test_sixteen_old_profiles_are_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            r = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name='raw_access')
        self.assertEqual((r['coverage_delta'], r['evaluated_delta']), (16, 11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_device_and_pseudoimage_scope_no_content_or_actor_inference(self):
        c = build_pack(AFTER, EVENTS, LABELS)['rules'][-1]['report']
        h = render_html(c)
        for t in ['integer EventID 9', 'source, EventID, Image, Device', 'Original input events: 35', 'Routed events: 17']:
            self.assertIn(t, h)
        self.assertEqual(c['events'][1]['context']['image'], 'System.exe')
        self.assertEqual(c['events'][1]['context']['device_as_supplied'], r'\Device\Harddisk0\DR0')
        self.assertIs(c['events'][1]['matched'], True)
        self.assertIsNone(c['events'][2]['context']['process_id'])
        self.assertIs(c['events'][6]['matched'], False)
        self.assertIn('not recovered file content', ' '.join(c['events'][0]['investigation_steps']))
        u = build_pack(AFTER, EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'], 0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
