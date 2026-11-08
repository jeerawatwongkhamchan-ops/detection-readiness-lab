import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_file_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / 'samples/script_file/events.jsonl'
LABELS = ROOT / 'samples/script_file/labels.json'


class FilePackTests(unittest.TestCase):
    def test_matrix_scope_and_independent_authorization(self):
        m = build_pack(AFTER, EVENTS, LABELS)
        s = m['summary']
        self.assertEqual((s['total'], s['covered'], s['no_applicable_rule'], s['source_unknown']), (32, 29, 2, 1))
        self.assertEqual((s['evaluated_events'], s['incomplete_events']), (24, 6))
        c = m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'], {'TP': 3, 'TN': 4, 'FP': 3, 'FN': 1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification'] == 'FP'], ['F04', 'F05', 'F06'])

    def test_thirteen_old_profiles_are_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            r = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name='script_file')
        self.assertEqual((r['coverage_delta'], r['evaluated_delta']), (16, 11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_optional_creator_context_two_predicates_and_unlabeled_quality(self):
        c = build_pack(AFTER, EVENTS, LABELS)['rules'][-1]['report']
        h = render_html(c)
        for t in ['integer EventID 11', 'source, EventID, TargetFilename', 'Original input events: 32', 'Routed events: 17']:
            self.assertIn(t, h)
        self.assertIsNone(c['events'][2]['context']['image'])
        self.assertIs(c['events'][2]['matched'], True)
        self.assertIn('not execution', ' '.join(c['events'][0]['investigation_steps']))
        self.assertEqual(c['events'][0]['checks'][0]['actual'], c['events'][0]['checks'][1]['actual'])
        u = build_pack(AFTER, EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'], 0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
