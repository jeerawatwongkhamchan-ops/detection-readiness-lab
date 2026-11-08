import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_call_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / 'samples/privileged_call/events.jsonl'
LABELS = ROOT / 'samples/privileged_call/labels.json'


class CallPackTests(unittest.TestCase):
    def test_matrix_eighteen_rule_scope_and_independent_authorization(self):
        m = build_pack(AFTER, EVENTS, LABELS)
        s = m['summary']
        self.assertEqual(len(AFTER), 18)
        self.assertEqual((s['total'], s['covered'], s['no_applicable_rule'], s['source_unknown']), (36, 33, 2, 1))
        self.assertEqual((s['evaluated_events'], s['incomplete_events']), (28, 6))
        c = m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'], {'TP': 3, 'TN': 4, 'FP': 3, 'FN': 1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification'] == 'FP'], ['K04', 'K05', 'K06'])

    def test_seventeen_old_profiles_including_4703_are_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            r = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name='privileged_call')
        self.assertEqual((r['coverage_delta'], r['evaluated_delta']), (16, 11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_audit_outcome_privileges_and_missing_process_context_are_preserved(self):
        c = build_pack(AFTER, EVENTS, LABELS)['rules'][-1]['report']
        h = render_html(c)
        for t in ['integer EventID 4673', 'source, EventID, ProcessName, PrivilegeList', 'Original input events: 36', 'Routed events: 17']:
            self.assertIn(t, h)
        self.assertEqual(c['events'][0]['context']['audit_type_as_supplied'], 'AUDIT_FAILURE')
        self.assertEqual(c['events'][1]['context']['privileges_as_supplied'], 'SeProfileSingleProcessPrivilege')
        self.assertIsNone(c['events'][2]['context']['process_id'])
        self.assertIsNone(c['events'][2]['context']['audit_type_as_supplied'])
        self.assertIs(c['events'][2]['matched'], True)
        self.assertEqual(c['events'][4]['context']['audit_type_as_supplied'], 'AUDIT_SUCCESS')
        self.assertIn('not SCM service creation or token enablement', ' '.join(c['events'][0]['investigation_steps']))
        u = build_pack(AFTER, EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'], 0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
