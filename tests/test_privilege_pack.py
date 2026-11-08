import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_privilege_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / 'samples/token_privilege/events.jsonl'
LABELS = ROOT / 'samples/token_privilege/labels.json'


class PrivilegePackTests(unittest.TestCase):
    def test_matrix_scope_and_independent_authorization(self):
        m = build_pack(AFTER, EVENTS, LABELS)
        s = m['summary']
        self.assertEqual((s['total'], s['covered'], s['no_applicable_rule'], s['source_unknown']), (33, 30, 2, 1))
        self.assertEqual((s['evaluated_events'], s['incomplete_events']), (25, 6))
        c = m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'], {'TP': 3, 'TN': 4, 'FP': 3, 'FN': 1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification'] == 'FP'], ['P04', 'P05', 'P06'])

    def test_fourteen_old_profiles_are_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            r = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name='token_privilege')
        self.assertEqual((r['coverage_delta'], r['evaluated_delta']), (16, 11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_raw_privilege_context_and_absent_process_are_not_inferred(self):
        c = build_pack(AFTER, EVENTS, LABELS)['rules'][-1]['report']
        h = render_html(c)
        for t in ['integer EventID 4703', 'source, EventID, Channel, EnabledPrivilegeList', 'Original input events: 33', 'Routed events: 17']:
            self.assertIn(t, h)
        self.assertEqual(c['events'][1]['context']['enabled_privileges_as_supplied'], 'SeChangeNotifyPrivilege\r\n\tSeImpersonatePrivilege')
        self.assertIsNone(c['events'][2]['context']['process_name'])
        self.assertIsNone(c['events'][2]['context']['process_id'])  # ExecutionProcessID=4 belongs to provider.
        self.assertIs(c['events'][2]['matched'], True)
        self.assertIn('not new user-right assignment', ' '.join(c['events'][0]['investigation_steps']))
        self.assertEqual(c['events'][6]['context']['disabled_privileges_as_supplied'], 'SeDebugPrivilege')
        self.assertIs(c['events'][6]['matched'], False)
        u = build_pack(AFTER, EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'], 0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
