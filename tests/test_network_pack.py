import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_network_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / 'samples/script_network/events.jsonl'
LABELS = ROOT / 'samples/script_network/labels.json'


class NetworkPackTests(unittest.TestCase):
    def test_matrix_full_pack_scope_and_independent_authorization(self):
        m = build_pack(AFTER, EVENTS, LABELS)
        s = m['summary']
        self.assertEqual(len(AFTER), 16)
        self.assertEqual((s['total'], s['covered'], s['no_applicable_rule'], s['source_unknown']), (34, 31, 2, 1))
        self.assertEqual((s['evaluated_events'], s['incomplete_events']), (26, 6))
        c = m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'], {'TP': 3, 'TN': 4, 'FP': 3, 'FN': 1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification'] == 'FP'], ['N04', 'N05', 'N06'])

    def test_fifteen_old_profiles_are_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            r = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name='script_network')
        self.assertEqual((r['coverage_delta'], r['evaluated_delta']), (16, 11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_preserve_flags_endpoints_and_absent_optional_context_without_inference(self):
        c = build_pack(AFTER, EVENTS, LABELS)['rules'][-1]['report']
        h = render_html(c)
        for t in ['integer EventID 3', 'source, EventID, Image, Initiated', 'Original input events: 34', 'Routed events: 17']:
            self.assertIn(t, h)
        self.assertEqual(c['events'][1]['context']['destination_ip_as_supplied'], '2001:db8::10')
        self.assertEqual(c['events'][1]['context']['protocol_as_supplied'], 'udp')
        self.assertIs(c['events'][2]['context']['initiated_as_supplied'], True)
        self.assertIsNone(c['events'][2]['context']['destination_ip_as_supplied'])
        self.assertIsNone(c['events'][2]['context']['process_id'])
        self.assertIs(c['events'][2]['matched'], True)
        self.assertIn('port80 alone does not establish HTTP', ' '.join(c['events'][0]['investigation_steps']))
        u = build_pack(AFTER, EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'], 0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
