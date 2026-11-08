import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_security_ps_pack import BEFORE, AFTER
from tools.compare_registry_pack import compare

ROOT = Path(__file__).resolve().parents[1]
EVENTS = ROOT / 'samples/security_powershell/events.jsonl'
LABELS = ROOT / 'samples/security_powershell/labels.json'


class SecurityPsPackTests(unittest.TestCase):
    def test_matrix_nineteen_rule_scope_and_independent_authorization(self):
        m = build_pack(AFTER, EVENTS, LABELS)
        s = m['summary']
        self.assertEqual(len(AFTER), 19)
        self.assertEqual((s['total'], s['covered'], s['no_applicable_rule'], s['source_unknown']), (37, 34, 2, 1))
        self.assertEqual((s['evaluated_events'], s['incomplete_events']), (29, 6))
        c = m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'], {'TP': 3, 'TN': 4, 'FP': 3, 'FN': 1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification'] == 'FP'], ['U04', 'U05', 'U06'])

    def test_eighteen_old_profiles_including_sysmon_encoded_are_unchanged(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder, redirect_stdout(io.StringIO()):
            r = compare(EVENTS, LABELS, Path(folder), before_rules=BEFORE, after_rules=AFTER, finding_name='security_powershell')
        self.assertEqual((r['coverage_delta'], r['evaluated_delta']), (16, 11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_child_creator_pids_accounts_and_empty_command_collection_are_not_conflated(self):
        c = build_pack(AFTER, EVENTS, LABELS)['rules'][-1]['report']
        h = render_html(c)
        for t in ['integer EventID 4688', 'source, EventID, NewProcessName, CommandLine', 'Original input events: 37', 'Routed events: 17']:
            self.assertIn(t, h)
        ctx = c['events'][0]['context']
        self.assertEqual((ctx['process_id'], ctx['parent_process_id_as_supplied']), ('0x100', '0x200'))
        self.assertEqual((ctx['subject_user_name'], ctx['target_user_name']), ('Creator', 'Child'))
        self.assertEqual(ctx['parent_image'], 'wscript.exe')
        missing = c['events'][2]['context']
        self.assertIsNone(missing['process_id'])
        self.assertEqual(missing['parent_process_id_as_supplied'], '0x200')
        self.assertIsNone(missing['target_user_name'])
        self.assertIsNone(missing['user'])
        self.assertIs(c['events'][2]['matched'], True)
        self.assertEqual(c['events'][13]['status'], 'insufficient_data')
        self.assertIn('no automatic Sysmon/Security correlation', ' '.join(c['events'][0]['investigation_steps']))
        self.assertEqual(c['events'][1]['context']['command_line'].split()[-1], 'NOT_BASE64')
        u = build_pack(AFTER, EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'], 0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
