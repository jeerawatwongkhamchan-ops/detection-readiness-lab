import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_wfp_pack import BEFORE,AFTER
from tools.compare_registry_pack import compare

ROOT=Path(__file__).resolve().parents[1]
EVENTS=ROOT/'samples/wfp_script/events.jsonl'
LABELS=ROOT/'samples/wfp_script/labels.json'


class WfpPackTests(unittest.TestCase):
    def test_independent_labels_routed_scope_and_unknowns(self):
        m=build_pack(AFTER,EVENTS,LABELS)
        s=m['summary']
        self.assertEqual((s['total'],s['covered'],s['no_applicable_rule'],s['source_unknown']),(30,27,2,1))
        self.assertEqual((s['evaluated_events'],s['incomplete_events']),(22,6))
        c=m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification']=='FP'],['R04','R05','R06'])

    def test_eleven_shared_profiles_do_not_change(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder,redirect_stdout(io.StringIO()):
            r=compare(EVENTS,LABELS,Path(folder),before_rules=BEFORE,after_rules=AFTER,finding_name='wfp_script')
        self.assertEqual((r['coverage_delta'],r['evaluated_delta']),(16,11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_context_preserves_original_native_path_and_optional_endpoints(self):
        c=build_pack(AFTER,EVENTS,LABELS)['rules'][-1]['report']
        h=render_html(c)
        for t in ['integer EventID 5156','source, EventID, Application, Direction','Original input events: 30','Routed events: 17']:
            self.assertIn(t,h)
        self.assertTrue(c['events'][0]['context']['application'].startswith('\\device\\'))
        self.assertIn('no drive mapping',c['events'][0]['checks'][0]['reason'])
        self.assertIn('not proof of completed handshake',' '.join(c['events'][0]['investigation_steps']))
        self.assertIsNone(c['events'][2]['context']['destination_address'])
        self.assertIs(c['events'][2]['matched'],True)
        u=build_pack(AFTER,EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'],0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
