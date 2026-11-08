import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from detlab.pack import build_pack
from detlab.rendering import render_html
from tools.compare_module_pack import BEFORE,AFTER
from tools.compare_registry_pack import compare

ROOT=Path(__file__).resolve().parents[1]
EVENTS=ROOT/'samples/module_webclient/events.jsonl'
LABELS=ROOT/'samples/module_webclient/labels.json'


class ModulePackTests(unittest.TestCase):
    def test_scores_and_per_rule_scope(self):
        m=build_pack(AFTER,EVENTS,LABELS)
        s=m['summary']
        self.assertEqual((s['total'],s['covered'],s['no_applicable_rule'],s['source_unknown']),(28,25,2,1))
        self.assertEqual((s['evaluated_events'],s['incomplete_events']),(20,6))
        c=m['rules'][-1]['report']
        self.assertEqual(c['summary']['confusion_matrix'],{'TP':3,'TN':4,'FP':3,'FN':1})
        self.assertEqual([e['event_id'] for e in c['events'] if e['classification']=='FP'],['M04','M05','M06'])

    def test_comparison_preserves_all_nine_old_rules(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder,redirect_stdout(io.StringIO()):
            r=compare(EVENTS,LABELS,Path(folder),before_rules=BEFORE,after_rules=AFTER,finding_name='module_webclient')
        self.assertEqual((r['coverage_delta'],r['evaluated_delta']),(16,11))
        self.assertTrue(r['shared_rule_results_unchanged'])

    def test_report_payload_checks_context_and_unlabelled_quality(self):
        c=build_pack(AFTER,EVENTS,LABELS)['rules'][-1]['report']
        h=render_html(c)
        for text in ['integer EventID 4103','source, EventID, Payload','Original input events: 28','Routed events: 17']:
            self.assertIn(text,h)
        self.assertIn('context_info',c['events'][0]['context'])
        self.assertIn('does not prove',' '.join(c['events'][0]['investigation_steps']))
        u=build_pack(AFTER,EVENTS)['rules'][-1]['report']
        self.assertEqual(u['summary']['counts']['scored'],0)
        self.assertIsNone(u['summary']['metrics']['precision']['value'])
