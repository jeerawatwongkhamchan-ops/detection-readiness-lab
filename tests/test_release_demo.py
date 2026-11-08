import unittest,json
from pathlib import Path
from tools.run_demo import main
class ReleaseDemoTests(unittest.TestCase):
    def test_demo_command_exists(self):
        self.assertTrue(callable(main))
    def test_benign_scenarios_have_independent_approval(self):
        root=Path(__file__).resolve().parents[1]
        scenarios=json.loads((root/'samples/benign/scenarios.json').read_text())
        events=[json.loads(s) for s in (root/'samples/benign/events.jsonl').read_text().splitlines()]
        self.assertGreaterEqual(len(events),20)
        self.assertEqual({e['event_id'] for e in events},set(scenarios))
        for s in scenarios.values():
            self.assertTrue(s['approval']);self.assertTrue(s['purpose']);self.assertEqual(s['provenance'],'Hand-authored synthetic authorized activity; not production telemetry')
    def test_benign_corpus_covers_all_profiles_without_missing_required_fields(self):
        from tools.compare_final_pack import AFTER,ROOT
        from detlab.pack import build_pack
        report=build_pack(AFTER,ROOT/'samples/benign/events.jsonl')
        self.assertEqual(report['summary']['incomplete_events'],0)
        for child in report['rules']:
            self.assertGreater(child['report']['summary']['counts']['evaluated'],0,child['report']['rule']['title'])
