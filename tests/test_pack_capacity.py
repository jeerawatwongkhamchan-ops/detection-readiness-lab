import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports

ROOT = Path(__file__).resolve().parents[1]


def capacity_inputs(folder):
    """Unique rule identities with overlapping behavior test counting, not detection breadth."""
    folder = Path(folder)
    original = (ROOT / 'rules/powershell_encoded_v2.yml').read_text(encoding='utf-8')
    original_id = '2e3cda32-932c-4b16-9300-60ae4036991a'
    paths = []
    for i in range(64):
        p = folder / f'rule-{i:02}.yml'
        p.write_text(original.replace(original_id, str(uuid.uuid5(uuid.NAMESPACE_URL, f'detlab-capacity-{i}'))), encoding='utf-8')
        paths.append(p)
    events = folder / 'events.jsonl'
    events.write_text(json.dumps({'event_id': 'C', 'source': 'Microsoft-Windows-Sysmon', 'EventID': 1,
        'Image': 'powershell.exe', 'CommandLine': 'powershell.exe -enc SAMPLE'}) + '\n', encoding='utf-8')
    return paths, events


class PackCapacityTests(unittest.TestCase):
    def test_cli_accepts_sixty_four_rules_and_rejects_sixty_five_without_traceback(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as f:
            paths, events = capacity_inputs(f)
            args = [sys.executable, '-m', 'detlab', 'evaluate-pack', '--rules']
            good = subprocess.run(args + list(map(str, paths)) + ['--events', str(events)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn('Rules: 64', good.stdout)
            bad = subprocess.run(args + list(map(str, paths + paths[:1])) + ['--events', str(events)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2)
            self.assertIn('1 to 64', bad.stderr)
            self.assertNotIn('Traceback', bad.stderr)

    def test_seventeen_and_sixty_four_rules_preserve_unique_coverage_and_per_rule_labels(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as f:
            paths, events = capacity_inputs(f)
            for size in [17, 32, 33, 64]:
                report = build_pack(paths[:size], events)
                s = report['summary']
                self.assertEqual((s['rules'], s['covered'], s['evaluated_events'], s['matched_events']), (size, 1, 1, 1))
                self.assertEqual(s['event_rule_evaluations'], size)
                self.assertTrue(all(e['report']['summary']['counts']['scored'] == 0 for e in report['rules']))
            rid = report['rules'][-1]['report']['rule']['id']
            labels = Path(f) / 'labels.json'
            labels.write_text(json.dumps({rid: {'C': {'expected_positive': False, 'source': 'approved scenario',
                'rationale': 'Independent authorization only for this rule identity'}}}), encoding='utf-8')
            labeled = build_pack(paths, events, labels)
            self.assertEqual(labeled['rules'][-1]['report']['summary']['confusion_matrix']['FP'], 1)
            self.assertTrue(all(e['report']['summary']['counts']['scored'] == 0 for e in labeled['rules'][:-1]))

    def test_zero_sixty_five_and_duplicate_ids_are_rejected(self):
        missing = ROOT / 'does-not-exist-capacity.yml'
        for paths in [[], [missing] * 65]:
            with self.assertRaisesRegex(ValueError, '1 to 64'):
                build_pack(paths, missing)
        with tempfile.TemporaryDirectory(dir=ROOT) as f:
            paths, events = capacity_inputs(f)
            with self.assertRaisesRegex(ValueError, 'Duplicate rule ID'):
                build_pack(paths[:31] + [paths[0]], events)

    def test_export_sixty_four_children_and_links_without_missing_last_rule(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as f:
            paths, events = capacity_inputs(f)
            out = Path(f) / 'reports-out'
            write_pack_reports(build_pack(paths, events), out)
            r = json.loads((out / 'report.json').read_text(encoding='utf-8'))
            self.assertEqual(len(r['rules']), 64)
            for entry in r['rules']:
                child = out / entry['report_href']
                self.assertTrue(child.is_file())
                self.assertTrue(child.with_suffix('.json').is_file())
            self.assertIn('rule-63/report.html', r['rules'][-1]['report_href'])
