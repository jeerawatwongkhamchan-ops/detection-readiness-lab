"""Compare thirty-three/thirty-four rules on recorded logon group context without modifying groups."""
import argparse
import json
from tools.compare_permissions_pack import AFTER as BEFORE
from tools.compare_audit_pack import original_public_input
from tools.compare_registry_pack import ROOT, compare

AFTER = BEFORE + [ROOT / 'rules/scriptblock_download.yml']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public', action='store_true', help='Also evaluate prepared pinned original3362 inputs')
    args = parser.parse_args()
    output = ROOT / 'output/scriptblock-comparison'
    results = {'synthetic': compare(ROOT / 'samples/scriptblock_download/events.jsonl', ROOT / 'samples/scriptblock_download/labels.json',
        output / 'synthetic', before_rules=BEFORE, after_rules=AFTER, finding_name='scriptblock_download')}
    if args.public:
        results['original_public'] = compare(original_public_input(), None, output / 'original-public',
            before_rules=BEFORE, after_rules=AFTER, finding_name='scriptblock_download')
        r = results['original_public']
        rows = ['# Uncovered log types after the thirty-fourth rule', '',
            'Counts from the same pinned3,362 input events; no applicable rule is not a benign verdict.', '',
            '| Provider | Event ID | Remaining events |', '|---|---:|---:|']
        for f in r['inventory_after']:
            if f['no_applicable_rule']:
                rows.append(f"| {f['provider']} | {f['event_type_label']} | {f['no_applicable_rule']} |")
        rows.append(f"| Total | | {r['after']['no_applicable_rule']} |")
        (output / 'uncovered-types.md').write_text('\n'.join(rows) + '\n', encoding='utf-8')
    (output / 'comparison.json').write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
