"""Compare five/six rules without creating Registry keys or executing services."""
import argparse
import json

from tools.compare_image_pack import AFTER as BEFORE
from tools.compare_audit_pack import original_public_input
from tools.compare_registry_pack import ROOT, compare

AFTER = BEFORE + [ROOT / 'rules/service_registry_key.yml']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public', action='store_true', help='Also evaluate the prepared pinned original3362 inputs')
    args = parser.parse_args()
    output = ROOT / 'output/service-comparison'
    results = {'synthetic': compare(ROOT / 'samples/service_registry/events.jsonl', ROOT / 'samples/service_registry/labels.json',
        output / 'synthetic', before_rules=BEFORE, after_rules=AFTER, finding_name='service_key')}
    if args.public:
        results['original_public'] = compare(original_public_input(), None, output / 'original-public',
            before_rules=BEFORE, after_rules=AFTER, finding_name='service_key')
        result = results['original_public']
        rows = ['# Uncovered log types after the sixth rule', '',
            'Counts from the same pinned3,362 input events; no applicable rule is not a benign verdict.', '',
            '| Provider | Event ID | Remaining events |', '|---|---:|---:|']
        for family in result['inventory_after']:
            if family['no_applicable_rule']:
                rows.append(f"| {family['provider']} | {family['event_type_label']} | {family['no_applicable_rule']} |")
        rows.append(f"| Total | | {result['after']['no_applicable_rule']} |")
        (output / 'uncovered-types.md').write_text('\n'.join(rows) + '\n', encoding='utf-8')
    (output / 'comparison.json').write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
