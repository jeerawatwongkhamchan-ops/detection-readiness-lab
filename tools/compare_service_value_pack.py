"""Compare six/seven rules; no Registry mutations or payload execution."""
import argparse
import json

from tools.compare_service_pack import AFTER as BEFORE
from tools.compare_audit_pack import original_public_input
from tools.compare_registry_pack import ROOT, compare

AFTER = BEFORE + [ROOT / 'rules/service_binary_value.yml']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public', action='store_true', help='Also evaluate the prepared pinned original3362 inputs')
    args = parser.parse_args()
    output = ROOT / 'output/service-value-comparison'
    results = {'synthetic': compare(ROOT / 'samples/service_values/events.jsonl', ROOT / 'samples/service_values/labels.json',
        output / 'synthetic', before_rules=BEFORE, after_rules=AFTER, finding_name='service_value')}
    if args.public:
        results['original_public'] = compare(original_public_input(), None, output / 'original-public',
            before_rules=BEFORE, after_rules=AFTER, finding_name='service_value')
    (output / 'comparison.json').write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
