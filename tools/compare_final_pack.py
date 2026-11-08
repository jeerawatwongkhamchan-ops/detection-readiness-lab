"""Reproduce34/40-rule comparison without executing telemetry."""
import argparse,json
from detlab.final_profiles import PROFILES
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.compare_scriptblock_pack import AFTER as BEFORE
from tools.compare_registry_pack import ROOT
from tools.compare_audit_pack import original_public_input
AFTER=BEFORE+[ROOT/'rules'/f'{name}.yml' for name in PROFILES]

def compare(events,labels,output):
    output.mkdir(parents=True,exist_ok=True)
    after=build_pack(AFTER,events,labels)
    subset=None
    if labels:
        subset=output/'before-labels.json'
        subset.write_text(json.dumps({e['report']['rule']['id']:{r['event_id']:r['label'] for r in e['report']['events'] if r['label'] is not None} for e in after['rules'][:len(BEFORE)]}))
    before=build_pack(BEFORE,events,subset)
    if before['inputs']['events']!=after['inputs']['events']:raise ValueError('Input changed')
    for a,b in zip(before['rules'],after['rules']):
        if any(a['report'][k]!=b['report'][k] for k in ['events','summary']) or a['report']['inputs']['rule']!=b['report']['inputs']['rule']:raise ValueError('Shared rule changed')
    write_pack_reports(before,output/'before',overwrite=True);write_pack_reports(after,output/'after',overwrite=True)
    result={'before':before['summary'],'after':after['summary'],'shared_rule_results_unchanged':True,
        'new_profiles':{e['report']['rule']['logsource']['category']:e['report']['summary'] for e in after['rules'][len(BEFORE):]}}
    (output/'comparison.json').write_text(json.dumps(result,indent=2))
    return result,after

def main():
    p=argparse.ArgumentParser();p.add_argument('--public',action='store_true');args=p.parse_args()
    out=ROOT/'output/final-profiles-comparison'
    results={'synthetic':compare(ROOT/'samples/final_profiles/events.jsonl',ROOT/'samples/final_profiles/labels.json',out/'synthetic')[0]}
    if args.public:
        result,report=compare(original_public_input(),None,out/'original-public');results['original_public']=result
        rows=['# Unsupported log types after40 rules','','| Provider | Event ID | Remaining |','|---|---:|---:|']
        for family in report['inventory']:
            if family['no_applicable_rule']:rows.append(str(family))
        rows.append(f"| Total | | {report['summary']['no_applicable_rule']} |")
        (out/'uncovered-types.md').write_text('\n'.join(rows)+'\n')
    (out/'comparison.json').write_text(json.dumps(results,indent=2));print(json.dumps({k:v['after'] for k,v in results.items()}))
if __name__=='__main__':main()
