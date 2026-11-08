"""Compare frozen pre-change evidence to current40 rules on pinned input bytes."""
import argparse,json,hashlib,zipfile
from pathlib import Path
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.compare_final_pack import AFTER,ROOT
from tools.compare_audit_pack import original_public_input

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--before',type=Path,default=ROOT/'output/final-profiles-comparison/original-public/after/report.json')
    args=p.parse_args();before=json.loads(args.before.read_text(encoding='utf-8'));events=original_public_input()
    after=build_pack(AFTER,events);out=ROOT/'output/unknown-recovery';out.mkdir(parents=True,exist_ok=True)
    if before['inputs']['events']!=after['inputs']['events']:raise ValueError('Baseline events snapshot differs')
    if len(before['rules'])!=len(after['rules']) or before['summary']['total']!=after['summary']['total']:raise ValueError('Comparison dimensions changed')
    unknown_ids={e['event_id'] for e in before['events'] if e['incomplete_rule_ids']}
    changes=[];audit=[]
    for a,b in zip(before['rules'],after['rules']):
        if a['report']['rule']['id']!=b['report']['rule']['id']:raise ValueError('Rule order changed')
        if len(a['report']['events'])!=len(b['report']['events']):raise ValueError('Per-rule event population changed')
        for x,y in zip(a['report']['events'],b['report']['events']):
            if x['event_id']!=y['event_id'] or x['raw_event']!=y['raw_event']:raise ValueError('Raw evidence changed')
            if (x['matched'],x['status'])!=(y['matched'],y['status']):
                if x['status']!='insufficient_data':raise ValueError('Previously conclusive decision changed')
                changes.append({'event_id':x['event_id'],'rule':b['report']['rule']['title'],'before':x,'after':y})
            if x['event_id'] in unknown_ids and x['status']=='insufficient_data':audit.append({'event_id':x['event_id'],'rule':b['report']['rule']['title'],'before_missing':x['missing_fields'],'before_invalid':x['invalid_fields'],'after_status':y['status'],'after_matched':y['matched'],'after_missing':y['missing_fields'],'after_invalid':y['invalid_fields'],'checks':y['checks']})
    write_pack_reports(after,out/'after',overwrite=True)
    # Preserve original before report HTML/JSON for review without regenerating it with changed code.
    result={'before':before['summary'],'after':after['summary'],'input_sha256':after['inputs']['events']['sha256'],'changes':changes,'audit':audit,'conclusive_decisions_unchanged':True,'raw_events_unchanged':True}
    payload=zipfile.ZipFile(ROOT/'data/external/otrf/empire_launcher_vbs.zip').read('empire_launcher_vbs_2020-09-04160940.json')
    rows=payload.splitlines();verified=[]
    for e in before['events']:
        raw=e['raw_event']
        if e['event_id'] in unknown_ids and raw.get('EventID')==800 and 'Message' not in raw:
            provenance=raw['external_provenance']
            if hashlib.sha256(payload).hexdigest()!=provenance['payload_sha256']:raise ValueError('Original payload hash differs')
            source=json.loads(rows[provenance['original_line']-1]);assert 'Message' not in source
            verified.append({'event_id':e['event_id'],'original_line':provenance['original_line'],'ERROR_EVT_UNRESOLVED':source.get('ERROR_EVT_UNRESOLVED')})
    result['missing_message_verified_in_original']=verified
    (out/'comparison.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps({'before':result['before'],'after':result['after'],'changed_ids':[c['event_id'] for c in changes],'missing_original':len(verified)}))
if __name__=='__main__':main()
