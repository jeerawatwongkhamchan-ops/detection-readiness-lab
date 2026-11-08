"""Read-only search-candidate audit. Never substitute a different capture or execute logs."""
import argparse,hashlib,io,json,urllib.request,zipfile
from pathlib import Path
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.compare_final_pack import AFTER,ROOT
from tools.compare_audit_pack import original_public_input
PAYLOAD_SHA='d569bc556907e23acf638b762c0acfbbecba016b6b2e07a86356151a799b661c'
ZIP_SHA='812da270cf8cda6f1948fb6275410f15dc1794d0bd6b623c9c25b2518285019c'
MEMBER='empire_launcher_vbs_2020-09-04160940.json'
SOURCES=[
 ('gft-capture.jsonl','https://raw.githubusercontent.com/cnnrshd/gft/a033153523b6393202155dedf1a71de053676741/test_data/'+MEMBER,PAYLOAD_SHA,None),
 ('historical.zip','https://raw.githubusercontent.com/OTRF/Security-Datasets/a6fe8f04fc78bf2cf45203b1e97a662476f90d7f/datasets/small/windows/execution/host/empire_launcher_vbs.zip',ZIP_SHA,MEMBER),
 ('earliest.zip','https://raw.githubusercontent.com/OTRF/Security-Datasets/57d8ab231b942c8528b1a9a4adc7ee21d9df86d8/datasets/small/windows/execution/empire_launcher_vbs.zip',ZIP_SHA,MEMBER),
]
MAX_BYTES=10*1024*1024

def identity(e):
    host=e.get('Computer',e.get('Hostname'))
    if 'Computer' in e and 'Hostname' in e and e['Computer']!=e['Hostname']:raise ValueError('Host aliases conflict')
    if any(not isinstance(v,str) or not v for v in [e.get('SourceName'),host,e.get('EventTime')]):raise ValueError('Incomplete source/host/time')
    if type(e.get('EventID')) is not int or type(e.get('RecordNumber')) is not int:raise ValueError('Typed event/record ID required')
    return e['SourceName'],e['EventID'],host,e['RecordNumber'],e['EventTime']

def unique_match(original,candidates):
    try:key=identity(original)
    except ValueError:return None
    matches=[]
    for candidate in candidates:
        try:
            if identity(candidate)==key:matches.append(candidate)
        except ValueError:continue
    if len(matches)!=1:return None
    candidate=matches[0]
    adapter={'event_id','source','external_provenance','Computer'}
    if any(original[k]!=candidate[k] for k in original.keys() & candidate.keys() if k not in adapter):return None
    return candidate

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--fetch',action='store_true',help='Download only the three pinned log candidates')
    p.add_argument('--before',type=Path,default=ROOT/'output/unknown-recovery/after/report.json');args=p.parse_args()
    before=json.loads(args.before.read_text(encoding='utf-8'));folder=ROOT/'data/external/recovery-search';folder.mkdir(exist_ok=True)
    unknown=[e for e in before['events'] if e['incomplete_rule_ids']];sources=[];per_event={e['event_id']:[] for e in unknown}
    for name,url,expected,member in SOURCES:
        path=folder/name
        if args.fetch:
            with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'Detection-Readiness-Lab-source-audit'}),timeout=45) as response:raw=response.read(MAX_BYTES+1)
            if len(raw)>MAX_BYTES:raise ValueError('Candidate too large')
            if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Pinned source hash differs')
            path.write_bytes(raw)
        raw=path.read_bytes()
        if len(raw)>MAX_BYTES or hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Source verification failed')
        payload=raw
        if member:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                if archive.getinfo(member).file_size>MAX_BYTES:raise ValueError('ZIP payload too large')
                payload=archive.read(member)
        if hashlib.sha256(payload).hexdigest()!=PAYLOAD_SHA:raise ValueError('Unexpected capture payload')
        rows=[json.loads(line) for line in payload.decode('utf-8-sig').splitlines() if line.strip()]
        sources.append({'url':url,'local':str(path),'sha256':expected,'bytes':len(raw),'member':member,'payload_sha256':PAYLOAD_SHA,'byte_identical_to_existing_capture':True})
        for e in unknown:
            candidate=unique_match(e['raw_event'],rows)
            field='Message' if e['raw_event']['EventID']==800 else 'PipeName'
            usable=bool(candidate and isinstance(candidate.get(field),str) and candidate[field].strip() and candidate[field] not in ['&lt;Anonymous Pipe&gt;','<Anonymous Pipe>'])
            per_event[e['event_id']].append({'source':name,'unique_identity_match':candidate is not None,'required_field':field,'usable_additional_value':usable,'value_present':candidate is not None and field in candidate})
            if usable:raise ValueError('Unexpected additional evidence requires explicit per-record review; no automatic substitution')
    events=original_public_input();after=build_pack(AFTER,events)
    if before['inputs']['events']!=after['inputs']['events'] or before['summary']!=after['summary']:raise ValueError('Baseline or runtime outcomes changed')
    if len(before['rules'])!=len(after['rules']):raise ValueError('Rule population changed')
    for a,b in zip(before['rules'],after['rules']):
        if a['report']['events']!=b['report']['events'] or a['report']['summary']!=b['report']['summary']:raise ValueError('Per-rule evidence/outcomes changed')
    out=ROOT/'output/source-recovery';out.mkdir(exist_ok=True)
    write_pack_reports(after,out/'after',overwrite=True)
    result={'before':before['summary'],'after':after['summary'],'sources':sources,'event_audit':per_event,'accepted_enrichments':0,'raw_events_and_outcomes_unchanged':True,'search_scope':'OTRF current tree, published metadata, three historical paths and an independently hosted copy; no same-capture EVTX located in checked sources, not proof none exists elsewhere.'}
    (out/'comparison.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    lines=['# Same-capture source recovery search','','Recovered events: 0. All three alternate payloads are byte-identical.','','| Candidate | SHA-256 | Additional usable evidence |','|---|---|---:|']
    lines += [f"| [{s['local'].split(chr(92))[-1]}]({s['url']}) | {s['sha256']} | 0 |" for s in sources]
    lines += ['','Per-event matching checks provider, typed EventID, exact host/record/time and conflicts in overlapping native fields. No neighbouring-event fill or cross-capture substitution.','',f"Evaluated: {after['summary']['evaluated_events']}; UNKNOWN: {after['summary']['incomplete_events']}; input events: {after['summary']['total']}."]
    (out/'search-report.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print(json.dumps({'sources':len(sources),'unknown_checked':len(unknown),'accepted_enrichments':0,'before':result['before'],'after':result['after']}))
if __name__=='__main__':main()
