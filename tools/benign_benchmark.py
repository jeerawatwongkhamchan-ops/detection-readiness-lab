"""Measure per-rule false alerts on explicitly authorized synthetic scenarios."""
import json
from detlab.inputs import load_rule
from detlab.detection import source_contract
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.compare_final_pack import AFTER,ROOT
def main():
    folder=ROOT/'samples/benign';scenarios=json.loads((folder/'scenarios.json').read_text())
    events=[json.loads(line) for line in (folder/'events.jsonl').read_text().splitlines()]
    labels={}
    for path in AFTER:
        rule=load_rule(path);contract=source_contract(rule)
        labels[rule['id']]={e['event_id']:{'expected_positive':False,'source':scenarios[e['event_id']]['provenance'],'rationale':scenarios[e['event_id']]['approval']+'; '+scenarios[e['event_id']]['purpose']} for e in events if e['source']==contract['source'] and e['EventID']==contract['EventID']}
    out=ROOT/'output/benign';out.mkdir(parents=True,exist_ok=True);label_path=out/'labels.json';label_path.write_text(json.dumps(labels,indent=2))
    report=build_pack(AFTER,folder/'events.jsonl',label_path);write_pack_reports(report,out,overwrite=True)
    rows=[]
    for entry in report['rules']:
        child=entry['report'];m=child['summary']['confusion_matrix'];den=m['FP']+m['TN']
        rows.append({'rule':child['rule']['title'],'FP':m['FP'],'TN':m['TN'],'scored_negatives':den,'scenario_false_alert_fraction':m['FP']/den if den else None})
    summary={'provenance':'Synthetic authorized scenarios, not production FPR','pack':report['summary'],'per_rule':rows}
    (out/'summary.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary))
if __name__=='__main__':main()
