"""Offline checkout demo; no external logs or cached baseline required."""
import argparse
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.compare_final_pack import ROOT
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--overwrite',action='store_true');a=p.parse_args()
    rules=[ROOT/'rules/powershell_encoded_v2.yml',ROOT/'rules/lsass_access.yml']
    report=build_pack(rules,ROOT/'samples/multi/events.jsonl',ROOT/'samples/multi/labels.json')
    write_pack_reports(report,ROOT/'output/demo',overwrite=a.overwrite)
    print(report['summary']);print(ROOT/'output/demo/report.html')
if __name__=='__main__':main()
