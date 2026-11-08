"""Optional pinned public benchmark. No previous output baseline required."""
import argparse,hashlib,json,urllib.request
from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports
from tools.compare_final_pack import AFTER,ROOT
from tools.compare_audit_pack import original_public_input
from tools.public_log_benchmark import main as prepare
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--fetch',action='store_true',help='Download public log data at pinned URLs; never execute it');args=p.parse_args()
    try:
        for entry in json.loads((ROOT/'tools/public_log_sources.json').read_text()):
            path=ROOT/'data/external'/entry['local']
            if args.fetch and not path.exists():
                with urllib.request.urlopen(urllib.request.Request(entry['url'],headers={'User-Agent':'Detection-Readiness-Lab'}),timeout=60) as response:raw=response.read(entry['bytes']+1)
                if len(raw)!=entry['bytes'] or hashlib.sha256(raw).hexdigest()!=entry['sha256']:raise ValueError('Pinned download verification failed: '+entry['local'])
                path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            if not path.exists():raise ValueError('Missing public input; run with --fetch: '+entry['local'])
            raw=path.read_bytes()
            if len(raw)!=entry['bytes'] or hashlib.sha256(raw).hexdigest()!=entry['sha256']:raise ValueError('Cached source verification failed: '+entry['local'])
        prepare()
        report=build_pack(AFTER,original_public_input());write_pack_reports(report,ROOT/'output/public-benchmark',overwrite=True)
        print(report['summary']);print(ROOT/'output/public-benchmark/report.html')
    except (OSError,ValueError) as error:p.error(str(error))
if __name__=='__main__':main()
