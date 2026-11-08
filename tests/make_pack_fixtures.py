import json
from pathlib import Path

from detlab.pack import build_pack
from detlab.pack_export import write_pack_reports

ROOT = Path(__file__).resolve().parents[1]
RULES = [ROOT / "rules/powershell_encoded_v2.yml", ROOT / "rules/lsass_access.yml"]


def main():
    inputs = ROOT / "output/pack-inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    events = ROOT / "samples/multi/events.jsonl"
    write_pack_reports(build_pack(RULES, events, ROOT / "samples/multi/labels.json"), ROOT / "output/multi-demo", overwrite=True)
    empty = inputs / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    write_pack_reports(build_pack(RULES, empty), ROOT / "output/pack-empty", overwrite=True)
    original = [json.loads(line) for line in events.read_text(encoding="utf-8").splitlines()]
    large = inputs / "pages.jsonl"
    rows = [{**r, "event_id": f"batch-{i}-{r['event_id']}"} for i in range(8) for r in original]
    large.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    write_pack_reports(build_pack(RULES, large), ROOT / "output/pack-pages", overwrite=True)
    hostile = inputs / "hostile.jsonl"
    payload = '<script>window.pwned=1</script><img src="https://example.invalid/leak" onerror="window.pwned=2">'
    hostile.write_text(json.dumps({"event_id": payload, "source": payload, "EventID": 22,
        "note": "ภาษาไทย " + "X" * 4000}), encoding="utf-8")
    write_pack_reports(build_pack(RULES, hostile), ROOT / "output/pack-hostile", overwrite=True)
    typed = inputs / "typed.jsonl"
    typed.write_text("".join(json.dumps({"event_id": name, "source": "Microsoft-Windows-Sysmon", "EventID": value,
        "TargetImage": "lsass.exe", "GrantedAccess": "0x10"}) + "\n" for name, value in [("INTEGER", 10), ("FLOAT", 10.0)]), encoding="utf-8")
    write_pack_reports(build_pack(RULES, typed), ROOT / "output/pack-types", overwrite=True)
    print("Pack browser fixtures: multi-demo, pack-empty, pack-pages, pack-hostile, pack-types")


if __name__ == "__main__":
    main()
