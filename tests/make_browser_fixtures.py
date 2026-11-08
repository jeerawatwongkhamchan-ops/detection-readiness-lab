import json
from pathlib import Path

from detlab.report import build_report, write_reports


ROOT = Path(__file__).resolve().parents[1]


def main():
    inputs = ROOT / "output/browser-inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    rule = ROOT / "rules/powershell_encoded.yml"
    events = ROOT / "samples/events.jsonl"
    labels = ROOT / "samples/labels.json"
    write_reports(build_report(rule, events, labels), ROOT / "output/demo", overwrite=True)
    write_reports(build_report(rule, events), ROOT / "output/no-labels", overwrite=True)
    empty = inputs / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    write_reports(build_report(rule, empty), ROOT / "output/empty", overwrite=True)
    hostile = inputs / "hostile.jsonl"
    payload = '<script>window.pwned=1</script><img src="https://example.invalid/leak" onerror="window.pwned=2">'
    event = json.loads(events.read_text(encoding="utf-8").splitlines()[0])
    event["User"] = payload
    event["note"] = "ภาษาไทย — @@SCRIPT@@ $script"
    event["CommandLine"] += " " + "x" * 1800
    hostile.write_text(json.dumps(event, ensure_ascii=False), encoding="utf-8")
    write_reports(build_report(rule, hostile), ROOT / "output/hostile", overwrite=True)
    print("Browser fixtures ready: demo, no-labels, empty, hostile")


if __name__ == "__main__":
    main()
