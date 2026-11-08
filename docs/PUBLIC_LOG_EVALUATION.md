# Public telemetry evaluation

Tested 2026-11-06 on Windows 11, Python 3.14.7. The unchanged starter rule was evaluated against recorded lab telemetry. No logged command or payload was executed. These are not verified organizational breach records.

## Sources

- [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets), MIT; commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`: Empire VBS launcher and PowerShell HTTP listener archives.
- [Splunk attack_data](https://github.com/splunk/attack_data), Apache-2.0; commit `c8af10d015d392fca97f9eb65181e9f06bc18e40`: `T1059.001/encoded_powershell/windows-sysmon.log`. Its scenario metadata describes manual generation in Attack Range.

Exact URLs, byte counts and SHA-256 hashes, including licenses and scenario metadata, are in `tools/public_log_sources.json`. The Splunk Git LFS media download matches its object hash. Extra explorer/padded variants downloaded during research were excluded.

The development adapter preserves native JSON fields; maps SourceName to source and Hostname to Computer; maps XML System and named EventData fields; and adds unique IDs. Image and CommandLine are not rewritten. Each record carries the original file/archive hash, member/payload hash and source line or XML record index/character offset. Native RecordNumber is retained. The report's raw_line refers to normalized JSONL, not original XML bytes. Original files remain in `data/external/`. This adapter supports these specific datasets, not arbitrary Windows exports.

## Baseline results

| Dataset | All events | Applicable and evaluated | Matches | Outside scope |
|---|---:|---:|---:|---:|
| OTRF Empire | 2,067 | 5 | 0 | 2,062 |
| OTRF HTTP listener | 110 | 0 | 0 | 110 |
| Splunk encoded PowerShell | 1,185 | 64 | 0 | 1,121 |
| Total | 3,362 | 69 | 0 | 3,293 |

All 69 applicable Sysmon EventID 1 records have the required fields; none is insufficient_data. This does not establish that collection was complete. Outside-scope records are not negatives or missed detections. The HTTP listener input has no applicable process-creation records.

OTRF native RecordNumber **251258** and Splunk native EventRecordID **33445** both show exact-basename powershell.exe with an **Image TRUE / CommandLine FALSE** outcome: their commands use `-enc`, whereas the rule requires literal `-EncodedCommand`. This demonstrates a command-spelling coverage gap. The rule was not tuned to these data.

There are no independent event labels in this run: scored=0, all quality metrics=N/A/null. Zero matches does not establish zero recall or 100% accuracy; do not call the 69 events FN or TN. Encoded execution alone does not prove malicious intent. The image suffix also admits 18 splunk-powershell.exe collector processes; they did not match the command predicate. This is a specificity concern for future testing, not 18 observed false alerts.

## Performance

One warm-up followed by seven build_report runs; medians below. Includes input reading, parsing, validation, evaluation and report model construction. Excludes download, normalization and HTML/JSON export. Local warm-cache measurements, not production throughput. Raw timing samples are in output/public-logs/benchmark.json.

| Dataset | Median build_report | One HTML+JSON export |
|---|---:|---:|
| OTRF Empire | 354.51 ms | 844.98 ms |
| OTRF HTTP listener | 26.39 ms | 60.70 ms |
| Splunk encoded | 121.88 ms | 302.49 ms |

Largest HTML: 22,934,179 bytes, about 23 MB. Chrome rendered all rows in four reports; N/A, native-ID search and evidence expansion passed, with no browser errors or external HTTP requests. One load-plus-DOM-check observation was 3.34 s for the largest report and 0.61 s for the 69-event scoped report; these are smoke timings, not repeated UI benchmarks. Pagination/virtualization and leaner evidence rendering remain future work.

## Reproduce

From the project directory, download pinned files (overwrites only the catalog-listed public files):

```powershell
$sources = Get-Content tools/public_log_sources.json -Raw | ConvertFrom-Json
foreach ($item in $sources) {
    $destination = Join-Path 'data/external' $item.local
    New-Item -ItemType Directory -Force -Path (Split-Path $destination) | Out-Null
    Invoke-WebRequest -Uri $item.url -OutFile $destination
}
.\.venv\Scripts\python.exe -m tools.public_log_benchmark
node tests/public_logs_browser.cjs
```

The benchmark verifies hashes/byte counts before parsing, then intentionally replaces its own output/public-logs reports. Retain upstream licenses alongside data. Browser checks require installed Chrome and the existing browser development dependencies. Downloads and generated reports are gitignored; catalog, adapter, tests and findings are reviewable on GitHub.

Start with **output/public-logs/process-creation/report.html**: 69 applicable events. The full per-dataset reports retain all other scope decisions. benchmark.json includes source hashes, counts, timings and per-condition evidence for the two reviewed executions.

## Completion status

The planned one-rule v1 implements CLI inspection, strict input validation, TRUE/FALSE/UNKNOWN predicates, readiness exclusions, independent-label TP/TN/FP/FN scoring with denominators/N/A, JSON export and offline HTML UI. Thai lessons, package artifacts and CI configuration exist. Current source-tree verification passes **94 tests** (90 core + 4 adapter); four real-data Chrome reports pass. CI has not run remotely and GitHub publication has not occurred. Existing wheel artifacts contain the core app; this benchmark is a source-tree development tool.

External-data validation is demonstrated; production detection quality remains unestablished. Next priorities: independently review/label events including representative benign activity, add regression fixtures for -enc and image specificity, then compare versions against held-out cases. Full Sigma, correlation rules, live ingestion, web upload/analyze and production-scale performance are beyond v1. Completion is stated against this scope, not an arbitrary percentage.
