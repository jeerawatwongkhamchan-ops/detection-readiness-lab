# Detection Readiness Lab

Upload Windows logs in a local web workspace and explain detection decisions with HTML and JSON evidence.

**Experimental portfolio/research tool.** 40 fixed rule profiles and up to 64 rules per pack. Evaluation reads normalized JSONL. On Windows, `import-evtx` converts archived Sysmon Process Create (Event 1) or Process Access (Event 10) records to that format. Some rules provide lifecycle visibility. Rule matches report observed behavior and require investigation to establish intent.

![Report preview](docs/screenshots/pack-overview.png)

## Start here — no external dataset needed

**Windows x64:** Open [GitHub Releases](https://github.com/jeerawatwongkhamchan-ops/detection-readiness-lab/releases/latest), download `DetectionReadinessLab-Windows-x64.exe`, then double-click it. The EXE includes the Python runtime, rules, and web assets. The launcher checks for newer stable releases and verifies downloads using GitHub's SHA-256 digest. See the [Windows executable guide](docs/WINDOWS_EXE.md).

Download or clone this repository and open a terminal in its root folder. Python 3.10+ is required. Installation downloads the Python dependency. The workspace then runs locally in your browser.

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m detlab web
```

Linux/macOS:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m detlab web
```

The browser opens at **http://127.0.0.1:8765**. On Windows, after installation you can double-click **Open Web.cmd**. For a Git clone of the official repository on `main`, this launcher checks GitHub and applies compatible fast-forward updates before it opens the browser. Offline launches use the current checkout. To open without an update check, run `& '.\Open Web.cmd' --no-update` in PowerShell. Choose rules, drop a `.jsonl` file, and results appear automatically. For `.evtx`, choose Sysmon Event 1 or 10 and click evaluate. The sample button demonstrates the workflow with included data. Optional independent label files enable TP/TN/FP/FN per rule.

The workspace displays event filters, predicate traces, original records, a full HTML report and a JSON download. Only the latest successful report is retained in memory, so download JSON before evaluating another file or closing the server. CLI workflows below continue to generate persistent offline reports. See the [Thai web guide](docs/WEB_WORKSPACE.md).

These commands require a source checkout; the wheel contains the runtime and UI assets, while rules/samples/tools are supplied by the checkout or source archive. The server binds to the local loopback address. Use `--port 8766` if the default port is busy, or `--no-browser` to print the address without opening it.

The sample demonstration has16 synthetic events and2rules. Expected:12 source-covered,9 fully evaluated,3 without an applicable rule,1 unresolved source and4 incomplete events (including the unresolved source). Missing evidence and missing labels stay visible. Filter FP to inspect authorized activity; expand a row to see the predicates and original event.

## Choose the right workflow

| Workflow | Command after installation | Inputs | Output |
|---|---|---|---|
| Local web workspace | `python -m detlab web` | Drop JSONL or archived EVTX (Windows, Event 1/10) | In-browser analysis and JSON download |
| First demo | `python -m tools.run_demo` | Included synthetic samples | output/demo |
| Approved-activity FP stress set | `python -m tools.benign_benchmark` | Included 45 synthetic authorized scenarios | output/benign |
| 40-rule pack / six lifecycle examples | `python -m tools.compare_final_pack` | Included synthetic samples | output/final-profiles-comparison/synthetic |
| Optional public benchmark | `python -m tools.run_benchmark --fetch` | Downloads pinned public lab exports | output/public-benchmark |
| Import a Windows archive | `python -m detlab import-evtx --event-id 10 --input sample.evtx --output output/imported.jsonl` | Sysmon Event 10 or Event 1 (default) in archived EVTX on Windows | output/imported.jsonl |
| PowerShell FP/FN case study | `python -m tools.run_evtx_case` | Seven independently labeled synthetic Windows Event XML scenarios | output/evtx-case |
| LSASS FP/FN case study | `python -m tools.run_lsass_evtx_case` | Six independently labeled synthetic Sysmon Process Access scenarios | output/evtx-lsass-case |

Use the virtual environment's Python path shown above. The benign and benchmark tools regenerate their documented output folders. [Demo versus benchmark](docs/DEMO_AND_BENCHMARK.md) · [FP methodology](docs/BENIGN_VALIDATION.md).

Follow the Windows archive walkthrough for [PowerShell (Event 1)](docs/EVTX_POWERSHELL.md) or [LSASS (Event 10)](docs/EVTX_LSASS.md).

## Use your own normalized events

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate-pack --rules rules/powershell_encoded_v2.yml rules/lsass_access.yml --events samples/multi/events.jsonl --labels samples/multi/labels.json --output output/my-check
```

Replace the events file with UTF-8 JSONL. Each record needs a unique nonempty event_id, canonical source and **integer EventID**, plus the fields required by its profile. Omit `--labels` when independent ground truth is unavailable; matches still run and quality metrics become N/A. [Input and label contract](docs/PACK_FORMAT.md) · CLI help: `python -m detlab --help`.

## What the report means

- TRUE/FALSE/UNKNOWN per condition, including supplied values and source lines.
- TP/TN/FP/FN only for evaluated events with independent labels.
- Applicable-source coverage is separate from evaluation readiness and threat detection performance.
- HTML embeds the supplied evidence; review it before sharing. Nothing is uploaded by evaluation commands.

The pinned3,362-event public emulation benchmark currently has100% source coverage and3,334 evaluable events;28 remainUNKNOWN. It has no independent per-event attack/authorization labels, so it cannot establish production precision or FPR. [UNKNOWN analysis](docs/UNKNOWN_RECOVERY.md) · [Same-capture source search](docs/SOURCE_RECOVERY_SEARCH.md).

## Limits

40 narrowly defined profiles, including informational lifecycle rules. Several message parsers support restricted English renderings only. Evaluation limits are 64 rules per pack, 5,000 events per file and 10 MiB per input. Windows EVTX import selects one event ID per run, either Sysmon 1 or 10. Live collection, general Sigma, automatic cross-event correlation and script execution are outside the current scope. Use independently reviewed data before operational deployment.

## Verify and contribute

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m pip check
```

Tests and the synthetic demos do not need downloaded logs or prior output. Browser checks additionally need Node and Playwright. Run `node tests/workspace_browser.cjs` to test the upload workflow with Chrome, or set `DETLAB_BROWSER=chromium` for Playwright's installed Chromium. See the [verification guide](docs/RELEASE_VALIDATION.md). GitHub Actions targets Windows/Ubuntu andPython 3.10/3.14; local results and remotely executed CI results are reported separately.

[Contributing](CONTRIBUTING.md) · [MIT license](LICENSE) · [Changelog](CHANGELOG.md) · [Thai walkthroughs](docs/DEVELOPMENT_HISTORY.md#learn-the-code-thai-walkthroughs) · [Development history](docs/DEVELOPMENT_HISTORY.md)
