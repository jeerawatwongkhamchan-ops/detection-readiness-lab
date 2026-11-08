# Detection Readiness Lab

An offline detection QA tool that explains **what matched, what was missed, and what could not be evaluated**. Inventory normalized logs, route events to documented rule profiles, compare independent per-rule ground truth, and export traceable HTML and JSON.

![Offline evaluation report](../docs/screenshots/report-overview.png)

![Log inventory and rule coverage](../docs/screenshots/pack-overview.png)

## What it does

- Preserves per-condition expected/actual values and TRUE / FALSE / UNKNOWN results.
- Separates unsupported rules, out-of-scope sources, incomplete data and missing ground truth.
- Reports TP/TN/FP/FN, precision, recall, F1, false positive/negative rates and explicit denominators.
- Produces a searchable, filterable **single-file offline HTML report** with expandable evidence and a **schema-versioned JSON report** for other tools.
- Retains raw source lines, original event context, label provenance and SHA-256 hashes of the exact input snapshots.
- Protects source files and existing exports; rejects duplicate keys, non-finite JSON numbers and excessive input.
- Inventories every event by provider/type and distinguishes applicable rules, unsupported types and unresolved source context.
- Evaluates a pack of up to 64 distinct rules with per-rule labels; unique-event coverage never double-counts events.
- Includes encoded PowerShell and LSASS ProcessAccess with memory-read-right rules, with explicit authorized-activity false positives.

This is a deliberately scoped learning/portfolio project, not a full Sigma engine or SIEM. Local Detlab operators are explicitly documented. Original single-rule commands and fixtures are preserved; the multi-rule demo runs from a clean checkout without external downloads.

## Multi-rule demo (v0.2.0)

After the Python environment setup below, run from this checkout:

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate-pack --rules rules/powershell_encoded_v2.yml rules/lsass_access.yml --events samples/multi/events.jsonl --labels samples/multi/labels.json --output output/multi-demo
```

Open `output/multi-demo/report.html`. Search/filter every input event, then open each rule's evidence report. A repeat run requires `--overwrite`. Omit `--labels` for unknown-ground-truth data; matches still run and quality metrics become N/A.

The synthetic demo has 16 events: 12 confirmed covered, 3 with no applicable rule and 1 unresolved source. LSASS's authorized scanner intentionally remains a false positive. [Thai walkthrough](../lessons/09-multiple-rules-and-lsass.md) · [Pack JSON and label format](../docs/PACK_FORMAT.md) · [Implementation contract](../docs/MULTI_RULE_PLAN.md).

## Registry Run/RunOnce (v0.3.0)

Add [registry_run.yml](../rules/registry_run.yml) as the third rule. It targets Sysmon13 SetValue in explicitly supported Run/RunOnce value paths, including declared user/machine and 32-bit views. Event12 create/delete remains out of scope; ambiguous key/value boundaries stay UNKNOWN. Authorized setup/updaters intentionally remain visible FPs.

```powershell
.\.venv\Scripts\python.exe -m tools.compare_registry_pack
```

Open `output/registry-comparison/synthetic/after/report.html`; the sibling before report uses the original two rules. The demo runs without public downloads. [Lesson 10 explains the code, FP cases and public-data reproduction](../lessons/10-registry-run.md). On the original 3,362 public lab events, covered/evaluated events increase 1,475 → 1,604 (+129), with no new Registry matches; a separate pinned 657-event Registry lab adds one unscored match. Public quality metrics remain N/A.

## Security Audit Log clearing (v0.4.0)

Add [audit_log_clear.yml](../rules/audit_log_clear.yml) as the fourth rule. It uses the canonical Microsoft-Windows-Eventlog provider, integer1102 and exact Security channel. Actor fields are optional context; administrator names are not automatic exceptions. Other IDs, missing channel and source aliases are handled explicitly rather than guessed.

```powershell
.\.venv\Scripts\python.exe -m tools.compare_audit_pack
```

Open `output/audit-comparison/synthetic/after/report.html`; before uses the original three rules. The network-free demo intentionally exposes approved-maintenance/exercise FPs and injected wrong-channel negative controls. [Lesson 11 explains implementation, label policy and reproduction](../lessons/11-audit-log-clear.md). On the original 3,362 records, coverage/evaluation increases 1,604 → 1,605 with one unscored Audit match. No-label quality remains N/A.

## Quick start — Windows PowerShell

From the project folder, use Python 3.10+:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded.yml --events samples/events.jsonl --labels samples/labels.json --output output/demo
```

Open `output/demo/report.html` in a browser. The matching structured data is in `output/demo/report.json`. Node and a running web server are not required. Once installed, `.\.venv\Scripts\detlab.exe` is also available as a command.

Use a different output folder to keep an earlier run, or explicitly add `--overwrite`. Output must not replace an input file. Ordinary write failures roll back the report pair; power loss/process termination is not a cross-file transaction. Non-overwrite publication requires hard-link support (for example NTFS/ext4).

Linux/macOS equivalent:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m detlab evaluate --rule rules/powershell_encoded.yml --events samples/events.jsonl --labels samples/labels.json --output output/demo
```

Locally verified on Windows / Python 3.14.7 / Chrome. The CI configuration targets Windows and Ubuntu with Python 3.10 and 3.14; remote CI has not been run until this project is uploaded to a repository.

## Expected demo result

| Event | Rule result | Independent truth | Assessment |
|---|---|---|---|
| E-001 | Match | Positive | TP |
| E-002 | No match | Negative | TN |
| E-003 | Match | Authorized activity / negative | FP |
| E-004 | No match | Positive script-file scenario | FN |
| E-005 | Incomplete: CommandLine missing | Positive | Excluded |
| E-006 | Match | Unknown | Excluded |

Six input events, five evaluated, four scored. TP/TN/FP/FN are each 1; precision, recall, F1, FPR and FNR are each 50%. These fixtures test program behavior, **not production detection effectiveness**. Ground truth is defined independently in [SCENARIOS.md](../samples/SCENARIOS.md).

## CLI

```powershell
.\.venv\Scripts\python.exe -m detlab inspect --events samples/events.jsonl
.\.venv\Scripts\python.exe -m detlab inspect-rule --rule rules/powershell_encoded.yml
.\.venv\Scripts\python.exe -m detlab inspect-labels --events samples/events.jsonl --labels samples/labels.json
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded.yml --events samples/events.jsonl
```

`--labels` and `--output` are optional for `evaluate`. Without ground truth, detections still run but quality metrics are N/A. Exit codes: 0 success (including matches), 2 invalid input/unsupported rule/usage/output conflict, 1 I/O failure. `--overwrite` requires `--output`.

The same exit-code and overwrite policy applies to `evaluate-pack`, whose labels are keyed first by rule ID, then event ID. Flat legacy labels are deliberately rejected by the pack command. Supported profiles are selected from explicit files; unsupported Sigma syntax is rejected, not skipped.

## Supported scope and input format

The two process-creation profiles require `logsource: {product: windows, category: process_creation, service: sysmon}`. The preserved legacy profile is:

```yaml
detection:
  selection_image:
    Image|endswith: powershell.exe
  selection_commandline:
    CommandLine|contains: '-EncodedCommand'
  condition: selection_image and selection_commandline
```

Values may be changed, but must be nonempty literal strings without `*` or `?`. Comparisons are case-insensitive substring/suffix checks. OR/NOT/regex, lists, extra selectors/filters and different logsources are rejected by `evaluate`. `inspect-rule` only parses basic structure and does not promise engine support.

The optional [v2 rule](../rules/powershell_encoded_v2.yml) uses exact local Detlab operators `Image|win_basename: powershell.exe` and `CommandLine|powershell_encoded_switch: EncodedCommand` together under the same AND condition. These are **not standard Sigma modifiers**. This fixed profile recognizes startup -enc/-EncodedCommand and exact executable basenames, stops at script/command bodies and marks unsupported syntax UNKNOWN. Arbitrary values and mixed profiles are rejected. See [contract](../docs/RULE_V2.md) and [measured comparison](../docs/RULE_COMPARISON.md).

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded_v2.yml --events samples/comparison/events.jsonl --labels samples/comparison/labels.json --output output/v2
```

Events are UTF-8 JSONL objects with unique nonempty `event_id`. The normalized source contract is `source="Microsoft-Windows-Sysmon"` and **integer** `EventID=1`. Actual `Image` and `CommandLine` must be nonempty strings for complete evaluation. Other fields are preserved as evidence. This project does not parse EVTX or collect live telemetry.

The LSASS process_access profile requires integer EventID 10, nonempty TargetImage and a valid GrantedAccess. Its two local selectors are `TargetImage|win_basename` and `GrantedAccess|bitmask_any`; the shipped rule uses lsass.exe and 0x0010 (PROCESS_VM_READ). Masks accept unsigned 32-bit integers or 0x-prefixed hex strings. A granted read right does not prove memory reading, dumping, maliciousness or authorization. SourceImage is retained as investigation context. See the walkthrough for exact scope and false-positive cases.

The fixed registry_set profile requires integer EventID13, `TargetObject|registry_run_value: Run/RunOnce` and `EventType|equals: SetValue`. It parses case-insensitive path components without executing or writing Registry data. Image/Details are optional investigation context. Value names can contain backslashes, so ambiguous flattened paths are UNKNOWN. A value write does not prove execution or malicious persistence. This is a local Detlab profile, not general Sigma support.

The fixed audit_log_clear profile uses `{product: windows, category: audit_log_clear, service: security}`, canonical `source=Microsoft-Windows-Eventlog`, integer1102 and Channel Security. Explicit EventID/Channel equals predicates form the AND condition. Missing actor fields do not erase valid source/channel evidence; no actor is inferred from Message. This detects a recorded clear signal, not malicious intent or authorization.

Ground truth is a JSON object keyed by event ID. Each entry requires boolean `expected_positive`, nonempty `source` and `rationale`. Omitted entries mean **unknown**, not negative. Unknown IDs and duplicate keys are rejected. Example inputs are in [samples](../samples).

Any unknown required detection field blocks a final match decision, including FALSE + UNKNOWN: this is an explicit readiness policy. Known provider/event-type mismatch yields not-applicable before detection. Missing/invalid source context is separate from confirmed applicability. Only evaluated events with known labels enter the confusion matrix. Undefined ratios use JSON null / N/A, never a fabricated zero.

Limits: 10 MiB per input, 5,000 events, 64 nesting levels. The HTML is offline and embeds supplied evidence; review/redact reports before sharing them. No input or report content is uploaded.

## Verification

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m pip check
```

Optional browser checks (Node 24+ and installed Chrome):

```powershell
npm.cmd ci --prefix tools/browser --ignore-scripts
.\.venv\Scripts\python.exe -m tests.make_browser_fixtures
node tests/browser.cjs
```

Browser checks cover filters/search, matrix navigation, expandable evidence, keyboard interaction, four viewport widths, axe accessibility, undefined metrics, empty input and inert hostile log text. Python tests cover data/scoring boundaries, snapshot identity, output protection and rollback. See [validation](../docs/VALIDATION.md) for the recorded local results and [quality decisions](../docs/QUALITY.md).

To build locally, install `requirements-dev.txt`, then run `python -m build`. Runtime dependency: PyYAML 6.0.3. Browser/build/audit tools are development-only. License: [MIT](../LICENSE).

## Learn the code (Thai walkthroughs)

- `detlab/__main__.py` — จุดเริ่มโปรแกรมและการรับ option ผ่าน Terminal
- `detlab/__init__.py` — หมายเลขเวอร์ชันของโปรแกรม
- `detlab/inputs.py` — อ่าน Log และตรวจโครงสร้างโดยเก็บเลขบรรทัด
- `detlab/detection.py` — ตรวจขอบเขตกฎและประเมินแต่ละเงื่อนไขพร้อมหลักฐาน
- `detlab/scoring.py` — จัดประเภทและคำนวณ metric/coverage พร้อมตัวหาร
- `detlab/report.py` — ประกอบข้อมูลกลาง Snapshot/Hash และส่งออกอย่างระมัดระวัง
- `detlab/rendering.py` และ `detlab/templates/` — HTML/CSS/JavaScript ของรายงาน offline
- `samples/events.jsonl` — ตัวอย่าง 6 เหตุการณ์ที่เขียนขึ้นสำหรับเรียน
- `samples/SCENARIOS.md` — ที่มาและเจตนาของแต่ละสถานการณ์
- `samples/labels.json` — คำตอบอ้างอิงของ E-001 ถึง E-005 โดยตั้งใจไม่กำหนดคำตอบให้ E-006
- `tests/test_cli.py` — รัน CLI จริงเพื่อตรวจ help, version และคำสั่งที่ไม่รองรับ
- `tests/test_inputs.py` — ตรวจการอ่านข้อมูลและข้อผิดพลาด
- `tests/test_rules.py` — ตรวจการอ่านกฎและข้อผิดพลาด YAML
- `tests/test_labels.py` — ตรวจคำตอบอ้างอิงและ ID ที่เชื่อมกับ Log
- `tests/test_detection.py` — ตรวจผลจับคู่ ความพร้อม แหล่งข้อมูล และขอบเขต engine
- `rules/powershell_encoded.yml` — กฎตัวอย่างที่เขียนขึ้นสำหรับโปรเจกต์
- `requirements.txt` — เวอร์ชัน dependency ที่ใช้
- `lessons/01-cli.md` — คำอธิบายโค้ดและแบบฝึกหัดแรก
- `lessons/02-log-files.md` — อ่าน Log และเรียน list/dict, loop, JSON และข้อผิดพลาด
- `lessons/03-yaml-rules.md` — อ่านกฎ YAML, nested dict และความต่างระหว่างอ่านกฎกับประเมินกฎ
- `lessons/04-ground-truth.md` — คำตอบอ้างอิง, boolean, set และการแยกไม่ทราบคำตอบออกจาก negative
- `lessons/05-evaluate-rule.md` — ประเมินกฎจริงและอธิบายผล TRUE/FALSE/UNKNOWN รายเงื่อนไข
- [บทที่ 6: คะแนน](../lessons/06-scoring.md)
- [บทที่ 7: รายงาน](../lessons/07-reports.md)
- [บทที่ 8: แผนที่โค้ดและการทดสอบ](../lessons/08-testing-and-project-map.md)
- [รูปแบบ JSON สำหรับนำไปใช้ต่อ](../docs/REPORT_FORMAT.md)

## Next directions

Current v0.35.1 improves evidence readiness without changing raw logs. Original3362 evaluated3330→3334(99.17%),UNKNOWN32→28;sourcecoverage100% unchanged. Recover4:explicitFile/nonRegistry filename,2complete non-New-Object pipelines,1bareCRonlyinunusedbody. Remaining26Message absent in pinned original plus2anonymous pipe placeholders. Previously conclusive decisions unchanged;no public ground-truth/FP claim. [Thai lesson43](../lessons/43-unknown-recovery.md), [audit contract](../docs/UNKNOWN_RECOVERY.md). Preserve pre-change baseline for `python -m tools.unknown_readiness_audit`.

Historical v0.35.0 adds six fixed lifecycle/listener profiles,40 rules total. Original3362 sourcecoverage100%,evaluated3330(99.05%),unsupported0,UNKNOWN32 unchanged. Six unscored matches are not six confirmed attacks; no production detection-rate claim. English message profiles deliberately narrow. Run `python -m tools.compare_final_pack` (optional prepared `--public`). [Thai lesson42](../lessons/42-final-six-profiles.md).64cap retained.

Historical v0.34.0 adds PowerShell4104 literal WebClient/DownloadData co-occurrence in supplied script-block text. Original3362 covered3356/evaluated3324/remaining6/UNKNOWN32;1unscoredmatch. Comments/strings also match; no AST/invocation/download-success inference or fragment reassembly. Old33 unchanged;64cap retained. Run `python -m tools.compare_scriptblock_pack` (optional prepared `--public`). [Thai lesson41](../lessons/41-scriptblock-download.md).

Historical v0.33.0 raises pack capacity to64 and adds Security4670 Token-object permission-change context. Original3362 covered3355/evaluated3323/remaining7/UNKNOWN32;one unscoredsvchostTokenmatch. RawOldSd/NewSd are not effective-access/elevation/auth evaluation. Old32 unchanged;cap expansion alone adds no coverage. Run `python -m tools.compare_permissions_pack` (optional prepared `--public`). [Thai lesson40](../lessons/40-capacity-and-token-permissions.md).

Historical v0.32.0 adds Security4627 exact Administrators SID in recorded group-list segments. Original3362 covered3354/evaluated3322/remaining8/UNKNOWN32;2unscoredSYSTEMSIDmatches. Strict wrappedSID syntax/full-list validation, no group-change/effective-access/elevation/auth inference. Raw fragment counters do not establish completeness; nonmatch describes supplied segment only. Old31 unchanged;32cap retained and now full. Run `python -m tools.compare_membership_pack` (optional prepared `--public`). [Thai lesson39](../lessons/39-admin-membership.md).

Historical v0.31.0 adds Security4634 Network type3 session-end context. Original3362 covered3352/evaluated3320/remaining10/UNKNOWN32;2unscoredSYSTEMSIDmatches. Raw target identity/logon/time, no providerPID or identity fallback. Not user-initiated logoff/all-session closure/tasksuccess/auth proof; correlation requires host/boot interval. Old30 unchanged;32cap retained. Run `python -m tools.compare_logoff_pack` (optional prepared `--public`). [Thai lesson38](../lessons/38-network-logoff.md).

Historical v0.30.0 adds Security4689 script-host exit context with raw Status/subject/logon evidence. Original3362 covered3350/evaluated3318/remaining12/UNKNOWN32;1unscoredWScriptmatch/1Whoaminonmatch. Exit status is application-specific, not task success/auth proof. May overlap Sysmon5 descriptions of same process exit. Old29 unchanged;32cap retained. Run `python -m tools.compare_security_termination_pack` (optional prepared `--public`). [Thai lesson37](../lessons/37-security-termination.md).

Historical v0.29.0 adds Security4624 typed Network logon3 context. Original3362 covered3348/evaluated3316/remaining14/UNKNOWN32, two unscored loopback/SYSTEMSID matches. Target identity/logon separate from reporting subject; endpoint/token raw. No remote-origin/lateral-movement/application-access/authorization inference. Old28 unchanged;32cap retained. Run `python -m tools.compare_network_logon_pack` (optional prepared `--public`). [Thai lesson36](../lessons/36-network-logon.md).

Historical v0.28.0 adds Sysmon5 script-host process termination context. Original3362 covered3346/evaluated3314/remaining16/UNKNOWN32;1unscoredWScriptmatch/1Whoaminonmatch. Ordinary script completion can match; no killer identity, forced termination, exit status or task success inference. Old27 unchanged;32cap retained. Run `python -m tools.compare_termination_pack` (optional prepared `--public`). [Thai lesson35](../lessons/35-script-termination.md).

Historical v0.27.0 adds Sysmon17 script-host named-pipe creation. Original3362 covered3344/evaluated3312/remaining18/UNKNOWN32. One unscored PSHost match, one anonymous placeholder UNKNOWN, no HTML decoding. Ordinary IPC can match; no client connection/impersonation/transfer/C2 inference. Old26 unchanged;32cap retained. Run `python -m tools.compare_pipe_create_pack` (optional prepared `--public`). [Thai lesson34](../lessons/34-pipe-create.md).

Historical v0.26.0 adds restricted English PowerShell600 provider-start encoded host context. Original3362 covered3342/evaluated3311/remaining20/UNKNOWN31. Six unscored matches share one HostId, not six new launches/incidents. Strict metadata/prefix agreement and duplicate rejection; extraction line retained. No decoding/execution/authenticity or success inference. Old25 unchanged;32cap retained. Run `python -m tools.compare_provider_pack` (optional prepared `--public`). [Thai lesson33](../lessons/33-provider-start.md).

Historical v0.25.0 adds Security4672 monitored special privileges assigned to a new logon. Original3362 covered3336/evaluated3305/remaining26/UNKNOWN31, two unscored matches. Routine SYSTEM/service/admin logons may match; no token enablement, actual use, policy change or unauthorized elevation inference. Old24 unchanged;32-rule cap retained. Run `python -m tools.compare_logon_pack` (optional prepared `--public`). [Thai lesson32](../lessons/32-special-logon.md).

Historical v0.24.0 adds Sysmon23 script deletion in declared user/Temp paths. Original3362 covered3334/evaluated3303/remaining28/UNKNOWN31. Two unscored matches have policy-test filenames, so routine cleanup FP remains a material limitation. No execution/anti-forensics/archive recoverability inference. Old23 unchanged;32-rule cap retained. Run `python -m tools.compare_delete_pack` (add `--public` with prepared inputs). [Thai lesson31](../lessons/31-script-file-delete.md).

Historical v0.23.0 adds Security4658 script-host handle-closure visibility. Original3,362 records: covered3,109→3,332 (99.11%), evaluated3,078→3,301 (98.19%), remaining253→30, UNKNOWN31 unchanged. New223 evaluated:85 unscored matches (PowerShell73/WScript12),138 nonmatches. This low-severity investigation profile records lifecycle context, not a standalone attack alert; closing a handle does not establish object access, deletion, theft or authorization. Strict uint64 handle parsing is separate from uint32 PIDs. Old22 unchanged;32-rule cap retained. Run `python -m tools.compare_close_pack --public` with prepared inputs. See [Thai lesson30](../lessons/30-script-handle-close.md), [contract](../docs/HANDLE_CLOSE_PLAN.md), [scenarios](../samples/handle_close/README.md).

Historical v0.22.0 adds restricted English PowerShell800 host-context extraction with encoded startup detection. Original3362 covered2983→3109 (92.47%), evaluated2979→3078 (91.55%), remaining253, UNKNOWN4→31. New126 records:99unscoredmatches sharing oneHostId;26missingMessage+1unsupportedbareCR UNKNOWN. No new-process/attack count or pipeline-body/success/authenticity inference. Global duplicate metadata/prefix/boundaries rejected, extraction line retained; no reassembly/decoding/execution. Old21 unchanged,32cap retained. Run `python -m tools.compare_legacy_pack --public` with prepared inputs. See [Thai lesson29](../lessons/29-legacy-host-context.md), [contract](../docs/LEGACY_HOST_PLAN.md), [scenarios](../samples/legacy_host/README.md).

Historical v0.21.0 adds low-severity Security4690 cross-process handle-duplication attempt visibility. Original3362 covered2871→2983 (88.73%), evaluated2867→2979 (88.61%), remaining379, UNKNOWN4 unchanged.112new matches compare numeric PIDs only: no process/object identity, rights, credential theft or authorization inference; public quality N/A. Cross-field actual pair and optional error_field preserve correct dependency attribution; old20 results unchanged. Run `python -m tools.compare_duplicate_pack --public` with prepared inputs. See [Thai lesson28](../lessons/28-cross-process-handle.md), [contract](../docs/HANDLE_DUPLICATE_PLAN.md), [scenarios](../samples/handle_duplicate/README.md).32cap retained.

Historical v0.20.0 adds Sysmon18 script-host named-pipe connections, three fixed predicates. Original3362 covered2866→2871 (85.40%), evaluated2863→2867 (85.28%), remaining491, UNKNOWN3→4. Four evaluable non-script nonmatches and one PowerShell anonymous placeholder UNKNOWN; no new public matches or quality inference. Existing19 results unchanged;32cap retained. Run `python -m tools.compare_pipe_pack --public` with prepared inputs. See [Thai lesson27](../lessons/27-script-host-pipe.md), [contract](../docs/SCRIPT_PIPE_PLAN.md), [scenarios](../samples/script_pipe/README.md).

Historical v0.19.0 adds native Security-Auditing4688 Windows PowerShell encoded-startup detection for Security-log collectors. Original3,362 source coverage **2,861→2,866 (85.25%)**, evaluated **2,858→2,863 (85.16%)**, remaining **496**, oldUNKNOWN3 unchanged.1new unscored -enc record is not a confirmed attack/additional incident; no decoding/execution or automatic Sysmon correlation. Child NewProcessId and creator ProcessId/accounts are separate; empty commandline UNKNOWN. Existing Sysmon encoded parser/profile unchanged,32cap retained. Run `python -m tools.compare_security_ps_pack` (add `--public` with prepared inputs). See [Thai lesson26](../lessons/26-security-powershell-encoded.md), [scenarios](../samples/security_powershell/README.md), [contract](../docs/SECURITY_POWERSHELL_PLAN.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.18.0 adds low-severity Security-Auditing4673 script-host privileged system service-call attempts with named privileges. Original3,362 source coverage **2,854→2,861 (85.10%)**, evaluated **2,851→2,858 (85.01%)**, remaining **501**, oldUNKNOWN3 unchanged. Four new unscored WSH/PowerShell matches all record AUDIT_FAILURE, not successful use/elevation or confirmed attacks. Shared privilege parser preserves old4703 results/reasons;32-rule cap unchanged. Run `python -m tools.compare_call_pack` (add `--public` with prepared inputs). See [Thai lesson25](../lessons/25-script-host-privileged-call.md), [scenarios](../samples/privileged_call/README.md), [contract](../docs/PRIVILEGED_CALL_PLAN.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.17.0 expands pack capacity16→32 with17/32/33 boundary, CLI, label-isolation and32-child export/browser checks. Adds a seventeenth low-severity Sysmon9 recorded-EXE/native-disk raw-read profile. Original3,362 source coverage **2,845→2,854 (84.89%)**, evaluated **2,842→2,851 (84.80%)**, remaining **508**, oldUNKNOWN3 unchanged. All9new records are System pseudoimage nonmatches, not independently confirmed TNs; no new public alerts or quality inference. System.exe remains in scope and System is not automatically trusted. Run `python -m tools.compare_raw_pack` (add `--public` with prepared inputs). See [Thai lesson24](../lessons/24-pack-capacity-and-raw-access.md), [scenarios](../samples/raw_access/README.md), [contract](../docs/RAW_ACCESS_PLAN.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.16.0 adds low-severity Sysmon3 locally initiated script-host network activity. Original3,362 source coverage **2,835→2,845 (84.62%)**, evaluated **2,832→2,842 (84.53%)**, remaining **517** without a compatible rule; **3** old UNKNOWNs unchanged.1new unscored PowerShell event to10.10.10.5:80 does not establish HTTP, application success, transfer or C2. Internal/loopback endpoints included. Run `python -m tools.compare_network_pack` (add `--public` with prepared pinned inputs). See [Thai lesson23](../lessons/23-script-host-network.md), [independent scenarios](../samples/script_network/README.md), [contract](../docs/SCRIPT_NETWORK_PLAN.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md). This milestone reached the then16-rule limit, expanded in v0.17.

Historical v0.15.0 adds low-severity Security-Auditing4703 monitored token-privilege enablement. Original3,362 source coverage **2,824→2,835 (84.32%)**, evaluated **2,821→2,832 (84.24%)**, remaining **527** without a compatible rule; **3** old UNKNOWNs unchanged.11new unscored svchost matches require independent approval/process review; routine services/WMI can adjust privileges. No new-right assignment, actual use, elevation or public FP verdict inferred. Run `python -m tools.compare_privilege_pack` (add `--public` with prepared pinned inputs). See [Thai lesson22](../lessons/22-token-privilege-enable.md), [independent scenarios](../samples/token_privilege/README.md), [contract](../docs/TOKEN_PRIVILEGE_PLAN.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.14.0 adds low-severity Sysmon11 script-file creation/overwrite in declared user/Temp folders. Original3,362 source coverage **2,799→2,824 (84.00%)**, evaluated **2,796→2,821 (83.91%)**, remaining **538** without a compatible rule; **3** old UNKNOWNs unchanged.3new unscored matches have PowerShell policy-test filenames, a potential routine-activity noise source requiring independent review. No execution or public FP verdict is inferred. Run `python -m tools.compare_file_pack` (add `--public` with prepared pinned inputs). See [Thai lesson21](../lessons/21-script-file-create.md), [independent scenarios](../samples/script_file/README.md), [contract](../docs/SCRIPT_FILE_PLAN.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.13.0 adds low-severity Security-Auditing5158 script-host wildcard bind permissions. Original3,362 source coverage **2,761→2,799 (83.25%)**, evaluated **2,758→2,796 (83.16%)**, remaining **563** without a compatible rule; **3** old UNKNOWNs unchanged.1new unscored PowerShell0.0.0.0:50699 bind does not prove a listener, inbound reachability or C2; client ephemeral binds can match. Run `python -m tools.compare_bind_pack` (add `--public` with prepared inputs). See [Thai lesson20](../lessons/20-wfp-script-bind.md), [scenarios](../samples/wfp_bind/README.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.12.0 adds low-severity Security-Auditing5156 outbound script-host WFP permits. Original3,362 source coverage **2,720→2,761 (82.12%)**, evaluated **2,717→2,758 (82.03%)**, remaining **601** without a compatible rule; **3** old UNKNOWNs unchanged.1new unscored PowerShell permit to10.10.10.5:80 does not prove completed handshake, remote acceptance, transfer or C2. Native Application remains unmapped raw evidence. Run `python -m tools.compare_wfp_pack` (add `--public` with prepared inputs). See [Thai lesson19](../lessons/19-wfp-script-outbound.md), [scenarios](../samples/wfp_script/README.md), [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.11.0 adds low-severity Sysmon22 script-host DNS visibility. Original3,362 source coverage **2,665→2,720 (80.90%)**, evaluated **2,662→2,717 (80.81%)**, remaining **642** without a compatible rule and **3** old UNKNOWNs unchanged.2new PowerShell queries are localhost/WORKSTATION5; they do not establish external connection, C2, success or authorization. Run `python -m tools.compare_dns_pack` (add `--public` with prepared pinned inputs). See [Thai lesson18](../lessons/18-script-host-dns.md), [independent scenarios](../samples/script_dns/README.md) and [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.10.0 adds PowerShell4103 single-invocation New-Object WebClient evidence. Original3,362 source coverage **2,578→2,665 (79.27%)**, evaluated **2,577→2,662 (79.18%)**, remaining **697** without a source-compatible rule and **3** UNKNOWN events overall.12new unscored matches do not establish object creation success, download or remote execution. Two multi-invocation payloads remain UNKNOWN. Run `python -m tools.compare_module_pack` (add `--public` with prepared pinned inputs). See [Thai lesson17](../lessons/17-module-webclient.md), [independent scenarios](../samples/module_webclient/README.md) and [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.9.0 adds Security-Auditing4656 sensitive Registry query-handle requests. Original3,362 source coverage **2,466→2,578 (76.68%)**; evaluated **2,466→2,577 (76.65%)**, with one explicit File-path UNKNOWN and **784** without a compatible source rule.70 new request matches are unscored; grant/use/credential recovery are not inferred, and request/use events are not automatically deduplicated into incidents. Run `python -m tools.compare_handle_pack` (add `--public` with prepared pinned inputs). See [Thai lesson16](../lessons/16-sensitive-handle-request.md), [scenarios](../samples/sensitive_handle/README.md) and [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.8.0 adds Security-Auditing4663 sensitive Registry query-right use (ObjectType Key + SAM/SECURITY/LSA path + AccessMask bit0x1). Original3,362 unique evaluated coverage **2,370 → 2,466 (70.49% → 73.35%)**, leaving **896** without a source-compatible rule.70 new LSA matches are unscored without independent public labels; this is not proof of recovered credentials or unauthorized access. Run `python -m tools.compare_sensitive_pack` (add `--public` with prepared pinned inputs). See [Thai lesson15](../lessons/15-sensitive-registry-read.md), [independent scenarios](../samples/sensitive_read/README.md) and [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md).

Historical v0.7.0 adds Sysmon13 service ImagePath and Parameters/ServiceDll SetValue investigation. Original3,362 unique coverage remains **2,370 (70.49%)** because Event13 is already routed to the Run rule; event-rule evaluations increase **2,370 → 2,499**, without new public matches. No prior-value difference, execution or authorization is inferred. Canonical flattened target matching assumes the conventional key/value boundary. Run `python -m tools.compare_service_value_pack` (add `--public` with prepared pinned inputs). See [Thai lesson14](../lessons/14-service-binary-values.md) and [independent synthetic FP/FN scenarios](../samples/service_values/README.md).

Historical v0.6.0 adds a sixth profile: Sysmon12 direct machine service/driver Registry key creation/deletion. On the same original3,362 public lab events, evaluated coverage is **1,937 → 2,370 (57.61% → 70.49%)**, leaving **992** without a source-compatible rule. No new alerts occurred. This is recorded key lifecycle, not proof of service registration, removal or execution. Run `python -m tools.compare_service_pack` (add `--public` after preparing pinned inputs). See [Thai lesson13](../lessons/13-service-registry.md), [scenarios](../samples/service_registry/README.md) and [remaining types](../docs/UNSUPPORTED_LOG_TYPES.md). Earlier milestones below are historical.

Historical v0.5.0 adds a fifth profile: Sysmon7 reported-unsigned DLL loading from bounded user/Temp locations. On the same original3,362 public lab events, four/five-rule evaluated coverage is **1,605 → 1,937 (47.74% → 57.61%)**, leaving **1,425** without a matching source profile. No new alerts occurred; unlabelled public quality remains N/A. Candidate paths do not establish ACLs, and recorded Signed=false does not independently verify signatures or prove side-loading.

Run `python -m tools.compare_image_pack` for labeled synthetic comparisons, or add `--public` after preparing the pinned catalog inputs. See [Thai lesson12](../lessons/12-image-load.md), [fixture scenarios](../samples/image_load/README.md) and [all remaining log types](../docs/UNSUPPORTED_LOG_TYPES.md). Earlier milestones below remain historical baselines.

[Public-log evaluation](../docs/PUBLIC_LOG_EVALUATION.md): pinned OTRF/Splunk lab telemetry, 3,362 events, 69 applicable process-creation events, zero unchanged-rule matches and N/A quality metrics without labels. Includes a development adapter, hashes and local timings. This exposed a `-enc` spelling gap in the starter rule.

The preserved two-rule baseline covers 1,475 of the original 3,362 public lab events (69 process creation + 1,406 process access); the three-rule Registry extension covers 1,604 (+129 value-set events), leaving 1,758 explicitly without an applicable shipped rule. A separate pinned OTRF LSASS lab adds 184 events, including two VM_READ rule matches. All public quality metrics remain N/A without per-event truth. Reproduce the two-rule baseline with `python -m tools.run_public_pack`, and the Registry comparison with `python -m tools.compare_registry_pack --public`, after preparing the catalog sources/original benchmark.

Possible future work: reusable general import adapters, more explicitly supported rule shapes, independently reviewed/held-out labels, context correlation and leaner evidence storage. No automatic incident verdict, production-scale effectiveness or full Sigma compatibility is claimed.
`nSame-capture EVTX/source search: three pinned alternative exports are byte-identical to the original; no richer same-run data located in checked sources. UNKNOWN28 remains. Reproduce with python -m tools.source_recovery_audit --fetch after preparing the prior baseline. See [lesson44](../lessons/44-source-recovery-search.md) and [search evidence](../docs/SOURCE_RECOVERY_SEARCH.md). No rule/runtime changes.
