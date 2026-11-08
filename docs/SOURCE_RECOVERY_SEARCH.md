# Same-capture source search — 2026-11-08

## Result

No richer same-capture EVTX/export was located in the checked public sources. No additional fields were admitted. UNKNOWN remains28; evaluated3334/3362 (99.17%); sourcecoverage100%;40rules/64capacity unchanged. This is a bounded search result, not proof that a private or unindexed original does not exist.

All28 originate from `empire_launcher_vbs_2020-09-04160940.json`:26 legacy800 records have noMessage,2Sysmon17/18 records contain only `&lt;Anonymous Pipe&gt;`. Do not replace them with neighbouring HostApplication, screenshot text, a similarly named attack sample or a rerun of the experiment.

## Checked upstream evidence

- OTRF current complete recursive Git tree at `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`, not truncated. No loose `.evtx` path in this tree; this says nothing about unrelated ZIP contents. The relevant ZIP was inspected and contains oneJSON export.
- [Published dataset metadata SDWIN-190518182022](https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/atomic/_metadata/SDWIN-190518182022.yaml) identifies Empire VBS Execution and links the same HostZIP only. Its creation date2019 is metadata history; the captured rows are from2020-09-04. Neither metadata nor simulation transcript supplies per-event missing Message.
- Current path history leads through `be0e82209deae630529fa2fa289dacf360b52351` to `datasets/small/windows/execution/host/empire_launcher_vbs.zip`; earlier rename `a6fe8f04fc78bf2cf45203b1e97a662476f90d7f` leads to `datasets/small/windows/execution/empire_launcher_vbs.zip`, first listed commit `57d8ab231b942c8528b1a9a4adc7ee21d9df86d8`.
- [Independent GFT repository](https://github.com/cnnrshd/gft/tree/a033153523b6393202155dedf1a71de053676741/test_data) hosts the same capture as a test fixture. Its payload is byte-identical, so it is not an independent observation or richer export.
- Web searches included exactcapturefilename+EVTX, launcher_vbs+EVTX, date+WORKSTATION5+EVTX. No verified richer same-capture result was located. Search ranking/results may change.

| Pinned alternate | SHA-256 | Result |
|---|---|---|
| GFT JSON at a033153523b6393202155dedf1a71de053676741 | d569bc556907e23acf638b762c0acfbbecba016b6b2e07a86356151a799b661c | Same payload |
| Historical Host ZIP at a6fe8f04fc78bf2cf45203b1e97a662476f90d7f | 812da270cf8cda6f1948fb6275410f15dc1794d0bd6b623c9c25b2518285019c | Same ZIP/payload |
| Earliest old-path ZIP at57d8ab231b942c8528b1a9a4adc7ee21d9df86d8 | 812da270cf8cda6f1948fb6275410f15dc1794d0bd6b623c9c25b2518285019c | Same ZIP/payload |

## Reproduce

`python -m tools.source_recovery_audit --fetch` downloads only the3pinned candidates, verifies source and uncompressed payload hashes, checks unique same-event identities and rejects conflicts. Omit `--fetch` to use cached verified files. Existing original pinned public inputs and `output/unknown-recovery/after/report.json` baseline must already be prepared. This does not search the whole Internet automatically or import arbitrary EVTX.

Outputs: `output/source-recovery/comparison.json` contains84candidate checks (28events ×3sources), hashes, exact sourceURLs, before/after counts and accepted_enrichments=0; `search-report.md` is a readable summary; `after/report.html` andJSON preserve all current evaluation evidence. Rawfiles stay ignored under `data/external/recovery-search`; no downloaded code is executed.

Identity requires SourceName, typed EventID, exact Computer/Hostname, typed RecordNumber and exact EventTime. Conflicting host aliases, duplicate candidates, missing keys or differing overlapping native fields reject a match. Same filename, technique, host or PID alone is insufficient. Matching identity is an admission gate, not a general authenticity guarantee; copies of one export do not corroborate each other.

To recover later, obtain same-run `Windows PowerShell.evtx` with original EventData/message resources or a fuller raw collector export for the26records, and same-run `Microsoft-Windows-Sysmon/Operational` records17/18 for the2pipes. Check host,channel/provider,recordID,time,boot/capture provenance before any enrichment. EVTXUTCSystemTime versus JSONEventTime cannot be equated without verified timezone information. Recovery fields need original-source hash, record identity, field location and conflict checks; retain original bytes and a separate enrichment result. A new experiment is a new benchmark, not recovery of these28events.

No changes were made to detection rules or outcome handling in this source-search task. Full-suite and candidate-gate validation are recorded in the local ledger. No upstream messages, issues, uploads or publication were performed.
