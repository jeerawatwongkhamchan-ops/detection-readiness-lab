# Pack32 capacity and Sysmon9 executable raw-disk read profile

User explicitly requests expanding16-rule cap and adding the next useful profile. Raise finite MAX_RULES to32, preserve duplicate-ID rejection and unique-event accounting. Boundary tests accept17/32 distinct identities, reject0/33 before input reads, preserve per-rule labels without leakage, export all32 child links, and exercise first/last cards in a browser. Capacity fixtures repeat one supported behavior with unique IDs to test counting, not detection breadth. Existing per-file10MiB/5000events/depth64 limits unchanged; no production-scale claim. Initial boundary tests failed with old16 cap, then passed with32.

From517 unsupported public records choose Sysmon9/9 complete records, larger than4673/7 or pipe-connect/5. Larger4658/223,800/126 and4690/112 need absent payload or object/process correlation; do not invent identities. Sysmon9 records raw read operations from a drive, not recovered credentials/content or maliciousness.

Fixed category raw_disk_executable, canonical Microsoft-Windows-Sysmon integer9. AND Image|recorded_executable=EXE plus Device|raw_disk_device=NativeDisk. Reuse unchanged lexical windows_path_parts helper, permit bare or drive-rooted image names ending in final ASCII .exe (case-insensitive); no binary existence/signature/authorization proof. System pseudoimage and other final suffixes are outside EXE scope, not automatically trusted. System.exe remains an EXE and matches image predicate.

Device parser supports only exact ASCII native roots: \\Device\\HarddiskVolumeN or \\Device\\HarddiskN\\DRN, N one or more ASCII digits, case-insensitive. Exact \\Device\\CdRomN is a known outside-disk-subset negative. Other namespaces, Win32 drive aliases, root suffixes/trailing separators, file paths and malformed data UNKNOWN; no repair/drive mapping. Numeric indices are syntax only, not verified actual device identities. No raw disk/file/process API call.

Required source/EventID/Image/Device; optional raw ProcessGuid/ProcessId/User/time. Any required UNKNOWN blocks final match, including FALSE+UNKNOWN. All9 public records have Image=System and supported volumes, so all9 are evaluable nonmatches, not TN without independent labels. Synthetic approved backup/forensics/diagnostics produce FP; independently unauthorized driver/System-context read is declared scopeFN. No rule tuning from labels or automatic event correlation/deduplication.

Slices: cap RED/GREEN; parser/rule RED/GREEN; independent35-event fixture retaining old16 controls; before/after comparator; full tests/browser/review; lesson24, docs/CI/manifest/version0.17.0/build and isolated installed CLI checks. Preserve old16 YAML, snapshots/outcomes/labels/input hash; cap expansion by itself must leave actual16-rule results unchanged.

Source: [Sysmon Event9 RawAccessRead](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
