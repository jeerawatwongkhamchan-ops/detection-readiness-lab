# Changelog

## 0.39.0 — Portable Windows executable

Bundle the local web workspace as a single Windows x64 EXE. Check stable GitHub Releases for compatible updates, verify the GitHub asset digest and launch the verified executable from a user-local cache. Build and smoke-test the executable in CI.

The Windows launcher checks the official GitHub repository for fast-forward updates before opening the local web workspace. It keeps launching the installed version when an update is unavailable or requires manual intervention. Pass `--no-update` to skip the check.

## 0.38.0 — Local web workspace

Add a local browser workspace for JSONL drag-and-drop, Windows EVTX Event 1/10 import, selection from 40 profiles and optional independent labels. Display per-rule quality metrics, filterable event evidence and predicate traces. Keep one report in memory and generate report views on demand. Add upload/API security checks, browser accessibility and responsive tests, a Windows launcher and a Thai walkthrough.

Includes the Sysmon Process Access importer (`--event-id 10`), independently labeled LSASS case study and pinned public EVTX CI check added after 0.37.0. Imports default to Sysmon Event ID 1.

## 0.37.0 — Sysmon EVTX import and PowerShell case study

Import offline Sysmon Event ID 1 archives on Windows into normalized JSONL with source SHA256 and native record IDs. Compare the two PowerShell rules on seven independently labeled synthetic scenarios. CI covers the synthetic case on both OSes and the native EVTX import on Windows with a pinned public fixture.

## 0.36.0 — First-user workflows and FP stress validation

RewriteREADME around offline demo, separate public benchmark with pinned downloader, add45 authorized synthetic scenarios with per-ruleFP denominators, and CI demo/benign/package gates. Preserve detection rules and limits;no production FPR claims.

## 0.35.1 — Evidence readiness recovery

Resolve4UNKNOWNs using supplied evidence:explicitFilepath scope,fullyparsed non-targetpipelines,hostmetadata independent ofbodybareCR. Keepraw/labels/conclusiveoutcomes unchanged. Audit32records andverify26missingMessages againsthashedoriginal. Remaining28=26missing+2anonymous. No guessing/neighborfallback/globalFALSE+UNKNOWNrelaxation.

## 0.35.0 — Six remaining source profiles

Add fixed400/40961/40962/53504/5857/5154 contracts, strictengine and typedTCP/port checks, lifecycleliteral limitations, multi-add comparator/scenarios/browser/docs. Publiccovered3362/evaluated3330/unsupported0/UNKNOWN32;6unscoredmatches. Old34 unchanged;64cap retained. Sourcecoverage100% is not threat detection rate.

## 0.34.0 — Script-block download markers

Add fixedPowerShell4104 literalWebClient/DownloadData profile, rawfragment/textcontext, independent scenarios/comparator/browser checks. Public+1evaluated/unscoredmatch;remaining6/UNKNOWN32. Old33 unchanged;64cap retained. Comments/stringsmatch;no AST/invocation/downloadsuccess/deobfuscation/reassembly claim.

## 0.33.0 — Pack64 and Token-object permission changes

Raise32cap to64 with33/64/65CLI/export/unique-coverage tests; preservecapacity32 fixture and addcapacity64. Add Security4670 fixedToken profile and rawdescriptor/context evidence; no effectiveaccess/elevation/auth inference. Public+1evaluated/unscoredmatch;remaining7/UNKNOWN32. Old32 unchanged.

## 0.32.0 — Administrators logon group context

Add fixedSecurity4627 exactAdministratorsSID profile, strictwrappedSIDlist parsing, raw fragment/target/logon context, scenarios/comparator/browser tests. Public+2evaluated/unscoredmatches;remaining8/UNKNOWN32. Old31 unchanged;32cap retained and full. No membershipchange/effectiveaccess/elevation/auth inference or complete-session absence claim.

## 0.31.0 — Network session end

Add Security4634 fixedSecurity/typedNetwork3 profile, raw target/logon/time context, independent scenarios/comparator/browser tests. Public+2evaluated/2unscoredmatches;remaining10/UNKNOWN32. Old30 unchanged;32cap retained. No userinitiatedlogoff/all-sessionclosure/auth inference/correlation/duration/sessionoperations.

## 0.30.0 — Security script-host exit context

Add fixed Security4689 channel/script-host profile, raw exit status and subject/logon evidence, scenarios and comparator/browser checks. Public+2evaluated/1unscoredmatch/1nonmatch;remaining12/UNKNOWN32. Old29 unchanged;32cap retained. No tasksuccess/forcedtermination/auth inference or automaticcrossproviderdedup.

## 0.29.0 — Network logon session context

Add Security4624 fixed Security/type3 profile with strictuint32/canonicaldecimal validation, separate target/subject context, independent scenarios/comparison/browser tests. Public+2evaluated/2unscored loopbackSYSTEMmatches;remaining14/UNKNOWN32. Old28 preserved;32cap retained. No remoteorigin/lateralmovement/auth inference or network operations.

## 0.28.0 — Script-host termination context

Add fixed Sysmon5 script-host lifecycle profile, raw process identity context, independent scenarios/comparator/browser tests. Public+2evaluated/1unscoredmatch/1nonmatch;remaining16/UNKNOWN32. Old27 unchanged;32cap retained. No killer/exitstatus/tasksuccess/auth inference or process operations.

## 0.27.0 — Script-host pipe creation

Add Sysmon17 fixed script-host/local named-pipe/CreatePipe profile, raw context, scenarios and comparator/browser checks. Public2covered/1evaluated/1unscoredmatch/1anonymousUNKNOWN. Remaining18/UNKNOWN32. Old26 unchanged;32cap retained;no clientconnection/C2 inference or pipe operations.

## 0.26.0 — Provider-start encoded host context

Add restricted English PowerShell600 parser, fixed Started/context and encoded-host selectors, extraction line, independent scenarios and comparison/browser tests. Public+6evaluated/unscoredmatches sharing1HostId;remaining20/UNKNOWN31. Old25 unchanged;32cap retained. No new-launch/attack-count/authenticity/success inference.

## 0.25.0 — Special logon privileges

Add Security4672 fixed channel and13 monitored privilege names; independent authorization fixtures, comparison and browser checks. Raw subject/logon context, no actor/provider PID inference. Public+2evaluated/2unscoredmatches;remaining26/UNKNOWN31 unchanged. Old24 preserved;32cap retained.

## 0.24.0 — Script file deletion

Add fixed Sysmon23 UserTemp script-extension profile, independent scenarios, comparison and browser tests. Preserve raw Archived/Hashes without recovery inference. Original3362 covered3334/evaluated3303/unsupported28/UNKNOWN31;2unscored policy-test matches. Old23 unchanged;32cap retained.

## 0.23.0 — Script-host handle-closure visibility

- Add fixed Security4658 profile: Security channel AND exact script-host process name AND nonzero uint64 handle. Numeric integer/hex input is validated independently of uint32 PIDs; incomplete fields remain UNKNOWN.
- Preserve caller-only ProcessId and raw handle/subject/audit context. Low-severity lifecycle visibility does not prove object access, deletion, attacks or authorization; no OS operations or automatic correlation.
- Add41-event independent scenarios,22/23-rule comparison, tests, Chrome checks and Thai lesson30. Public223 additional evaluated records;85 unscored matches/138 nonmatches. Covered3,332/evaluated3,301/remaining30/UNKNOWN31. Old22 unchanged;32-rule cap retained.

## 0.22.0 — Legacy800 encoded host context

- Add restricted English Message context parser with unique ordered boundaries and globally unique known metadata/prefix; expose HostApplication line provenance. Reuse encoded-startup parser without reading/executing/assembling pipeline body.
- Missing/localized/ambiguous/bareCR data UNKNOWN, classic text authenticity unverified. Repeated contexts not new launches/attacks/incidents. Add40-event fixtures,21/22comparison, tests/browser/lesson29.
- Public3362 covered3109/evaluated3078/remaining253/UNKNOWN31.99unscoredmatches share oneHostId;27newUNKNOWN. Old21 unchanged;32cap retained.

## 0.21.0 — Cross-process handle-duplication visibility

- Add fixed canonical Security4690 ChannelSecurity/unequal numericPID/validTargetPID profile; strict uint32/hex parser, no PID/object identity or credential-theft inference.
- Cross-field evidence retains raw pair; optional error_field attributes target dependency errors without blaming valid source. Existing checks preserve behavior.
- Add39-event independent fixture,20/21comparison, tests/browser/lesson28. Public3362 covered2983/evaluated2979/remaining379/UNKNOWN4,112newunscored matches; old20 unchanged.

## 0.20.0 — Script-host named-pipe connections

- Add fixed Sysmon18 script-host/local ASCII pipe-name/ConnectPipe AND profile. Anonymous markers and unsupported names UNKNOWN, no peer/impersonation/transfer/C2 inference or pipe operations.
- Add38-event independent fixtures,19/20 comparison, tests/browser/lesson27 and resources. Public3362 covered2871/evaluated2867/remaining491/UNKNOWN4; no new matches, old19 unchanged.

## 0.19.0 — Security4688 Windows PowerShell encoded startup

- Add canonical Security-Auditing integer4688 profile using strict NewProcessName WindowsPowerShell image and unchanged encoded-startup parser; missing/empty commandline UNKNOWN, no field-alias inference or payload decoding/execution.
- Preserve separate child NewProcessId, creator ProcessId/ParentProcessName and Subject/Target context; no providerPID, child-account fallback, token/elevation or extra-incident inference. Existing Sysmon profile/parser unchanged.
- Add independent37-event fixture,18/19 comparator, browser checks including long commandline/mobile and child/creator context, Thai lesson26 and resources. Original3362 covered2861→2866/evaluated2858→2863/remaining496,1newunscored encoded-startup record, old18 snapshots/results/labels unchanged;32cap retained.

## 0.18.0 — Script-host privileged service-call attempts

- Add canonical Security-Auditing integer4673 fixed exact script-host caller AND named privilege-list profile, low severity, both success/failure audits included; no successful use/elevation/enablement/auth or sensitivity classification inferred.
- Extract common ASCII privilege-name syntax parser preserving all4703 results/reasons; no Message/enabled-token substitution. Add optional raw audit/caller/subject/service context without provider-PID inference.
- Add independent36-event fixture,17/18 comparator, browser checks, Thai lesson25 and distributable resources. Original3362 covered2854→2861/evaluated2851→2858/remaining501,4newunscoredfailedscriptcalls, old17 snapshots/results/labels unchanged.32cap unchanged.

## 0.17.0 — Pack32 capacity and executable raw-disk reads

- Expand finite pack limit16→32; test17/32 acceptance,0/33 rejection before input reads,duplicate-ID protection,label isolation,CLI32/33 and complete32-child export/browser links. Cap expansion alone preserves actual16-rule baseline.
- Add canonical Sysmon integer9 recorded EXE suffix AND exact native disk-root profile at low severity; System pseudoimage outside scope, System.exe included, unsupported aliases UNKNOWN. No actual device access, content recovery, credential-theft or authorization inference.
- Add independent35-event fixtures,16/17-rule comparator, capacity/browser checks, Thai lesson24 and distributable resources. Original3362 covered2845→2854/evaluated2842→2851/remaining508;9new System nonmatches unscored, no new public alerts, old16 results/labels/snapshots unchanged.

## 0.16.0 — Locally initiated script-host network activity

- Add canonical Sysmon integer3 fixed exact script-host Image AND strict Initiated local flag profile at low severity; internal/loopback included, no HTTP/application-success/transfer/C2 inference.
- Reuse unchanged DNS host validator; accept boolean or exact ASCII true/false Initiated strings, ambiguous aliases UNKNOWN. Preserve optional raw network/process context without provider-PID inference.
- Add independent34-event fixtures, fifteen/sixteen-rule comparator, browser checks, Thai lesson23 and distributable resources. Original3362 covered2835→2845/evaluated2832→2842/remaining517,1new unscored PowerShell10.10.10.5:80 match. Old15 snapshots/results/labels unchanged; existing16-rule cap unchanged and now reached.

## 0.15.0 — Monitored token privilege enablement

- Add canonical Security-Auditing integer4703 Security-channel AND exact enabled-name membership in a fixed ten-right subset at low severity. Strict ASCII whitespace token parser, '-' sentinel, no disabled/Message substitution or SYSTEM/svchost exemption.
- Preserve raw enabled/disabled lists and subject/target/process context; provider ExecutionProcessID is not actor PID. No new-right assignment, use, elevation, theft or authorization inference.
- Add independent33-event fixtures, fourteen/fifteen-rule comparator, browser checks, Thai lesson22 and distributable resources. Original3362 covered2824→2835/evaluated2821→2832/remaining527;11new svchost matches remain unscored without independent labels. Old14 snapshots/results/labels unchanged.

## 0.14.0 — Script-file creation or overwrite

- Add canonical Sysmon integer11 fixed user/Temp location AND exact final script suffix profile at low severity; no execution/ACL/authorization inference or policy-test-name exemption.
- Share existing lexical path validator without changing DNS/WFP results/reasons. Add raw creator/target/process/CreationUtcTime context and investigation advice.
- Add independent32-event fixtures, thirteen/fourteen-rule comparison, browser checks, Thai lesson21 and source-distribution resources. Original3362 covered2799→2824/evaluated2796→2821/remaining538;3new policy-test-name matches unscored without independent labels.

## 0.13.0 — Script-host wildcard bind permission

- Add Security-Auditing5158 fixed script-host Application + unspecified SourceAddress profile at low severity.
- Strict unscoped IP parsing; preserve expanded address/native path, reject ambiguous/scoped/hostname data and explicitly exclude mapped-IPv4 zero across Python versions.
- Keep SourcePort/Protocol optional raw context; no listener, inbound reachability, connection or C2 verdict.
- Add approved client healthcheck/updater/developer FPs, alternate-client FN, controlled12/13comparisons/browser/CI/inventory and Thai lesson20.
- Original3,362 sourcecoverage2,761→2,799/evaluated2,758→2,796 (+38), remaining563,3oldUNKNOWNunchanged;1new unscored bind permission. All12old outcomes preserved.

## 0.12.0 — WFP permitted outbound script-host connection

- Add canonical Security-Auditing5156 fixed script-host Application + outbound Direction profile at low severity.
- Validate native device-volume path tails without drive lookup/mapping; preserve original Application and DNS namespace behavior.
- Retain protocol/endpoints/filter/layer context without handshake, remote acceptance, transfer, externality or C2 verdict.
- Add approved healthcheck/updater/developer FPs, alternate-client FN, controlled11/12comparisons/browser/CI/current inventory and Thai lesson19.
- Original3,362 sourcecoverage2,720→2,761/evaluated2,717→2,758 (+41), remaining601,3oldUNKNOWNunchanged;1new unscored PowerShell permit. All11old outcomes preserved.

## 0.11.0 — Script-host DNS query visibility

- Add fixed Sysmon22 script-host basename and conventional ASCII DNS-name profile, including local/cached/failed queries at low severity.
- Validate recorded paths/names without lookup; reserved DOS-device/namespace/ADS/malformed paths and unsupported query syntax remain UNKNOWN.
- Add approved healthcheck/updater/developer FPs, alternate-client scope FN, controlled10/11 comparisons, browser/CI checks, inventory and Thai lesson18.
- Original3,362 sourcecoverage2,665→2,720, evaluated2,662→2,717, remaining642;2unscored local-name PowerShell matches, no C2/connection verdict. All10old outcomes preserved.

## 0.10.0 — PowerShell module WebClient invocation

- Add canonical4103 fixed single-invocation New-Object + literal System.Net.WebClient binding profile, inert raw context and per-predicate evidence.
- Keep malformed/multiline/duplicate/cross-command/multi-invocation payloads UNKNOWN; reject unsupported control/separator characters and Unicode literal lookalikes.
- Deduplicate missing/invalid fields per event when two predicates inspect Payload, preserving both check rows and all old-profile outcomes.
- Add independent healthcheck/updater/developer FPs, HttpClient scope FN, controlled9/10-rule/browser/CI checks and Thai lesson17.
- Original3,362: sourcecoverage2,578→2,665, evaluated2,577→2,662, remaining697;12new unscored WebClient matches/2new multi-invocation UNKNOWNs, public quality N/A.

## 0.9.0 — Sensitive Registry handle requests

- Add Security-Auditing4656 request profile reusing bounded tree/mask selectors while keeping4663 used-right semantics unchanged.
- Include both success/failure requests; retain optional outcome-related fields as raw context without grant/use inference or automatic correlation.
- Add approved backup/audit/scanner FP fixtures, scope FN, controlled eight/nine-rule reports, browser/CI checks, current inventory and Thai lesson16.
- Original3,362: source coverage2,466→2,578; evaluated2,466→2,577 with one explicit File-path UNKNOWN; remaining784,70new unscored request matches. Preserve all eight old outcomes.

## 0.8.0 — Sensitive Registry query access

- Add canonical Security-Auditing4663 fixed three-predicate profile: Registry Key, bounded SAM/SECURITY/LSA tree and used query-value bit0x1.
- Keep unknown paths/masks explicit; monitor recorded numbered control sets without active-set inference; no credential-recovery or authorization verdict.
- Add approved backup/audit/scanner FP fixtures, scope-limit FN, controlled seven/eight-rule comparisons, browser/CI checks, current inventory and Thai lesson15.
- Render actual selector count; remove stale two-selector-only scope wording. Preserve old two-predicate evaluation wording and all old outcomes.
- Original3,362 evaluated coverage2,370 → 2,466 (+96), remaining896;70new unscored LSA matches, public quality N/A.

## 0.7.0 — Service ImagePath / ServiceDll value sets

- Add fixed Sysmon integer13 service-binary value profile for canonical flattened ImagePath and Parameters/ServiceDll targets plus SetValue.
- Reuse service-key parser without changing lifecycle behavior; show conventional key/value boundary assumption, optional payload context and no prior-value/execution inference.
- Add independent installer/driver-update/repair FP fixtures and explicit scope-limit FN, overlap/accounting tests, controlled six/seven-rule reports, browser/CI checks and Thai lesson14.
- Original3,362 unique evaluated coverage remains2,370; add129 event-rule evaluations, preserve all old outcomes, no new matches, public quality N/A.

## 0.6.0 — Service/driver Registry key lifecycle

- Add fixed Sysmon integer12 profile for direct machine CurrentControlSet service/driver keys and exact CreateKey/DeleteKey actions.
- Keep unknown actions and unsupported hive/control-set mappings explicit; no Registry or service operations, registration/execution verdicts or administrator whitelist.
- Add independent authorized install/update/uninstall FP fixtures, controlled five/six-rule comparisons, offline browser/CI checks and Thai lesson13.
- Preserve old-rule snapshots/outcomes; original3,362 evaluated coverage1,937 → 2,370 (+433), remaining992; no new matches and public quality N/A without labels.

## 0.5.0 — Reported-unsigned DLL investigation

- Add Sysmon integer7 image_load profile with bounded user/Temp DLL paths and typed recorded-signature flags; unknown/error values remain UNKNOWN.
- Add per-condition evidence and optional module/signature context without loading modules, verifying signatures or inferring ACLs.
- Add labeled authorized developer/updater/installer FP scenarios, controlled four/five-rule comparisons, browser checks and Thai lesson12.
- Preserve all shared-rule outcomes; original3,362 evaluated coverage1,605 → 1,937 (+332), no new matches and N/A public quality without labels.

## 0.4.0 — Security Audit Log clearing

- Add canonical Eventlog1102/Security source profile and fixed equals predicates with optional subject context and no administrator whitelist.
- Reuse parameterized controlled comparison for three-versus-four rules while preserving Registry defaults, shared snapshots and independently supplied labels.
- Add maintenance/exercise FP fixtures, source/type/channel negative controls, browser/CI checks and Thai lesson11.
- Preserve all old-rule outcomes; original3,362 source coverage1,604 → 1,605, with one unscored Audit match and N/A real-data quality.

## 0.3.0 — Registry Run/RunOnce validation

- Add a bounded Sysmon13 registry_set profile and exact Run/RunOnce value-path parser with explicit UNKNOWN cases.
- Preserve key/value boundary ambiguity where value names contain backslashes; no Registry writes or payload execution.
- Add independently labeled authorized-updater/installer FP fixtures, controlled two-versus-three-rule comparisons, pinned public Registry lab and Thai lesson10.
- Compare identical shared rule snapshots and outcomes before publishing before/after reports; preserve all existing rule results.

## 0.2.0 — Local rule-pack and LSASS release

- Add evaluate-pack, shared-snapshot dispatch, typed log-family inventory, per-rule labels and unique-event coverage accounting.
- Add a process-access profile and LSASS VM_READ investigation rule with integer/hex bitmask checks and explicit uncertainty.
- Add paginated offline inventory, per-rule evidence reports and immutable child generations; preserve single-rule commands.
- Add synthetic mixed-source demo, pinned separate OTRF LSASS lab validation, tests, CI smoke checks and Thai lesson 9.
- Render each child report's real source/comparison profile and distinguish routed denominators from original input totals.

### Included encoded startup argument changes

- Preserve the legacy rule and add an explicitly local v2 profile for startup -enc/-EncodedCommand and exact powershell.exe basenames.
- Treat body text separately from startup switches; unsupported/incomplete syntax stays UNKNOWN.
- Compare identical labeled fixtures and pinned external telemetry; expose newly introduced authorization noise alongside resolved false positives.
- Add reproducible comparison reports, tests and a Thai walkthrough. Existing 0.1.0 distribution artifacts predate this source-tree change.

## 0.1.0 — Initial local version

- Inspect normalized JSONL logs, a documented YAML rule subset and independent ground truth.
- Explain each source/detection predicate with original values and TRUE/FALSE/UNKNOWN results.
- Distinguish applicable, incomplete and out-of-scope events; preserve unlabeled data.
- Calculate TP/TN/FP/FN, precision, recall, F1, FPR and FNR with explicit denominators.
- Export one shared report model to offline, filterable HTML and structured JSON.
- Preserve original source lines and SHA-256 input snapshots; reject ambiguous/non-finite/excessive inputs.
- Protect existing exports with explicit overwrite and ordinary-failure rollback.
- Add tests, browser/accessibility checks, CI configuration and Thai learning walkthroughs.
