# Legacy800 encoded host context

User delegates next rule from379. Source PowerShell integer800 has126events,100Message withEnglish host metadata,26missingMessage. Parse restricted English rendering to expose encoded host startup context without claiming pipeline-body behavior. 4658closure group223 still requires object/identity correlation for useful behavior; this rule adds text-extraction capability instead of inventing fields.

Fixed legacy_host_encoded productwindows/servicepowershell, Message|legacy_context=EnglishHostContext AND Message|legacy_host_encoded=EncodedCommand. Required source/EventID/Message only. Strict prefix, unique Context Information/Details/HostApplication/CommandLine boundaries, ordered header-before-host-before-command-before-details. Only unique whitelisted tabbed metadata keys beforeCommandLine; required HostName/HostApplication/DetailSequence/DetailTotal. Positive1–9digit fragment indices seq<=total, context independently complete even for multipart body; no body assembly. CRLF normalized for parsing only, bareCR/NUL unknown; duplicates/localized/unsupported format unknown. Legacy WindowsPowerShell startup parser reused unchanged, no payload decode/execute or field aliases.

Host context remains unverified text. Classic log not authenticated security evidence. Do not infer UserId/HostId as actual actor identity or process PID; process_id null. Extracted metadata and host_application_line expose provenance into original Message; raw event unchanged. Repeated host context not counted as new launches/attacks/incidents, no automatic correlation/dedup. Optional error context for malformed text, no token decoding/OS operations.32cap unchanged.

Measured public126:99evaluable matches,26missingMessage+1bareCR(otrf1793)UNKNOWN. All99matches sameHostId. Old21snapshots/results/labels/hash invariant. Independent40-event fixture approvedmanagement/developer/healthcheckFP,CorehostscopeFN; no productionaccuracy claim. TDD tests, browser/review, lesson29,manifest/CI/build/isolatedCLIverify.

Primary source: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_eventlogs?view=powershell-5.1
