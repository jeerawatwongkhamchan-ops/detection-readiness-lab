# Script-host handle closure investigation profile

Canonical Security-Auditing integer4658; ChannelSecurity AND exact existing script_host ProcessName AND HandleId|handle_nonzero=UInt64Nonzero. Required source/EventID/Channel/ProcessName/HandleId. Separate64-bit handle parser added without changing32-bit PID parser. Actualuint64 integer or0x-prefixed1–16hex digits only, no bool/float/decimalstring coercion; zerofalse, malformedUNKNOWN. Syntax does not prove a live handle/object identity. FALSE+UNKNOWN blocksdecision.

Select223complete4658records from253unsupported. Investigation lifecycle visibility to accompany request/use/duplicate records, NOT standalone attack detection. SourcehasProcessName, unlike absent object/access context: no object identity, read/write, deletion, theft, authorization or suspicious-intent inference. No correlation/dedup or OS/handle operations, PID/handle reuse requires independent evidence. Optional raw ProcessId/subject/logon/HandleId/ObjectServer/audit; caller PID not borrowed from provider ifabsent. Existing32cap retained.

Public223allcomplete/nonzero,85script(PS73/WSH12),138othercallers; noindependent labels soqualityN/A and notconfirmedTP/FP/TN. Expected routine cleanup noise; lowseverity investigation context, no routine-name trustlist. Independent41-event fixture explicitly marks investigation targets vs approvedcleanup, non-script scopeFN and parsercontrols, notproductionbenchmark. TDD, fulltests/browser/review, old22invariants/priorbaseline, lesson30/build/installedCLI.

Primary source: https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4658
