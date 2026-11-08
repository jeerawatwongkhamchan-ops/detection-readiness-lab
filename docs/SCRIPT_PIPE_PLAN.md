# Script-host pipe connection contract

Canonical Sysmon integer18; exact existing script_host Image AND supported local ASCII PipeName AND EventType ConnectPipe. Required source/EventID/Image/PipeName/EventType. Regex whole-name contract: one leading backslash, nonempty components of ASCII letters/digits/underscore/dot/braces/hyphen; no empty/dot components. This is a deliberately restricted lexical subset, not all legal Windows pipe names. Unicode/namespace aliases/anonymous markers unsupported UNKNOWN, never decoded or repaired. No actual pipe operation, peer identity, impersonation, transfer, authorization or C2 inference. Existing32cap unchanged.

Select5 complete source records over6 PowerShell600 records lacking expected structured fields; large4658/800/4690 groups need richer context/correlation. Public4 names evaluable with non-script callers, one script caller has escaped anonymous placeholder UNKNOWN. Preserve raw placeholder exactly. Source coverage and evaluated coverage explicitly separate. Existing19 snapshots/results/labels invariant.

Implementation: failing profile tests, helper/source/report integration, independent38-event fixtures,19/20comparison, full tests/offline browser/review, Thai lesson27 and distribution verification. Labels independent; approved IPC FP and unauthorized non-script scopeFN. Public quality remains N/A.

Source: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
