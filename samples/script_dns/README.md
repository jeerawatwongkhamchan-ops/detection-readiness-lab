# Script-host DNS scenarios

All29 events are synthetic. Independent labels identify unauthorized script-host DNS investigation needs, not confirmed DNS resolution, connection, C2 or exfiltration. QueryStatus/QueryResults are raw context and not required for detection.

B01–B03: unauthorized PowerShell/WSH/HTA queries (TP3), including B02 nonzero status. B04–B06: explicitly approved localhost healthcheck, internal updater query and developer DNS test (FP3). B07–B10: browser, executable near miss, injected .bak name and endpoint service (TN4). B11: unauthorized Python DNS query outside fixed host list (FN1), not a C2 claim.

B12–B16: missing Image/QueryName, dot-component image path, URL-shaped query and Unicode query name (UNKNOWN). B17–B19: wrong provider/string22/wrong3. B20–B29 preserve10 old-profile positive controls/independent labels; no truth copied across rule IDs.

New child17 routed/16 applicable/11 scored/6 incomplete: TP3/TN4/FP3/FN1. Pack29: sourcecovered10→26/evaluated10→21;10previous outcomes unchanged. Type/name negative controls are not representative production benign telemetry.

Single-label/internal/service names and failed/cached queries are in scope. Basename comparison does not verify executable authenticity or authorization. No DNS resolution/network call, domain reputation lookup or process execution is performed. Public2PowerShell matches are localhost and WORKSTATION5; no public labels, therefore no public TP/FP calculation.

Run `python -m tools.compare_dns_pack`; see [Thai lesson18](../../lessons/18-script-host-dns.md).
