# WFP outbound script-host scenarios

All30 events are synthetic. Independent labels identify unauthorized outbound script-host WFP-permit investigation needs, not completed handshake, transfer, remote acceptance or C2.

R01–R03: unauthorized PowerShell/WSH/pwsh outbound permit records (TP3); R02 uses UDP and R03 omits optional endpoint/protocol fields. R04–R06: approved loopback healthcheck, internal updater and developer test (FP3). R07–R10: other application, inbound permit, near-miss executable and System (TN4). R11: unauthorized Python activity outside fixed host list (FN1), not a C2 claim.

R12–R16: missing Application/Direction, unknown direction token, unsupported namespace and ADS-like path (UNKNOWN). R17–R19: wrong provider/string5156/wrong5158. R20–R30 preserve11old-profile positive controls and original labels. New child17routed/16applicable/11scored/6incomplete: TP3/TN4/FP3/FN1. Pack30 sourcecovered11→27/evaluated11→22; all11old outcomes unchanged.

Original native Application remains in raw evidence/context. Internal placeholder drive is only a path-tail syntax-validation aid, never a resolved drive. Both TCP/UDP, internal/loopback and optional raw endpoints are in scope. No network, drive or firewall queries are made.

Public41 all evaluate: one unscored PowerShell permit to10.10.10.5:80;40nonmatches are not inferred TN. No independent public labels. Run `python -m tools.compare_wfp_pack`; see [Thai lesson19](../../lessons/19-wfp-script-outbound.md).
