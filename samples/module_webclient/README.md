# Module-log WebClient scenarios

All28 events are synthetic. Labels independently describe unauthorized network-client construction investigation, not confirmed successful .NET object creation, download or execution.

M01–M03: unauthorized New-Object with exact WebClient TypeName, including case variation and missing optional ContextInfo (TP3). M04–M06: approved healthcheck, updater and developer tests (FP3). M07–M10: other crypto type, Write-Output argument mentioning WebClient, unrelated cmdlet and injected WebClientBackup near-miss (TN4). M11: unauthorized HttpClient invocation outside WebClient scope (FN1); no download claim.

M12–M16: missing/null Payload, multiple invocations, cross-command parameter and missing TypeName (UNKNOWN). M17–M19: wrong provider/string4103/wrong4104. M20–M28 preserve9 old-profile positive controls and independent labels; no labels cross rule boundaries.

New child17 routed/16 applicable/11 scored/6 incomplete: TP3/TN4/FP3/FN1. Pack28 sourcecovered9→25/evaluated9→20, old9outcomes unchanged. Missing/invalid Payload counted once per event even though both predicates inspect the field; both check rows and reasons remain visible.

Parser supports one conventional English invocation with single-line New-Object bindings. Multi-invocation/multiline/duplicate/malformed/unsupported controls and separators are UNKNOWN. ASCII type literals compared without Unicode lookalike folding. Strings are not executed, decoded or used for network calls.

Run `python -m tools.compare_module_pack`; see [Thai lesson17](../../lessons/17-module-webclient.md).
