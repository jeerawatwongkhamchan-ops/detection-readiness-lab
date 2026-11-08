# Image-load investigation fixtures

These 22 events are synthetic teaching scenarios, not captured attacks. Labels express whether the scenario requires unauthorized-load investigation, independently of the rule predicates. They do not establish production accuracy.

- D01–D03: unsigned DLL in a declared candidate location, unauthorized in the scenario (TP).
- D04: approved developer debug build on Desktop; D05: approved updater in AppData; D06: approved installer in drive-root Temp (FP).
- D07–D10: signed DLL, outside-location DLL, Tempest near miss and `.dll.bak` (TN under the supplied scenarios). A negative match is not a safety verdict.
- D11–D15: missing path/signature, signature queue error, relative path and dot components (UNKNOWN, excluded from scoring).
- D16–D18: wrong provider, string EventID and a driver event. D17 has unresolved source; no compatible ground-truth label is supplied.
- D19–D22: unchanged PowerShell, LSASS, Registry and Audit positive controls.

The image rule routes 16 events: 15 confirmed applicable plus one unresolved-source record. Ten are evaluated/scored: TP=3, TN=4, FP=3, FN=0; six remain incomplete. Known recorded false signature flags do not verify cryptographic signatures, and candidate paths do not establish filesystem ACLs.

Run `python -m tools.compare_image_pack` from the repository root. See [lesson12](../../lessons/12-image-load.md) for the implementation and public-data comparison.
