# Independent script-file fixtures

32 synthetic records; no operational payloads. Labels describe independently stipulated unauthorized-script-staging scenarios, not values derived from rule output. They do not claim scripts ran.

| IDs | Scenario | New-profile result |
|---|---|---|
| F01–F03 | Unauthorized PS/JS/batch staging or overwrite, including absent optional creator Image | TP3 |
| F04 | Explicitly approved routine policy-test artefact | FP |
| F05 | Explicitly approved updater staging | FP |
| F06 | Explicitly approved developer script | FP |
| F07–F10 | Authorized other suffix/location/Tempest/double extension controls | TN4 |
| F11 | Unauthorized Python staging outside fixed suffix list | Scope-limit FN |
| F12–F16 | Missing/non-string/UNC/dot/ADS target | UNKNOWN5 |
| F17/F19 | Other provider or other event type | Not applicable; retained in root inventory |
| F18 | String EventID instead of integer | Source UNKNOWN |
| F20–F32 | Thirteen prior profile controls with their existing independent labels | Old results unchanged |

The new child routes17 records:16 applicable,1 source-unknown.11 evaluated/scored,6 UNKNOWN excluded. TP3/TN4/FP3/FN1 gives precision50%, recall75%, F1=0.60 only for this deliberately constructed fixture. Some TNs are parser/boundary controls; this is not a representative production benchmark. Before/after root source coverage13→29 and unique evaluated13→24.

Run `python -m tools.compare_file_pack`; open output/script-file-comparison/synthetic/after/report.html, choose the new profile, filter FP and inspect F04–F06. No labels are supplied for the public dataset, so public quality remains N/A.
