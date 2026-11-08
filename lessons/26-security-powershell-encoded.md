# บทที่ 26: ตรวจPowerShell encoded startupจากSecurity4688

## 1. เลือกจาก501เหตุการณ์ที่เหลือ

Security4688มี5รายการพร้อมNewProcessName/CommandLine เท่ากับSysmon18/5 แต่เพิ่มประโยชน์ให้ผู้ใช้Windows Security Logที่ไม่มีSysmonด้วย
PowerShell600มี6รายการแต่ไม่มีstructured provider fieldsที่ต้องการ ส่วน4658/223,800/126,4690/112ยังต้องเชื่อมบริบทหรือขาดpayload ไม่เดาidentityเพื่อเพิ่มcoverage
กฎSysmon1เดิมไม่รับ4688เพราะprovider/EventIDต่างกัน จึงเพิ่มprofileแยกแทนการยอมรับfield aliasesอัตโนมัติ

[Microsoftระบุว่า4688บันทึกการสร้างprocess](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
CommandLineอาจว่างหากยังไม่ได้เปิดAudit Process Creationและ[Include command line policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-auditsettings) โปรแกรมนี้ไม่แก้นโยบายเครื่อง และให้UNKNOWNเมื่อข้อมูลขาด

## 2. กฎสองเงื่อนไข

[security_powershell_encoded.yml](../rules/security_powershell_encoded.yml) รับcanonical source=Microsoft-Windows-Security-Auditing และEventID=4688แบบจำนวนเต็ม

```yaml
detection:
  selection_image:
    NewProcessName|powershell_image: powershell.exe
  selection_commandline:
    CommandLine|powershell_encoded_switch: EncodedCommand
  condition: selection_image and selection_commandline
```

เงื่อนไขแรกต้องเป็นbasenameWindowsPowerShell.exeตรงตัว เงื่อนไขสองใช้parserเดิมตรวจ-enc/-EncodedCommandก่อนเข้าช่วงCommand/File/script body
ตั้งระดับmediumสอดคล้องกับกฎSysmonเดิม เป็นfixed Detlab profile ไม่ใช่Sigma engineทั่วไป

| ตัวอย่าง | ผล |
|---|---|
| NewProcessName=powershell.exe, CommandLine=powershell.exe -enc SAMPLE | match |
| powershell.exe -NoP -sta -w 1 -EncodedCommand SAMPLE | matchเมื่อimageตรง |
| powershell.exe -File approved.ps1 -enc SAMPLE | ไม่match: -encเป็นscript argument |
| powershell.exe -Command "echo -enc SAMPLE" | ไม่match: markerอยู่ในbody |
| NewProcessName=notpowershell.exe | FALSEสำหรับimage |
| NewProcessName=pwsh.exe | นอกfixed WindowsPowerShell scope |
| CommandLineไม่มีข้อมูลหรือว่าง | UNKNOWN รวมถึงกรณีimageไม่ตรง |
| NewProcessNameเป็นADS/native pathที่ไม่รองรับ | UNKNOWN |

ไม่ถอดรหัส/ตรวจความถูกต้องBase64หรือรันpayload จึงไม่ยืนยันว่าencoded scriptทำงานสำเร็จ

## 3. Pythonทีละส่วน

[powershell.py](../detlab/powershell.py) เพิ่ม`powershell_image()`โดยใช้lexical path helperเดิม:

1. `windows_path_parts()`ตรวจbare/drive-rooted pathและความกำกวม เช่นdot components, DOS device, ADS โดยไม่resolveหรือเปิดไฟล์
2. `parts[-1]`หยิบชื่อไฟล์สุดท้าย แล้ว`isascii()`/`lower()`เทียบกับpowershell.exeตรงตัว จึงไม่หลงชื่อที่มีคำนี้เป็นส่วนหนึ่งหรือUnicodeเลียนแบบ
3. คืนTrue/False/Noneพร้อมเหตุผล การตรงชื่อไม่ยืนยันbinary identityหรือการอนุมัติ
4. `encoded_switch()`เดิมไม่เปลี่ยน ตรวจargumentอย่างระมัดระวังและหยุดที่Command/File/body ตัวเลือกที่ไม่รองรับหรือquoteไม่ครบให้UNKNOWN

[detection.py](../detlab/detection.py) เพิ่มsource/selectors/fixed validation/operator Required fieldsคือsource,EventID,NewProcessName,CommandLine
ไม่ใช้ImageแทนNewProcessName กฎSysmon1เดิมยังใช้field/behavior/reasonsเดิม และเปรียบเทียบactual18-rule baselineรุ่นก่อนแล้วเหมือนเดิม

## 4. PIDและบัญชีต้องแยกให้ถูก

[report.py](../detlab/report.py) เพิ่มcontextเฉพาะ4688:

| ฟิลด์ในlog | ความหมายที่รายงานเก็บ |
|---|---|
| NewProcessId | process_idของprocessใหม่ |
| ProcessId | parent_process_id_as_supplied: PIDผู้สร้าง |
| ParentProcessName | parent_imageของผู้สร้าง |
| Subject account/logon | บริบทบัญชีผู้สร้าง แยกจากtarget |
| Target account/logon | ข้อมูลtargetตามที่มี ไม่ยืมSubjectมาสรุปchild identity |
| ExecutionProcessID | PIDของprovider ไม่ใช้เติมPIDผู้กระทำ |

ตัวอย่างU01 child=0x100, creator=0x200, provider=4 จึงต้องไม่ใช้ตัวเดียวกัน
U03ไม่มีNewProcessIdและTargetUserName รายงานเก็บnullแม้มีcreator PID/บัญชีอยู่ ไม่แปลงhexหรือเดาidentityเอง
TokenElevationType/MandatoryLabelเก็บดิบ ไม่decodeเป็นสิทธิ์ที่ใช้จริงหรือelevation verdict

## 5. ชุดจำลองและFP/FN

[37ตัวอย่างพร้อมlabel](../samples/security_powershell/README.md) ส่งเข้ากฎใหม่17:16sourceตรง+1sourceUNKNOWN ประเมินและให้คะแนน11 ได้ **TP3/TN4/FP3/FN1** อีก6UNKNOWNไม่เข้าmatrix

- U01–U03: scenarioระบุWindowsPowerShell encoded startupที่ไม่ได้รับอนุญาต โดยไม่อ้างpayload behavior
- U02จงใจใช้NOT_BASE64ให้เห็นว่ากฎตรวจmarkerที่มีargument ไม่ได้ยืนยันpayloadเป็นBase64หรือรันสำเร็จ
- U04–U06: healthcheck, backupและsoftware managementที่อนุมัติแล้ว กฎยังmatchจึงเป็นFPสำหรับเป้าหมายเฝ้าระวังงานไม่ได้รับอนุญาต
- U11: PowerShell Core/pwsh encoded launchที่ไม่ได้อนุมัติ อยู่นอกWindowsPowerShell.exe subset จึงเป็นscope-limit FN
- U12–U16: ไม่มีfield/commandlineว่าง/ADS/FALSE+UNKNOWN เป็นข้อจำกัดข้อมูล ไม่ใช่TN

บางTNเป็นparser controls และprecision50%/recall75%ของfixtureที่จงใจท้าทายนี้ไม่ใช่production accuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_security_ps_pack
.\.venv\Scripts\python.exe -m unittest tests.test_security_powershell tests.test_security_ps_pack -v
```

เปิด output/security-powershell-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPแล้วเปิดU04–U06 เทียบlabelอนุมัติกับสองpredicateและPIDที่แยกกัน
U03แสดงข้อมูลchildที่ขาดและU14แสดงcollection gapจากcommandlineว่าง

## 6. เปรียบเทียบpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_security_ps_pack --public
node tests/security_ps_browser.cjs --public
```

[comparator](../tools/compare_security_ps_pack.py) ใช้public attack-emulation labที่เตรียมไว้พร้อมตรวจhash ไม่ใช่หลักฐานincidentจริงขององค์กร และตรวจ18rule snapshots/ผล/labelsเดิมให้เหมือนเดิม

| ตัวชี้วัด | ก่อน18กฎ | หลัง19กฎ |
|---|---:|---:|
| เหตุการณ์ที่มีกฎรองรับ | 2,861 (85.10%) | 2,866 (85.25%) |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,858 (85.01%) | 2,863 (85.16%) |
| ยังไม่มีกฎรองรับ | 501 | 496 |
| รองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,990 | 2,995 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 178 | 179 |

เพิ่มsource/evaluated coverage5/3362=0.1487จุดเปอร์เซ็นต์ กฎใหม่ประเมิน5/5 match1ไม่match4
matchคือotrf-empire:328 NewProcessName=WindowsPowerShell.exe พร้อมstartup -noP -sta -w 1 -enc และcommandline5137ตัวอักษร เก็บต้นฉบับโดยไม่ถอดรหัส
ไม่มีlabelอิสระยืนยันการอนุมัติ จึงยังนับTP/FPไม่ได้ และ4nonmatchesไม่ใช่TN publicprecision/recall/FPRยังN/A
Security/Sysmonอาจบันทึกprocessเดียวกัน ไม่ถือว่าrecordใหม่เท่ากับattack/incidentใหม่ ไม่มีการcorrelateหรือdeduplicateให้เอง

## 7. ใช้กับข้อมูลของตัวเอง

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/security_powershell_encoded.yml --events samples/security_powershell/events.jsonl --output output/my-security-powershell --overwrite
```

เปลี่ยนeventsเป็นJSONLที่normalizeตรงcontractพร้อมprovenance HTMLอ่านผลรายเงื่อนไข ส่วนJSONมีraw/checks/context/labels/hashให้โปรแกรมอื่นใช้ต่อ
หากCommandLineว่างให้ตรวจcollection policyก่อนตีความว่าไม่พบencodedcommand ตรวจidentity/parent/บัญชี/approvalเพิ่มก่อนทำexception และรักษาความต่างcreator/child
ดู[ชนิดLogที่ยังไม่รองรับ496เหตุการณ์](../docs/UNSUPPORTED_LOG_TYPES.md) ตอนนี้มี19กฎ เพดาน32กฎต่อpackยังเหมือนเดิม
