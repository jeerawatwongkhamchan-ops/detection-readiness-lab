# บทที่ 22: Security4703 และการเปิดใช้สิทธิ์ใน token

## 1. ทำไมเลือกกฎนี้จาก538เหตุการณ์

4703มี11รายการพร้อม Channel/EnabledPrivilegeList จึงเพิ่มการมองเห็นสิทธิ์สำคัญที่ถูกเปิดใช้ในtokenได้จากเหตุการณ์เดียว มากกว่าSysmon3/10รายการและSysmon9/9รายการ
4658/223เป็นhandle close, PowerShell800/126ไม่มีpayload และ4690/112ต้องเชื่อมบริบทเพิ่มเติมก่อนสร้างกฎพฤติกรรมที่น่าเชื่อถือ จึงยังไม่เพิ่มแค่ให้ตัวเลขcoverageสูง

[Microsoftอธิบาย4703](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4703)ว่าเกิดเมื่อtoken privilegesถูกเปิดหรือปิด งานบริการ/WMIตามปกติก็สร้างเหตุการณ์จำนวนมากได้
การเปิดใช้สิทธิ์ที่tokenมีอยู่แล้วไม่ใช่การมอบสิทธิ์ใหม่ให้บัญชี และยังไม่พิสูจน์การใช้สิทธิ์จริงหรือการยกระดับสิทธิ์สำเร็จ
โปรแกรมนี้อ่านข้อมูลเท่านั้น ไม่เรียกAPIเปลี่ยนprivilegeและไม่แก้นโยบายเครื่อง

## 2. กฎสองเงื่อนไข

[token_privilege_enable.yml](../rules/token_privilege_enable.yml) รับ canonical source=Microsoft-Windows-Security-Auditing และ EventID=4703 แบบจำนวนเต็ม

```yaml
detection:
  selection_channel:
    Channel|equals: Security
  selection_privilege:
    EnabledPrivilegeList|privilege_any: SensitiveTokenRights
  condition: selection_channel and selection_privilege
```

เงื่อนไขแรกตรวจChannelตรงคำว่าSecurity เงื่อนไขสองตรวจว่ามีชื่อสิทธิ์เต็มอย่างน้อยหนึ่งชื่อในรายการเฝ้าระวัง10ชื่อ:

- SeDebugPrivilege, SeImpersonatePrivilege, SeTcbPrivilege, SeCreateTokenPrivilege
- SeAssignPrimaryTokenPrivilege, SeLoadDriverPrivilege
- SeBackupPrivilege, SeRestorePrivilege, SeTakeOwnershipPrivilege, SeSystemEnvironmentPrivilege

เป็นsubsetที่ประกาศไว้ ไม่ใช่รายการสิทธิ์อันตรายทั้งหมด ใช้ระดับlowสำหรับสืบสวนต่อ และoperatorเป็นของDetlab ไม่ใช่Sigmaเต็มรูปแบบ

| EnabledPrivilegeList | Channel | ผล |
|---|---|---|
| SeDebugPrivilege | Security | TRUE + TRUE → match |
| SeChangeNotifyPrivilege และ SeLoadDriverPrivilege แยกบรรทัด | Security | match และบอกชื่อLoadDriverที่ตรง |
| SeChangeNotifyPrivilege | Security | ไม่match: นอกรายการเฝ้าระวัง |
| - | Security | ไม่match: ไม่มีชื่อenabled |
| - แต่ DisabledPrivilegeList มีSeDebugPrivilege | Security | ไม่match: ไม่เอาสิทธิ์ที่ปิดมาแทน |
| SeDebugPrivilege,SeBackupPrivilege | Security | UNKNOWN: ไม่รองรับcomma separator |
| ไม่มีEnabledPrivilegeList | Security | UNKNOWN: ขาดข้อมูล |
| ข้อมูลสิทธิ์เสีย | Other | FALSE + UNKNOWN → UNKNOWN |

## 3. Pythonทีละส่วน

[token_privileges.py](../detlab/token_privileges.py) มี`privilege_any()` คืน `(ผล, เหตุผล)` เช่นเดียวกับตัวตรวจเดิม

1. `MONITORED` เป็นsetชื่อสิทธิ์10ชื่อ การเป็นสมาชิกใช้ชื่อเต็ม จึงไม่หลงข้อความที่เพียงมีSeDebugPrivilegeเป็นส่วนหนึ่ง
2. `re.compile(..., re.IGNORECASE | re.ASCII)` ตรวจรูปแบบtokenชื่อสิทธิ์โดยรองรับตัวพิมพ์เล็กใหญ่ แต่ไม่รับอักษรUnicodeเลียนแบบ
3. ตรวจASCIIและcontrol charactersก่อน รองรับseparatorเฉพาะspace/tab/CR/LF ไม่รับNBSP, vertical tab, commaหรือsemicolon
4. `strip(WHITESPACE)` ตัดseparatorที่หัวท้าย ถ้าเหลือ`-`เดี่ยวหมายถึงไม่มีชื่อenabled ส่วน`SeDebugPrivilege -`เป็นรูปแบบผสมที่ให้UNKNOWN
5. `split()` แยกชื่อทั้งหมด แล้วตรวจทุกtokenก่อนหาmatch จึงไม่ให้ชื่อที่ถูกต้องหนึ่งชื่อกลบข้อมูลเสียอีกชื่อ
6. set comprehensionแปลงชื่อเป็นตัวเล็ก และเลือกintersectionกับรายการเฝ้าระวัง ชื่อซ้ำไม่เพิ่มจำนวนเหตุการณ์ รายงานบอกชื่อที่ตรงใน`reason`โดยเก็บlistต้นฉบับไว้

ชื่อที่รูปแบบถูกแต่นอกรายการจะให้FALSEตามscope โดยไม่ยืนยันว่าเป็นสิทธิ์Windowsที่มีจริง
ข้อมูลไม่ครบ/ผิดรูปแบบคืนNoneเพื่อUNKNOWN และไม่มีการอ่านMessageหรือDisabledPrivilegeListเป็นข้อมูลทดแทน

## 4. Engineและหลักฐานในรายงาน

[detection.py](../detlab/detection.py) เพิ่มsource contract, selectorสองตัวและoperatorใหม่ ใช้policyAND/UNKNOWNเดิม Required fieldsคือsource,EventID,Channel,EnabledPrivilegeList
[report.py](../detlab/report.py) เพิ่มProcessName, subject/target accountและlogon IDs, enabled/disabled lists และChannelตามที่ให้มา
ProcessName/ProcessIdเป็นบริบทเสริม ไม่บังคับเพื่อไม่ให้ปิดบังหลักฐานการเปิดสิทธิ์เมื่อข้อมูลผู้กระทำขาด แต่จะแสดงว่าไม่มีข้อมูล
ห้ามใช้ExecutionProcessIDของproviderเป็นPIDผู้กระทำ กรณีP03มีExecutionProcessID=4แต่ไม่มีProcessId รายงานจึงเก็บactor PIDเป็นnull
ไม่อนุมานตัวตนจากMessage และไม่ยกเว้นSYSTEM/svchostอัตโนมัติ

## 5. ชุดจำลองและFP/FN

[33ตัวอย่างพร้อมlabel](../samples/token_privilege/README.md) มีกฎใหม่17รายการที่routeเข้ามา:16sourceตรง+1sourceUNKNOWN ประเมินและให้คะแนน11รายการ ได้ **TP3/TN4/FP3/FN1** อีก6UNKNOWNไม่เข้าmatrix

- P01–P03: scenarioระบุว่าไม่ได้รับอนุญาตให้เปิดDebug/Impersonate/LoadDriver จึงเป็นTPเมื่อmatch
- P04–P06: backup/restore, debugger และบริการ/WMIที่scenarioอนุมัติแล้ว กฎยังmatchพฤติกรรมจึงเป็นFPเมื่อใช้เป้าหมายการเฝ้าระวังงานไม่ได้รับอนุญาต
- P11: scenarioระบุการเปิดSeSecurityPrivilegeโดยไม่ได้รับอนุญาต แต่ชื่อนี้อยู่นอก10ชื่อ จึงเป็นscope-limit FN ไม่ได้แปลว่ากฎตรวจสิทธิ์ทุกชนิดได้แล้ว
- TNรวมทั้งกรณีdisabled-only, Message-onlyและboundary control บางส่วนเป็นข้อมูลทดสอบparser ไม่ใช่ตัวอย่างproductionทั้งหมด

precision50%/recall75%ของfixtureนี้ใช้เรียนรู้trade-offเท่านั้น ไม่ใช่ค่าความแม่นในองค์กรจริง

```powershell
.\.venv\Scripts\python.exe -m tools.compare_privilege_pack
.\.venv\Scripts\python.exe -m unittest tests.test_token_privileges tests.test_privilege_pack -v
```

เปิด output/token-privilege-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPแล้วดูP04–P06 อ่านlabelอนุมัติควบคู่กับชื่อสิทธิ์ที่ตรงเงื่อนไข
P02แสดงlistหลายบรรทัด P03แสดงcontextที่ไม่มีข้อมูล และP07แยกdisabled-onlyชัดเจน

## 6. เทียบpublic labเดิม3,362เหตุการณ์

```powershell
.\.venv\Scripts\python.exe -m tools.compare_privilege_pack --public
node tests/privilege_browser.cjs --public
```

ใช้inputเดิมจากpublic attack-emulation labที่เตรียมพร้อมตรวจhash ไม่ใช่หลักฐานincidentจริงขององค์กร
[comparator](../tools/compare_privilege_pack.py) ตรวจinput/gฎ snapshots/ผล/labelsของ14profileเดิมว่าเหมือนเดิม และส่งออกbefore/after HTML+JSON

| ตัวชี้วัด | ก่อน14กฎ | หลัง15กฎ |
|---|---:|---:|
| เหตุการณ์ที่มีกฎรองรับ | 2,824 (84.00%) | 2,835 (84.32%) |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,821 (83.91%) | 2,832 (84.24%) |
| ยังไม่มีกฎรองรับ | 538 | 527 |
| มีกฎรองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,953 | 2,964 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 162 | 173 |

เพิ่มsource/evaluated coverage11/3362=0.3272จุดเปอร์เซ็นต์ ความครอบคลุมแปลว่าประเมินข้อมูลได้ ไม่ใช่อัตราตรวจจับattack
Event4703ใหม่ประเมิน11/11และmatch11/11 ทั้งหมดบันทึกProcessName=svchost.exe, SubjectUserSid=S-1-5-18 และรายการสิทธิ์เหมือนกัน มีAssignPrimaryToken/TakeOwnership/LoadDriver/Backup/Restore/SystemEnvironmentตรงsubset
มีความเสี่ยงroutine service/WMI noiseตามเอกสารMicrosoft แต่ไม่มีlabelอิสระยืนยันว่า11รายการนี้ได้รับอนุมัติหรือเป็นการโจมตี จึงยังนับTP/FPไม่ได้ qualityยังN/A
11eventไม่เท่ากับ11incident ไม่มีการรวมเหตุการณ์หรือcorrelateให้อัตโนมัติ ผล/FPเดิมไม่เปลี่ยน และยังไม่เคยมีคะแนนสำหรับพฤติกรรมใหม่นี้ก่อนเพิ่มกฎ จึงไม่ถือว่าFPก่อนหน้าเป็นศูนย์

## 7. ใช้กับlogของตัวเอง

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/token_privilege_enable.yml --events samples/token_privilege/events.jsonl --output output/my-token-privilege --overwrite
```

เปลี่ยนeventsเป็นJSONLของตัวเองหลังnormalizeฟิลด์ให้ตรงcontractโดยรักษาต้นฉบับและprovenance รายงานHTMLอ่านรายละเอียด และJSONให้โปรแกรมอื่นใช้raw/checks/context/label/hashต่อได้
ก่อนเพิ่มexceptionให้ตรวจprocess identity, signer/hash, subject/target logon, approvalและหลักฐานการใช้สิทธิ์จริง ไม่ยกเว้นทั้งSYSTEMหรือชื่อsvchost
ชนิดที่ยังไม่รองรับทั้งหมดดูได้ใน[ตาราง527เหตุการณ์](../docs/UNSUPPORTED_LOG_TYPES.md)
