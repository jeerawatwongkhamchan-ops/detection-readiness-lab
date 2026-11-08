# บทที่ 25: Script host กับความพยายามเรียกprivileged system service

## 1. เลือกกฎจาก508เหตุการณ์

Security4673มี7รายการพร้อมProcessName/PrivilegeList มากกว่าPowerShell600/6ที่เป็นlifecycleและSysmon18/5ที่เป็นpipe connection จึงเพิ่มการตรวจservice-call attemptก่อน
กลุ่มใหญ่4658/223,800/126,4690/112ยังขาดpayloadหรือต้องเชื่อมobject/process context ไม่เดาidentityเพื่อเพิ่มตัวเลขcoverage
[Microsoftอธิบาย4673](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4673)ว่าเป็นความพยายามทำprivileged system service operation และมีได้ทั้งsuccess/failure audit
ต่างจาก4703ที่ดูการปรับสถานะสิทธิ์ในtoken และไม่ใช่การติดตั้งWindows serviceผ่านSCM

## 2. กฎสองเงื่อนไข

[script_host_privileged_call.yml](../rules/script_host_privileged_call.yml) รับcanonical source=Microsoft-Windows-Security-Auditing และEventID=4673แบบจำนวนเต็ม

```yaml
detection:
  selection_process:
    ProcessName|script_host: PowerShell/WSH/HTA
  selection_privilege:
    PrivilegeList|privilege_named: Present
  condition: selection_process and selection_privilege
```

เงื่อนไขแรกใช้basenameตรงชื่อpowershell.exe,pwsh.exe,wscript.exe,cscript.exe,mshta.exe ไม่ใช้substringหรือยืนยันbinaryจากชื่อ
เงื่อนไขสองต้องมีชื่อprivilegeที่อ่านรูปแบบได้อย่างน้อยหนึ่งชื่อ ใช้ชื่อเต็มSe...PrivilegeแบบASCII คั่นด้วยspace/tab/CR/LF
รวมสิทธิ์ที่Windowsจัดเป็นnon-sensitiveด้วย เช่นProfileSingleProcess/CreateGlobal จึงไม่เรียกทุกmatchว่าสิทธิ์อันตรายหรือการยกระดับสิทธิ์
เป็นfixed local Detlab profileระดับlow ไม่ใช่Sigma engineทั่วไป

| ข้อมูล | ผล |
|---|---|
| powershell.exe + SeProfileSingleProcessPrivilege | match |
| wscript.exe + หลายชื่อprivilegeแยกบรรทัด | match |
| conhost.exe + รายชื่อที่ถูกแบบ | ไม่match: นอกรายการscript host |
| script host + PrivilegeListเป็น - | ไม่match: ไม่มีชื่อในฟิลด์นี้ |
| PrivilegeListเป็น - แต่EnabledPrivilegeListมีชื่อ | ไม่match: ไม่แทนฟิลด์กัน |
| รายชื่อคั่นด้วยcommaหรือมีgarbageผสม | UNKNOWN |
| ไม่มีProcessName/PrivilegeList | UNKNOWN |
| callerไม่ตรง + PrivilegeListเสีย | FALSE + UNKNOWN → UNKNOWN |

## 3. Pythonและการใช้parserร่วมกับ4703

[token_privileges.py](../detlab/token_privileges.py) แยก`privilege_tokens()`เป็นส่วนตรวจsyntaxร่วมกัน:

1. ตรวจASCII/control charactersและseparatorที่ประกาศไว้ ไม่รับUnicodeเลียนแบบ/NBSP/comma
2. `strip()`ตัดseparatorหัวท้าย ถ้าเหลือ`-`คืนlistว่าง หมายถึงไม่มีชื่อที่บันทึกไว้
3. `split()`แยกรายชื่อ แล้วใช้regex`fullmatch()`ตรวจทุกtokenก่อนตัดสิน ไม่ให้ชื่อที่ดูถูกต้องหนึ่งชื่อกลบข้อความเสียอีกชื่อ
4. รายชื่อที่ผ่านเป็นเพียงsyntaxที่รองรับ ไม่ใช่การตรวจenumชื่อprivilegeWindowsทั้งหมดหรือจัดระดับsensitivity

`privilege_any()`เดิมของ4703ยังกรอง10ชื่อที่เฝ้าระวังและคืนผล/ข้อความเดิมทุกแบบ ส่วน`privilege_named()`ใหม่ของ4673ตรวจเพียงว่ามีชื่อในattemptหรือไม่
มีregression testsสำหรับข้อความเดิมทั้งhyphen/invalid/malformed/matched และเปรียบเทียบactualpublic17-rule baselineรุ่นก่อนรวม4703แล้วเหมือนเดิม

[detection.py](../detlab/detection.py) เพิ่มsource/selectors/operatorใหม่และใช้ตัวตรวจชื่อhostเดิม โดยแปลdiagnosticคำว่าImageเป็นProcessNameเฉพาะฟิลด์ใหม่ ไม่เปลี่ยนกฎDNSเดิม
Required fieldsคือsource,EventID,ProcessName,PrivilegeList ใช้AND/UNKNOWN policyเดิม

## 4. รายงานเก็บหลักฐานอย่างไร

[report.py](../detlab/report.py) เพิ่มProcessName, PrivilegeList, Service, ObjectServer, EventType/Keywords, subject/logonและChannelตามต้นฉบับ
EventTypeและKeywordsเป็นoptional raw context ไม่ได้decodeหรือเดาผลสำเร็จ และไม่ยืนยันว่าServiceหมายถึงSCM service
ProcessIdขาดจะไม่ใช้ExecutionProcessIDของproviderแทน ไม่มีการอ่านMessageมาเติมidentityหรือแทนPrivilegeListด้วยฟิลด์token
ไม่มีการเรียกOS/privilege/service API หรือcorrelate4703/4673เป็นincidentให้อัตโนมัติ

## 5. ชุดจำลองและFP/FN

[36ตัวอย่างพร้อมlabel](../samples/privileged_call/README.md) ส่งเข้ากฎใหม่17:16sourceตรง+1sourceUNKNOWN ประเมินและให้คะแนน11 ได้ **TP3/TN4/FP3/FN1** อีก6UNKNOWNไม่เข้าmatrix

- K01–K03: scenarioระบุattemptที่ไม่ได้รับอนุญาตจากscript hosts รวมกรณีoutcome/serviceไม่มีข้อมูล
- K04–K06: profiling, global-object operationsและdiagnosticsที่ได้รับอนุมัติ กฎยังmatchพฤติกรรมจึงเป็นFPสำหรับเป้าหมายเฝ้าระวังงานไม่ได้รับอนุญาต
- K04/K06เป็นaudit failureแต่ยังเป็นงานที่อนุมัติได้ การล้มเหลวไม่เท่ากับเจตนาโจมตี
- K11: Python attemptที่ไม่ได้อนุมัติ อยู่นอกfixed host listจึงเป็นscope-limit FN

TNบางส่วนเป็นparser controls และprecision50%/recall75%ของfixtureที่จงใจท้าทายนี้ไม่ใช่production accuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_call_pack
.\.venv\Scripts\python.exe -m unittest tests.test_privileged_call tests.test_call_pack tests.test_token_privileges -v
```

เปิด output/privileged-call-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPแล้วเปิดK04–K06 เทียบlabelอนุมัติกับสองpredicateและaudit outcome
K03แสดงข้อมูลoutcome/service/ProcessIdที่ไม่มี ส่วนK10สาธิตไม่ใช้EnabledPrivilegeListแทน

## 6. เปรียบเทียบpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_call_pack --public
node tests/call_browser.cjs --public
```

[comparator](../tools/compare_call_pack.py) ใช้public attack-emulation labที่เตรียมไว้พร้อมตรวจhash ไม่ใช่หลักฐานincidentจริงขององค์กร และตรวจ17rule snapshots/ผล/labelsเดิมให้เหมือนเดิม

| ตัวชี้วัด | ก่อน17กฎ | หลัง18กฎ |
|---|---:|---:|
| เหตุการณ์ที่มีกฎรองรับ | 2,854 (84.89%) | 2,861 (85.10%) |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,851 (84.80%) | 2,858 (85.01%) |
| ยังไม่มีกฎรองรับ | 508 | 501 |
| รองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,983 | 2,990 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 174 | 178 |

เพิ่มsource/evaluated coverage7/3362=0.2082จุดเปอร์เซ็นต์ Event4673ใหม่ประเมิน7/7 match4ไม่match3
4matchคือotrf-empire:257/341/643/1819: WScript1และPowerShell3 มีProfileSingleProcess2และCreateGlobal2 ทั้งหมดบันทึกEventType=AUDIT_FAILURE เช่นเดียวกับทั้ง7รายการ
จึงเป็นหลักฐานattemptที่รายงานว่าล้มเหลว ไม่ใช่successful use/elevation ไม่มีlabelอิสระยืนยันการอนุมัติ จึงยังนับTP/FPไม่ได้ และ3nonmatchesไม่ใช่TN
public qualityยังN/A ไม่สรุปเจตนาจากfailureหรือชื่อdataset และไม่รวม4eventเป็นจำนวนincidentอัตโนมัติ

## 7. ใช้กับข้อมูลตัวเอง

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/script_host_privileged_call.yml --events samples/privileged_call/events.jsonl --output output/my-privileged-call --overwrite
```

เปลี่ยนeventsเป็นJSONLที่normalizeตรงcontractพร้อมprovenance HTMLอ่านรายละเอียดและJSONให้โปรแกรมอื่นใช้raw/checks/context/labels/hashต่อได้
ก่อนทำexceptionให้ตรวจcaller identity/hash, process tree, subject/logon, Service/ObjectServer, audit outcomeและindependent approval อย่าใช้failed auditเป็นหลักฐานความปลอดภัยหรือเจตนาร้ายโดยลำพัง
ดู[ชนิดLogที่ยังไม่รองรับ501เหตุการณ์](../docs/UNSUPPORTED_LOG_TYPES.md) ตอนนี้มี18กฎและเพดาน32กฎต่อpackยังเหมือนเดิม
