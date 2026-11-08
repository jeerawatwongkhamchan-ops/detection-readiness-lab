# บทที่30: Script host ปิดhandle — ข้อมูลวงจรชีวิตสำหรับสืบสวน

## เหตุผลที่เลือกจาก253รายการ

Event4658จำนวน223รายการมีProcessName/HandleIdครบ จึงเพิ่มมุมมองscript-host closureเพื่อไล่ตรวจวงจรhandleต่อจาก4656request/4663use/4690duplicateได้ แต่ไม่ได้correlateให้อัตโนมัติ
[Microsoftอธิบาย4658](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4658)ว่าhandleถูกปิด ไม่ได้แปลว่าobjectถูกลบหรือมีเจตนาลบร่องรอย งานcleanupปกติเกิดบ่อยจึงใช้เป็นinvestigation contextระดับlow ไม่ใช่standalone attack alert

## กฎสามเงื่อนไข

[script_handle_close.yml](../rules/script_handle_close.yml) รับcanonicalSecurity-Auditingและinteger4658:

1. ChannelตรงSecurity
2. ProcessNameตรงscript-host basenameในรายการpowershell.exe/pwsh.exe/wscript.exe/cscript.exe/mshta.exe
3. HandleIdอยู่ในรูปแบบuint64ที่รองรับและไม่เป็นศูนย์

Required fieldsคือsource/EventID/Channel/ProcessName/HandleId หากมีUNKNOWNจะไม่ตัดสินmatch รวมถึงcallerไม่ตรงแต่HandleIdเสีย

## Pythonทีละส่วน

[handle_events.py](../detlab/handle_events.py) เพิ่มhandle_nonzero()แยกจากrecorded_pid()เดิม เพราะhandleเป็นpointer-sized valueจึงรองรับ64บิต ส่วนPIDเดิมยัง32บิตและผลเดิมไม่เปลี่ยน
ใช้type(value)is intเพื่อไม่รับbool ตรวจช่วง0ถึง2**64-1 หรือregexfullmatchข้อความhex0x/0Xตามด้วย1–16หลัก แล้วint(value,16)เพื่อตรวจว่าไม่เป็นศูนย์ ไม่lookupหรือปิดhandleจริง

| ค่า | ผล |
|---|---|
| 256 หรือ0x100 | TRUE |
| 0xffffffffffffffff | TRUEเฉพาะsyntax/nonzero ไม่ยืนยันlivehandle |
| 0/0x0000 | FALSE: นอกnonzero scope |
| true,1.0,"256",hexเกิน64บิต | UNKNOWN |
| ไม่มีHandleId | UNKNOWN ระบุฟิลด์ที่ขาด |

[detection.py](../detlab/detection.py) ตรวจoperatorใหม่นี้ก่อนgeneric string guardเพื่อรองรับinteger และใช้script_hostตัวเดิม
[report.py](../detlab/report.py) เก็บProcessName/ProcessId/HandleId/SubjectLogonId/ObjectServer/auditตามต้นฉบับ ProcessIdขาดจะไม่ใช้ExecutionProcessIDของproviderแทน
ชื่อprocessไม่ยืนยันbinary authenticity และhandleเลขเดิมอาจถูกใช้ซ้ำ ต้องตรวจhost/time/process/logonและหลักฐานobjectเพิ่ม ไม่มีการสรุปaccessrights/deletion/theftหรือauthorizationจากclosure

## ผลpublicเดิม3,362รายการ

| ตัวชี้วัด | ก่อน22 | หลัง23 |
|---|---:|---:|
| มีกฎรองรับ | 3,109 (92.47%) | 3,332 (99.11%) |
| ประเมินได้ | 3,078 (91.55%) | 3,301 (98.19%) |
| ไม่มีกฎรองรับ | 253 | 30 |
| รองรับแต่UNKNOWN | 31 | 31 |
| คู่event–rule | 3,238 | 3,461 |
| matched events | 390 | 475 |

เพิ่มsource/evaluated coverage223/3362=6.63จุดเปอร์เซ็นต์ กฎใหม่ประเมิน223/223:85script matches(PS73/WSH12)และ138other-process nonmatches
ไม่มีlabelอิสระยืนยันการอนุมัติ จึงยังไม่นับTP/FP/TN publicqualityเป็นN/A งานcleanupปกติmatchได้มาก และ85recordsไม่ใช่85attacks/incidents
ข้อมูลเป็นpublic attack-emulation lab ไม่ใช่incidentจริงขององค์กร ความครอบคลุมในการประเมินเกือบ100%ไม่ใช่ความสามารถตรวจภัยเกือบ100% ผล22กฎเดิมไม่เปลี่ยน

## ชุดจำลองและการใช้

[41ตัวอย่าง](../samples/handle_close/README.md) กฎใหม่route17:16sourceตรง+1sourceUNKNOWN ให้คะแนน11เป็นTP3/TN4/FP3/FN1 อีก6UNKNOWNไม่เข้าmatrix
TPมาจากscenarioที่กำหนดอย่างอิสระให้closureเป็นจุดไล่ตรวจในกิจกรรมไม่ได้รับอนุญาต ไม่ได้อนุมานความผิดจากการปิดhandle
FP C04–C06คือmanagement/developer/diagnostics cleanupที่อนุมัติ FN C11คือnon-script closureที่scenarioต้องตรวจแต่นอกhost subset บางTNเป็นboundarycontrols ค่านี้ไม่ใช่production accuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_close_pack --public
.\.venv\Scripts\python.exe -m unittest tests.test_handle_close tests.test_close_pack -v
```

เปิดoutput/handle-close-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPเปิดC04–C06 ดูlabelกับสามpredicate C02แสดงhandle64บิตและC03แสดงProcessIdที่ไม่มีข้อมูล
publicafterเลือกกฎใหม่เพื่อดู223รายการ กรองMatchedเห็น85รายการ HTMLอ่านหลักฐาน ส่วนJSONมีraw/checks/context/labels/hashให้โปรแกรมอื่นใช้ต่อ
ก่อนทำexceptionต้องตรวจapproval/process/objectและวงจรhandle ไม่ใช้การปิดhandleเป็นหลักฐานลบร่องรอย ดู[ชนิดที่เหลือ30รายการ](../docs/UNSUPPORTED_LOG_TYPES.md) และUNKNOWN31ยังต้องปรับคุณภาพข้อมูลต่างหาก
