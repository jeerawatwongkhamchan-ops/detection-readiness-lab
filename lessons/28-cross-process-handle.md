# บทที่28: เปรียบเทียบสองฟิลด์เพื่อดูhandle duplicationข้ามprocess

## ทำไมรอบนี้เลือกกลุ่มใหญ่112รายการ

จาก491รายการ Event4690มีSourceProcessId/TargetProcessIdครบ112รายการ ทุกคู่เป็นคนละPID จึงตรวจพฤติกรรมระดับrecordนี้ได้ แม้ยังไม่รู้ชื่อprocessหรือobject
ก่อนหน้านี้กลุ่มนี้ยังไม่เหมาะกับกฎที่อ้างLSASS/credential theftเพราะขาดidentity รอบนี้เพิ่มเฉพาะมุมมองhandle-tracingที่หลักฐานรองรับ ไม่เดาidentityเพื่อเพิ่มcoverage
[Microsoftอธิบาย4690](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4690)ว่าเป็นattemptทำสำเนาhandle และการตีความด้านsecurityต้องมีบริบทที่ต้องการติดตามชัดเจน

## กฎสามเงื่อนไข

[cross_process_handle.yml](../rules/cross_process_handle.yml) ใช้canonical Security-Auditing/4690 integer:

1. ChannelตรงSecurity
2. SourceProcessIdมีค่าตัวเลขต่างจากTargetProcessId
3. TargetProcessIdอยู่ในรูปแบบuint32ที่รองรับ

ตัวที่3ทำให้dependencyปลายทางปรากฏในrequired fieldsชัดเจน ส่วนChannelFALSEกับPIDที่อ่านไม่ได้ยังเป็นUNKNOWNตามpolicyเดิม
เป็นlow severity investigation signal ไม่ใช่credential-theft verdict และเป็นoperatorเฉพาะDetlab

## Pythonทีละส่วน

[handle_events.py](../detlab/handle_events.py) มีrecorded_pid(): ใช้type(value)is intเพื่อไม่รับboolean ตรวจช่วง0ถึง0xffffffff หรือรับhex stringที่ขึ้นต้น0x/0Xและมี1–8หลักASCII แล้วint(value,16)เพื่อเปรียบเทียบโดยไม่สนรูปแบบตัวอักษร

| Source / Target | ผล |
|---|---|
| 0x10 / 0x20 | ต่างกัน → ผ่านpredicate |
| 16 / 0x00010 | เท่ากัน → ไม่ผ่าน |
| true / 0x20 | UNKNOWN: boolไม่ใช่PID |
| 0x10 / "32" | UNKNOWN: decimal stringยังไม่อยู่ในcontract |
| 0x10 / ไม่มีTargetProcessId | UNKNOWN ระบุฟิลด์TargetProcessId |

PID0หรือค่าสูงสุดที่อ่านได้เป็นเพียงsyntax ไม่ยืนยันว่ามีprocessนั้นอยู่จริง
[detection.py](../detlab/detection.py) เพิ่มpid_validกับpid_differentก่อนgeneric string guard เพื่อรับinteger PIDได้ checkactualของการเปรียบเทียบเก็บdictionaryสองค่าดิบ พร้อมเหตุผลแสดงค่าที่parseแล้ว
เพิ่มerror_fieldเฉพาะเมื่อdependencyTargetProcessIdเสีย evaluatorใช้ค่านี้จัดmissing/invalid fields ไม่กล่าวโทษSourceที่ถูกต้อง และdeduplicateรายการปัญหา ส่วนcheckเก่าไม่มีค่านี้จึงทำงานแบบเดิม

## หลักฐานในรายงาน

[report.py](../detlab/report.py) เก็บsource/target PID, source/target handle, subject/logon, Channelและaudit outcomeตามต้นฉบับ ไม่ใช้ExecutionProcessIDเป็นผู้กระทำ
PID4ไม่ถูกแปลงเป็นSystemหรือLSASS ไม่มีชื่อobject/access rights/credential recoveryที่ยืนยันจากeventนี้เพียงรายการเดียว
ต้องตรวจprocess/object/host/time/logon/approvalเพิ่ม โดยระวังPID/handle reuse ไม่มีการcorrelateหรือรวมเป็นincidentอัตโนมัติ และไม่เรียกOSหรือทำสำเนาhandleจริง

## ผลpublicเดิม3,362รายการ

| ตัวชี้วัด | ก่อน20 | หลัง21 |
|---|---:|---:|
| มีกฎรองรับ | 2,871 (85.40%) | 2,983 (88.73%) |
| ประเมินได้ | 2,867 (85.28%) | 2,979 (88.61%) |
| ไม่มีกฎรองรับ | 491 | 379 |
| รองรับแต่UNKNOWN | 4 | 4 |
| คู่event–rule | 3,000 | 3,112 |
| matched events | 179 | 291 |

เพิ่มsource/evaluated coverage112/3362=3.33จุดเปอร์เซ็นต์ ทั้ง112คู่PIDต่างกันและบันทึกAUDIT_SUCCESS จึงmatch แต่ไม่มีlabelอิสระยืนยันการอนุมัติ publicTP/FP/precision/recall/FPRยังN/A
ข้อมูลเป็นpublic attack-emulation lab ไม่ใช่incidentจริงขององค์กร และ112matchesไม่ใช่112attacksหรือ112incidents งานIPC/debugger/serviceตามปกติก็ทำแบบนี้ได้ ผลของ20กฎเดิมไม่เปลี่ยน

## ชุดจำลองและการใช้งาน

[39ตัวอย่าง](../samples/handle_duplicate/README.md) กฎใหม่route17:16sourceตรง+1sourceUNKNOWN ให้คะแนน11เป็นTP3/TN4/FP3/FN1 อีก6UNKNOWNไม่เข้าmatrix
FP D04–D06เป็นIPC/debugger/serviceที่อนุมัติ FN D11เป็นsame-process handle misuseที่ไม่ได้อนุมัติแต่นอกcross-process scope บางTNเป็นboundary controls ค่าสถิติfixtureไม่ใช่production accuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_duplicate_pack --public
.\.venv\Scripts\python.exe -m unittest tests.test_handle_duplicate tests.test_duplicate_pack -v
```

เปิดoutput/handle-duplicate-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPเปิดD04–D06 แล้วดูD13สำหรับTargetProcessIdที่ขาด
publicafterเลือกกฎใหม่เพื่อดู112รายการ แต่ละrecordมีPID/handleดิบและผลเปรียบเทียบ HTMLอ่านหลักฐาน ส่วนJSONเก็บactualpair/error_field/context/labels/hashให้โปรแกรมอื่นใช้ต่อ error_fieldเป็นoptional additive fieldเฉพาะdependencyerror
ก่อนทำexceptionต้องตรวจobject/process identityและapprovalเพิ่ม ไม่ใช้PIDหรือAUDIT_SUCCESSเป็นหลักฐานความปลอดภัย ดู[ชนิดที่เหลือ379รายการ](../docs/UNSUPPORTED_LOG_TYPES.md)
