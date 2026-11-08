# บทที่ 15: Security4663 และการอ่านค่า Registry ที่ควรสืบสวน

## 1. เลือกจาก992เหตุการณ์ที่ยังไม่มีกฎ

กลุ่มใหญ่สุดคือ4658จำนวน223รายการ แต่เป็น handle-close ที่ให้บริบทสำหรับตรวจพฤติกรรมเดี่ยวได้น้อย
PowerShell800มี126รายการ แต่ชุดนี้ไม่มีข้อความคำสั่งให้ตรวจ การสร้างกฎรับ source อย่างเดียวไม่ได้ทำให้ประเมินพฤติกรรมได้จริง
4656มี112รายการ เป็นการขอ handle ส่วน4663มี96รายการและบันทึกการใช้ access right กับ object จึงเลือก4663เพื่อเริ่มสืบสวนการ query Registry ที่อาจเกี่ยวข้องกับ credential access
4103/87และDNS55เป็นตัวเลือกที่มีประโยชน์เช่นกัน แต่รอบนี้เลือกชนิดที่มี object/type/mask แยกฟิลด์พร้อมแล้ว

นี่ไม่ใช่กฎยืนยันขโมยรหัสผ่าน การ query LSA root อาจเป็นงานระบบปกติ ต้องตรวจ process/subject/approval และหลักฐานอื่นประกอบ

## 2. กฎมีสามเงื่อนไข

[sensitive_registry_read.yml](../rules/sensitive_registry_read.yml):

```yaml
logsource:
  product: windows
  category: registry_sensitive_read
  service: security
detection:
  selection_type:
    ObjectType|equals: Key
  selection_path:
    ObjectName|sensitive_registry_tree: SAM/SECURITY/LSA
  selection_access:
    AccessMask|bitmask_any: '0x1'
  condition: selection_type and selection_path and selection_access
```

ก่อนตรวจ predicates ต้องเป็น canonical `Microsoft-Windows-Security-Auditing` และ EventID **จำนวนเต็ม4663**
ObjectType ต้องเป็น Key, path ตรง tree ที่เลือก และ mask มี bit0x1 จึง match
bit0x1 หมายถึง KEY_QUERY_VALUE เมื่อเป็น Registry Key; ห้ามนำความหมายนี้ไปใช้กับ File object
ถ้าขาดฟิลด์ใด จะ UNKNOWN แม้อีกเงื่อนไข FALSE ตาม readiness policy เดิม
profile/operator นี้เป็นของ Detlab ไม่ใช่การรองรับ Sigma เต็มรูปแบบ

## 3. Python ตรวจ path

ใน [sensitive_registry.py](../detlab/sensitive_registry.py) ฟังก์ชัน `sensitive_registry_tree()` คืน `(ผล, เหตุผล)` โดย True/False/None แทนตรง/ไม่ตรง/UNKNOWN

1. ตรวจ control characters แล้ว `casefold()` และ `split('\\')` เพื่อเทียบส่วนชื่ออย่างชัดเจน
2. รองรับ native MACHINE, HKLM และ HKEY_LOCAL_MACHINE
3. hive ที่ไม่รู้จักหรือ path มีส่วนว่างเป็น UNKNOWN แม้เป็น path ของ user hive ที่รู้จักก็ตาม; bare known non-machine hive เป็น FALSE ได้
4. SAM/SECURITY ตรงทั้ง root และ descendants โดย SAMBackup/SECURITYBackup ไม่ตรง
5. LSA ต้องอยู่ใต้ SYSTEM/CurrentControlSet/Control/Lsa หรือ SYSTEM/ControlSetNNN/Control/Lsa รวม descendants โดยใช้ regex ตรวจชื่อ control set แบบสามหลัก
6. LsaBackup และ path อื่น FALSE ตามขอบเขตที่ประกาศ ไม่ใช่คำรับรองว่าปลอดภัย

ต่างจากกฎ service ที่ต้องรู้ active-set mapping: กฎนี้ตั้งใจตรวจทุก numbered control set ที่บันทึกไว้ จึงไม่ต้องเดาว่า ControlSet001 เท่ากับ CurrentControlSet และไม่ได้อ้างว่าเป็น active set
ไม่อ่าน Registry จริงหรือดึงความลับจากเครื่อง

## 4. Python ตรวจ access mask และอธิบายผล

ใช้ `access_mask()` เดิมใน [detection.py](../detlab/detection.py) รับจำนวนเต็ม unsigned32 หรือ hex string ที่มี0xนำหน้า
boolean, ค่าติดลบ, float, stringเลขฐานสิบหรือ mask ยาวเกินขอบเขตเป็น UNKNOWN

```python
bool(actual_mask & 0x1)
```

`&` เป็น bitwise AND เช่น0x20019มี query bit เช่นเดียวกับ0x1 แต่0x2ไม่มี query bit
การตรวจทั้งสามเงื่อนไขใช้ loop/AND เดิมของ engine เพิ่มข้อความ “All conditions matched” เมื่อมีสามเงื่อนไข โดยคงข้อความเดิมของกฎสองเงื่อนไขไว้
รายงาน HTML เปลี่ยนจำนวน selectors ตามกฎจริง และใช้ข้อความขอบเขต fixed profiles แทนข้อจำกัดเก่าที่ระบุเฉพาะสอง selectors

[report.py](../detlab/report.py) เพิ่ม ProcessName, subject/logon, HandleId, ObjectName/ObjectType/AccessMask และเวลา/channel เป็นบริบท
ไม่เดา actor จาก Message และไม่ยกเว้น SYSTEM, administrator หรือชื่อ svchost.exe อัตโนมัติ

## 5. ชุดจำลองและการอ่าน FP/FN

[ตัวอย่าง26รายการ](../samples/sensitive_read/README.md) ส่งเข้ากฎใหม่17รายการ:16 source ตรง +1 EventID เป็น string จึง source ไม่ชัด
ให้คะแนนได้11รายการ: **TP3/TN4/FP3/FN1** อีก6รายการไม่เข้า matrix เพราะข้อมูลไม่ครบ/source ไม่ชัด
FP คือ A04 backupอ่านSAM, A05 security auditอ่านLSA และ A06 endpoint scannerอ่านSECURITY โดยทุก scenario มีการอนุมัติอิสระจากผลกฎ
FN คือ A11 อ่าน configuration ของ credential provider อื่นนอกสามtreeที่เลือก จึงแสดงข้อจำกัดเมื่อเป้าหมายสืบสวนกว้างกว่า ไม่ได้พิสูจน์ว่ามีข้อมูลลับหรือกู้ credentials ได้
TN บางรายการเป็น object-type/mask controls ที่สร้างขึ้นทดสอบ logic ไม่ใช่ข้อมูลวัดความแม่นยำในการใช้งานจริง

```powershell
.\.venv\Scripts\python.exe -m tools.compare_sensitive_pack
.\.venv\Scripts\python.exe -m unittest tests.test_sensitive_read tests.test_sensitive_pack -v
```

เปิด `output/sensitive-read-comparison/synthetic/after/report.html` เลือกกฎใหม่ กรอง FP เปิด A04 จะเห็นสามเงื่อนไขและเหตุผลอนุมัติ
ลอง A08 ที่ชนิดFileเพื่อดูว่า maskอย่างเดียวไม่พอ และ A13 ที่ maskเสียเพื่อดู UNKNOWN

## 6. ผลบน public lab เดิม

```powershell
.\.venv\Scripts\python.exe -m tools.compare_sensitive_pack --public
node tests/sensitive_browser.cjs --public
```

ใช้ input เดิมที่เตรียมไว้และตรวจ hash; [comparator](../tools/compare_sensitive_pack.py) ยืนยันว่าเจ็ด rule snapshots และผล/labelsเดิมเหมือนกัน

| บน3,362เหตุการณ์เดิม | ก่อน7กฎ | หลัง8กฎ |
|---|---:|---:|
| source ที่มีกฎรองรับ | 2,370 | 2,466 |
| เหตุการณ์ไม่ซ้ำที่ข้อมูลครบให้ประเมิน | 2,370 | 2,466 |
| Coverage ต่อทั้งหมด | 70.49% | 73.35% |
| ยังไม่มีกฎรองรับ | 992 | 896 |
| คู่ event–rule | 2,499 | 2,595 |
| เหตุการณ์ไม่ซ้ำที่ matchอย่างน้อยหนึ่งกฎ | 3 | 73 |

เพิ่ม96รายการ หรือ2.86จุดเปอร์เซ็นต์ คิดเป็น9.68%ของ992รายการที่เหลือก่อนรอบนี้
Event4663ทั้ง96เป็น Key/mask0x1:70LSAตรงกฎ,17Environmentและ9Winlogonไม่ตรงขอบเขต
ผลใหม่70matchesยังไม่ใช่70incidentsหรือ70TP เพราะอาจเป็นกิจกรรมซ้ำและไม่มี labelอิสระ

จาก ProcessName ที่บันทึก:64matchesเป็นsvchost.exe,2powershell.exe และอย่างละ1เป็นwscript.exe,conhost.exe,WmiPrvSE.exe,whoami.exe
นี่เป็นบริบทให้ตรวจสอบต่อ ไม่ได้ยืนยันว่าชื่อไฟล์สะท้อนตัวตนแท้จริงหรือการอนุมัติ และไม่ควรนำ64svchostไปนับเป็นFPโดยไม่มีหลักฐาน
public data เป็น attack-emulation lab จึงยังไม่คำนวณ public TP/TN/FP/FN; metricsเป็นN/A และ FP IDsเป็นnull
กฎนี้มี captured matchesให้ตรวจ แต่คุณภาพpositive/negativeที่ให้คะแนนยังยืนยันได้เฉพาะชุดจำลอง

รายงานอยู่ `output/sensitive-read-comparison/original-public/before/report.html` และ `after/report.html` พร้อม JSON/comparison.json
[Log ที่ยังไม่มีกฎ](../docs/UNSUPPORTED_LOG_TYPES.md) เหลือ32กลุ่ม รวม896รายการ

## 7. ข้อจำกัดและการลด noise

4663ต้องมี audit/SACL ที่เหมาะสมจึงเกิด Log การไม่มี event ไม่ได้พิสูจน์ว่าไม่เกิดการอ่าน
Logไม่บอกว่าค่าใดถูก query, ได้ข้อมูลอะไร หรือมีการ exfiltrate และไม่ตรวจการอ่านไฟล์hiveจากdisk/วิธีอื่นด้วยกฎนี้
การลด FP ควรใช้ process identity/hash/signer, parent process, subjectและapproval ที่ตรวจสอบได้ พร้อมทดสอบ positives ก่อนเพิ่มข้อยกเว้น

อ้างอิง: [Microsoft4663](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663), [KEY_QUERY_VALUEและmask](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights)
