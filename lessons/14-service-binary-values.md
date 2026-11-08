# บทที่ 14: ImagePath และ ServiceDll บน Sysmon13

## 1. เพิ่มพฤติกรรมบนชนิด Log เดิม

กฎ Event12 ก่อนหน้าตรวจการสร้าง/ลบคีย์ระดับชื่อ service/driver รอบนี้เพิ่ม **การตั้งค่า binary configuration** ผ่าน Event13
เป้าหมายคือ ImagePath ใต้ชื่อ service/driver และ ServiceDll ใต้ Parameters ของ service
ช่วยเริ่มสืบสวนการเปลี่ยนปลายทาง binary แต่ยังไม่ยืนยันว่าถูกใช้งานหรือเป็นการโจมตี
SetValue ไม่ได้ให้ค่าเดิมเสมอไป จึงบอกไม่ได้ว่าค่าเดิมต่างจากค่าที่เห็นหรือไม่ รวมถึงอาจเป็นการตั้งค่าเริ่มต้นหรือเขียนค่าเดิมซ้ำ

## 2. อ่านกฎ YAML

[service_binary_value.yml](../rules/service_binary_value.yml) ใช้ profile เฉพาะของ Detlab:

```yaml
logsource:
  product: windows
  category: registry_service_value
  service: sysmon
detection:
  selection_path:
    TargetObject|service_binary_value: ImagePath/ServiceDll
  selection_action:
    EventType|equals: SetValue
  condition: selection_path and selection_action
```

source contract คือ canonical Microsoft-Windows-Sysmon และ EventID **จำนวนเต็ม13**
ต้อง TRUE ทั้งสอง selection จึง match; ชนิดข้อมูลผิดหรือข้อมูลที่จำเป็นหายเป็น UNKNOWN
นี่เป็น operator/profile ของ Detlab ไม่ใช่การรองรับ Sigma เต็มรูปแบบ

## 3. Python ตรวจตำแหน่งอย่างไร

เพิ่มฟังก์ชัน `service_binary_value()` ใน [service_registry.py](../detlab/service_registry.py) โดยใช้ parser `service_root_key()` เดิมร่วมกัน และไม่เปลี่ยนพฤติกรรมกฎ lifecycle

1. เรียก parser เดิมตรวจ hive, control characters, ส่วน path ที่หาย และ active-control-set mapping
2. ถ้าเป็น path ระดับชื่อ service อย่างเดียว ยังไม่มีส่วน value จึง UNKNOWN
3. ใช้ `split('\\')` แยกส่วน และ `casefold()` เพื่อเทียบชื่อแบบไม่สนตัวพิมพ์
4. ถ้าส่วนสุดท้ายเป็น ImagePath ตัดออกหนึ่งส่วน; ถ้าสองส่วนสุดท้ายเป็น Parameters/ServiceDll ตัดออกสองส่วน
5. ส่ง path ที่เหลือกลับเข้า `service_root_key()` ต้องเป็นคีย์ service/driver โดยตรง จึง TRUE
6. คืน tuple `(ผล, เหตุผล)` ให้ engine เก็บค่าต้นฉบับและเหตุผลรายเงื่อนไข

| TargetObject หลัง Services | ผล path |
|---|---|
| `Example\ImagePath` | TRUE |
| `Example\Parameters\ServiceDll` | TRUE |
| `Example\Start` | FALSE: ค่าอื่น |
| `Example\ImagePathBackup` | FALSE: ชื่อไม่ตรง |
| `Example\Parameters\ImagePath` | FALSE: ไม่ใช่ตำแหน่งที่เลือก |
| `Example\ServiceDll` | FALSE: อยู่นอก canonical Parameters/ServiceDll shape |
| `Example` | UNKNOWN: ไม่มีส่วน value ที่ต้องใช้ |

HKLM, HKEY_LOCAL_MACHINE และ native MACHINE รองรับเหมือนบทก่อน ส่วน ControlSet001 ยัง UNKNOWN เพราะไม่มี active-set mapping

**ข้อสมมติของ flattened TargetObject:** ชื่อ value ใน Registry อาจมี backslash ได้ ข้อความเส้นเดียวจึงไม่พิสูจน์ขอบเขต key/value โดยอิสระ
กฎนี้ค้นหา canonical recorded shapes ตามการ mapping ปกติของ Sysmon โดยเหตุผลของ positive ระบุ `boundary assumed` ไว้ชัดเจน
หากต้องยืนยัน object identity ต้องตรวจ schema ของ provider/collector หรือหลักฐาน key/value ที่แยกกัน ไม่อ้างว่า parser นี้แก้ความกำกวมทั่วไปได้

## 4. หลักฐาน payload และส่วนรายงาน

[detection.py](../detlab/detection.py) เพิ่ม fixed profile Event13 อีกชนิด โดยกฎ Run/RunOnce เดิมไม่เปลี่ยน
[report.py](../detlab/report.py) เก็บ Image, TargetObject, EventType, Details และ ProcessGuid เมื่อมีข้อมูล พร้อมคำแนะนำให้ตรวจ approval/configuration/execution เพิ่ม
Details เป็นบริบท ไม่ใช่ predicate จึงยัง match ได้แม้ไม่มี Details, เป็นค่าว่าง หรือเป็นข้อมูลชนิดอื่น โดยไม่ยืนยันว่าข้อมูลนั้นเป็น service binary ที่ใช้ได้จริง
ไม่ expand environment variables, ไม่เรียกโปรแกรมใน ImagePath, ไม่โหลด ServiceDll และไม่เดาค่าเก่า
ชื่อ services.exe, SYSTEM หรือ path ที่ดูปกติไม่ได้พิสูจน์ว่าได้รับอนุญาต

## 5. ฝึกอ่าน TP/TN/FP/FN

[ตัวอย่าง26รายการ](../samples/service_values/README.md) ส่งเข้ากฎใหม่19รายการ:18 source ตรง +1 source ยังไม่ชัด
ประเมินได้13รายการ แต่มี label ของกฎนี้12รายการ จึงได้ **TP3/TN5/FP3/FN1**
อีก6รายการข้อมูลไม่ครบ/source ไม่ชัด และ1รายการประเมินได้แต่ไม่มี label จะไม่เข้า matrix
รายการ unlabeled นั้นคือ V23 ซึ่งมี label ของกฎ Run เดิมอยู่ แต่ห้ามนำ label ข้ามกฎมาใช้แทนกัน

FP ทั้งสาม: V04 installer ตั้ง ImagePath, V05 driver update ตั้ง ImagePath และ V06 repair คืน ServiceDll โดยมี change record อนุมัติใน scenario
FN คือ V12: scenario ต้องการตรวจการเขียน DLL-like configuration ที่ไม่ได้รับอนุญาต แต่เขียน ServiceDll โดยตรงใต้ชื่อ service ซึ่งอยู่นอกตำแหน่ง Parameters/ServiceDll ที่กฎเลือก
นี่แสดงขอบเขตที่พลาดเมื่อเทียบกับเป้าหมายสืบสวนที่กว้างกว่า ไม่ใช่หลักฐานว่า Windows ใช้ value ตรงนั้นโหลด DLL
TN บางรายการเป็น injected negative controls ทดสอบขอบเขต ไม่ใช่ชุดวัดความแม่นยำในการใช้งานจริง

```powershell
.\.venv\Scripts\python.exe -m tools.compare_service_value_pack
.\.venv\Scripts\python.exe -m unittest tests.test_service_value tests.test_service_value_pack -v
```

เปิด `output/service-value-comparison/synthetic/after/report.html` เลือกกฎใหม่ กรอง FP แล้วเปิด V04 จะเห็น path/action และเหตุผลอนุมัติ
ลองกรอง FN เพื่ออ่าน V12 และค้น V15 เพื่อดู ControlSet UNKNOWN
บนชุดจำลอง กฎใหม่ match6รายการที่ Run เดิมไม่match: เป้าหมาย binary configuration ต่างจาก startup Run values

## 6. ทำไม coverage ไม่เพิ่ม

```powershell
.\.venv\Scripts\python.exe -m tools.compare_service_value_pack --public
node tests/service_value_browser.cjs --public
```

ใช้ input เดิมที่เตรียมไว้พร้อมตรวจ hash; [comparator](../tools/compare_service_value_pack.py) ยืนยันว่า snapshots และผลของหกกฎเดิมเหมือนกัน

| บน public lab เดิม3,362เหตุการณ์ | ก่อน6กฎ | หลัง7กฎ |
|---|---:|---:|
| มี source ที่กฎรองรับ | 2,370 | 2,370 |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,370 | 2,370 |
| Coverage ต่อทั้งหมด | 70.49% | 70.49% |
| ยังไม่มีกฎรองรับ | 992 | 992 |
| จำนวนคู่ event–rule ที่ประเมิน | 2,370 | 2,499 |
| เหตุการณ์ไม่ซ้ำที่ match | 3 | 3 |

Event13 ทั้ง129รายการถูก Run rule ส่งเข้าประเมินอยู่แล้ว แม้ไม่ตรง Run path ก็ตาม กฎใหม่ประเมิน129รายการเดียวกันด้วยคำถามเรื่อง service binary เพิ่ม จึงเพิ่ม129คู่ แต่ไม่เพิ่ม unique coverage
64รายการอยู่ใต้ Services แต่เป็นค่าอื่น เช่น Start และค่าตั้งเวลา/เครือข่าย ไม่พบ canonical ImagePath/Parameters ServiceDll targets จึง0matchesเพิ่ม
public data เป็น attack-emulation lab ไม่มี independent event labels จึงไม่คำนวณ FP/TN หรืออ้างความแม่นยำจริง; positive validation ของกฎใหม่นี้ยังมาจากตัวอย่างจำลองเท่านั้น
ไม่ควรขยายกฎให้ match ค่าอื่นเพียงเพื่อให้ตัวเลข alert เพิ่ม

รายงานก่อน–หลังอยู่ `output/service-value-comparison/original-public/before/report.html` และ `after/report.html` พร้อม JSON/comparison.json
ยังเหลือ [33กลุ่ม รวม992เหตุการณ์](../docs/UNSUPPORTED_LOG_TYPES.md) เท่าเดิม

## 7. ข้อจำกัดและการปรับต่อ

ไม่ตรวจ Start/Type, rename/delete, control set ที่ไม่มี mapping หรือทุกตำแหน่ง configuration อื่น
หากต้องลด FP ใช้ approval, binary hash/signer, parent process และ deployment record โดยทดสอบ positives ก่อนเพิ่มข้อยกเว้น
หากต้องวัดประสิทธิผล ให้เพิ่ม telemetry ที่บันทึกจาก lab ซึ่งมี target จริงทั้งสองแบบและมี independent labels แยกจากชุดที่ใช้ปรับกฎ

อ้างอิง: [Sysmon13](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Services tree/ImagePath](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree), [MITRE Windows Service](https://attack.mitre.org/techniques/T1543/003/)
