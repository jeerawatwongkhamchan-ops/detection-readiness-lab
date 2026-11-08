# บทที่ 13: Sysmon12 และคีย์ของ service/driver

## 1. เลือกพฤติกรรม

Sysmon12 บันทึกการสร้าง/ลบ Registry object ต่างจาก Event13 ที่กฎ Run/RunOnce เดิมใช้ตรวจ SetValue
รอบนี้เลือก **การสร้างหรือลบคีย์ระดับชื่อ service/driver ใต้ machine Services tree** เพื่อเริ่มสืบสวน persistence และการเปลี่ยนแปลง configuration
คีย์ถูกเปลี่ยนไม่ได้ยืนยันว่า service ถูกติดตั้ง ถูกถอน ทำงาน หรือเป็นการโจมตี และ driver ก็ใช้ tree นี้ด้วย

ทางเลือกอื่นคือเพิ่ม lifecycle ของ Run/RunOnce ซึ่งใกล้กฎเดิม หรือตรวจ Services ทุกระดับซึ่งครอบคลุม parameter ปกติจำนวนมาก เราเลือกคีย์ระดับชื่อเพื่อให้พฤติกรรมชัดเจน
ไม่มีการยกเว้น services.exe, SYSTEM หรือ administrator เพราะชื่อและสิทธิ์ไม่ได้พิสูจน์การอนุมัติ

## 2. กฎ YAML

เปิด [service_registry_key.yml](../rules/service_registry_key.yml):

```yaml
logsource:
  product: windows
  category: registry_service_key
  service: sysmon
detection:
  selection_path:
    TargetObject|service_root_key: CurrentControlSet
  selection_action:
    EventType|registry_key_action: CreateKey/DeleteKey
  condition: selection_path and selection_action
```

profile เฉพาะของ Detlab นี้กำหนด source เป็น `Microsoft-Windows-Sysmon` และ EventID **จำนวนเต็ม12**
operator เป็นของ Detlab ไม่ใช่การรองรับ Sigma เต็มรูปแบบ

## 3. Python ตรวจ path อย่างไร

ใน [service_registry.py](../detlab/service_registry.py) ฟังก์ชัน `service_root_key(value)` คืน tuple `(result, reason)`
result ใช้ True=ตรง, False=ไม่ตรงตามหลักฐานที่รู้, None=UNKNOWN

1. ตรวจอักขระควบคุมก่อน ไม่แปลงข้อความกำกวมเป็น positive
2. ใช้ `casefold()` เปรียบเทียบโดยไม่สนตัวพิมพ์ และ `split('\\')` แยกส่วน path
3. รองรับ HKLM, HKEY_LOCAL_MACHINE และ native `\REGISTRY\MACHINE`; hive ที่รู้ว่าเป็น user/classes เป็น FALSE แม้มีเพียงชื่อ hive เพราะไม่ใช่ machine tree เป้าหมาย
4. hive ที่ไม่รู้จักหรือ machine path ขาดส่วนเป็น UNKNOWN
5. ControlSet001 และหมายเลขอื่นเป็น UNKNOWN เพราะไม่มี active-control-set mapping; ไม่เดาว่าเหมือน CurrentControlSet
6. เทียบ SYSTEM/CurrentControlSet/Services แบบตรงส่วน แล้วต้องเหลือชื่อคีย์อีกหนึ่งส่วนเท่านั้น

| TargetObject | ผล path | เหตุผล |
|---|---|---|
| `HKLM\SYSTEM\CurrentControlSet\Services\Example` | TRUE | คีย์ระดับชื่อ service/driver |
| `HKLM\SYSTEM\CurrentControlSet\Services\Example\Parameters` | FALSE | คีย์ย่อยอยู่นอกขอบเขตที่เลือก |
| `HKLM\SYSTEM\CurrentControlSet\ServicesBackup\Example` | FALSE | ชื่อส่วนไม่ตรง Services |
| `HKCR` | FALSE | hive ที่รู้ว่าอยู่นอก machine tree |
| `HKLM\SYSTEM\ControlSet001\Services\Example` | UNKNOWN | ขาด active-set mapping |

โปรแกรมอ่านเฉพาะข้อความ Log ไม่มีการอ่าน/เขียน Registry จริงหรือเรียก service API

## 4. Python ตรวจ action และประกอบผล

`registry_key_action(value)` ใช้ set ของ token ที่รองรับ:

- CreateKey/DeleteKey → TRUE
- CreateValue/DeleteValue/SetValue/RenameKey/RenameValue → FALSE สำหรับกฎนี้
- ไม่มีค่า, ชนิดผิด, Error หรือ spelling/case ที่ไม่ตรง token → UNKNOWN

path ไม่สนตัวพิมพ์ ส่วน action ใช้ token ตรงตัวเพื่อไม่แก้ telemetry โดยเงียบ ๆ
[detection.py](../detlab/detection.py) ตรวจ schema กฎแบบตายตัว เรียกสองฟังก์ชัน และใช้ engine เดิมรวมด้วย AND: TRUE+TRUE จึง match
ถ้ามี UNKNOWN แม้อีกเงื่อนไข FALSE ก็ยังข้อมูลไม่ครบตาม readiness policy เดิม
[report.py](../detlab/report.py) เพิ่ม Image, TargetObject, EventType, ProcessGuid เป็นบริบทเมื่อมีข้อมูล และแนะนำให้ตรวจ change approval กับหลักฐาน service เพิ่ม
Image/User เป็นบริบท ไม่ใช่ฟิลด์ที่ต้องมีเพื่อให้กฎทำงาน

## 5. ตัวอย่างและ FP

[ชุดจำลอง24รายการ](../samples/service_registry/README.md) มี label ที่กำหนดจาก scenario แยกจาก logic กฎ
กฎใหม่มี17 routed events:16 source ตรง +1 EventID เป็น string จึง source ไม่ชัด
ให้คะแนนได้11รายการ: **TP3/TN5/FP3/FN0** อีก6รายการข้อมูลไม่ครบ/source ไม่ชัด จึงไม่เข้า matrix
TN บางรายการเป็น negative control ที่สร้างขึ้นทดสอบขอบเขต ไม่ใช่ชุดประมาณความแม่นยำในการใช้งานจริง

FP คือ S04 ติดตั้ง backup service, S05 อัปเดต driver และ S06 ถอน service โดยทุกกรณีมี change record อนุมัติใน scenario
พฤติกรรมตรงกฎแต่ได้รับอนุญาต จึงเป็น FP ตามเป้าหมายสืบสวนการเปลี่ยนแปลงที่ไม่ได้รับอนุญาต
การลด FP ต้องใช้ approval, signer/hash, process tree หรือ deployment record; ไม่ควรยกเว้นทั้ง Services tree หรือเชื่อชื่อโปรแกรมอย่างเดียว
FN=0 ในชุดเล็กไม่ได้พิสูจน์ว่าไม่มีทางพลาด

```powershell
.\.venv\Scripts\python.exe -m tools.compare_service_pack
.\.venv\Scripts\python.exe -m unittest tests.test_service_registry tests.test_service_pack -v
```

เปิด `output/service-comparison/synthetic/after/report.html` เลือกกฎ service แล้วกรอง FP เปิด S04 เพื่อดูสองเงื่อนไขกับเหตุผลอนุมัติ ส่วน S14 แสดง UNKNOWN จาก ControlSet
HTML/JSON ใช้ model เดียวกัน หน้ารวม24รายการกับหน้ากฎ17รายการต่างกันเพราะหน้ากฎมีเฉพาะ routed events โดยแสดงตัวหารทั้งสองไว้

## 6. เทียบ public lab เดิม

```powershell
.\.venv\Scripts\python.exe -m tools.compare_service_pack --public
node tests/service_browser.cjs --public
```

ใช้ catalog/input ที่เตรียมไว้และตรวจ hash ก่อนรัน [compare_service_pack.py](../tools/compare_service_pack.py) เรียก comparator เดิมเพื่อยืนยันว่า input, rule snapshots และผลของห้ากฎเดิมเหมือนกัน
ไม่มีการสร้าง ground truth จากผล match

| บน3,362เหตุการณ์เดิม | ก่อน5กฎ | หลัง6กฎ |
|---|---:|---:|
| Source ที่มีกฎรองรับ | 1,937 | 2,370 |
| ข้อมูลครบให้ประเมิน | 1,937 | 2,370 |
| สัดส่วนประเมินได้ต่อทั้งหมด | 57.61% | 70.49% |
| ยังไม่มีกฎรองรับ | 1,425 | 992 |
| เหตุการณ์ที่ match อย่างน้อยหนึ่งกฎ | 3 | 3 |

เพิ่ม **433รายการ /12.88จุดเปอร์เซ็นต์** จาก Event12 ทั้ง433รายการ ซึ่งทุกตัวมี action CreateKey และอ่าน target ได้
กฎใหม่มี0matches:23รายการอยู่ใต้ Services แต่เป็นระดับลึก เช่น Tcpip\Parameters และ W32Time\SecureTimeLimits\RunTime
อีก410รายการอยู่นอก Services รวม HKCR root-only11รายการที่ยังประเมินว่าอยู่นอก machine tree ได้
0matches ไม่ได้พิสูจน์ว่า433รายการปลอดภัย และ coverage เพิ่ม433ไม่ได้หมายถึง433alerts
public data มาจาก attack-emulation lab ไม่มี independent event labels จึงให้ TP/TN/FP/FN และคุณภาพเป็น N/A; ยังระบุ FP จริงเพิ่มหรือลดไม่ได้

รายงานอยู่ `output/service-comparison/original-public/before/report.html` และ `after/report.html` พร้อม JSON/comparison.json
[รายการยังไม่มีกฎรองรับ](../docs/UNSUPPORTED_LOG_TYPES.md) เหลือ33กลุ่ม รวม992รายการ

## 7. ข้อจำกัด

ไม่ตรวจการเปลี่ยน ImagePath/Start/ServiceDll ด้วย SetValue, การ rename, parameter ใต้ service, control set ที่ไม่มี mapping หรือเหตุการณ์ที่ไม่มี telemetry
การตรวจ configuration values ต้องเพิ่มกฎ Event13 แยกต่างหาก และ service-key match ต้องเชื่อมหลักฐานอื่นก่อนตัดสิน incident

อ้างอิง: [Microsoft Sysmon12](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Services Registry tree](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree), [MITRE Windows Service](https://attack.mitre.org/techniques/T1543/003/)
