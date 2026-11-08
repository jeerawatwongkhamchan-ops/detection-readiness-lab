# บทที่ 3 — อ่านกฎจากไฟล์ YAML

> บทนี้บันทึก checkpoint การอ่านกฎ โปรแกรมปัจจุบันเสริม SafeLoader ป้องกัน key ซ้ำและ nesting ลึกแล้ว อ่านบทที่ 8 ประกอบ จำนวน tests ในบทนี้เป็นของ checkpoint เดิม

## เป้าหมาย

อ่านกฎ YAML หนึ่งไฟล์เป็น dict, ตรวจโครงสร้างพื้นฐาน และแสดงเงื่อนไขให้ผู้ใช้ตรวจสอบ บทนี้ต่อจากการอ่าน Log โดยยังไม่จับคู่กฎกับเหตุการณ์ ยังไม่ให้คะแนนหรือประกาศความพร้อมของ detection engine

## 1. ลองรัน

```powershell
cd C:\Myproject\detection-readiness-lab
.\.venv\Scripts\python.exe -m detlab inspect-rule --rule rules/powershell_encoded.yml
```

ควรเห็นชื่อกฎ, ID, logsource และ detection ตรงกับไฟล์ แล้วลงท้ายด้วย:

```text
Structure only. No evaluation performed; detection support not checked.
```

`inspect-rule` คือคำสั่งย่อยใหม่ ส่วน `--rule` ระบุตำแหน่งกฎ ตัวอ่าน Log เดิมยังใช้ `inspect --events` ตามบทที่ 2

## 2. Dependency ใหม่: PyYAML

Python มีตัวอ่าน JSON มาให้ แต่ไม่มีตัวอ่าน YAML ใน standard library เราจึงติดตั้ง PyYAML 6.0.3 ใน .venv และบันทึกเวอร์ชันใน requirements.txt เพื่อให้ทำซ้ำได้

ติดตั้งไว้แล้วบนเครื่องนี้ หากติดตั้งบนเครื่องใหม่ ใช้:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

`pip` เป็นเครื่องมือติดตั้งแพ็กเกจ ส่วน `-r` ให้อ่านรายการจากไฟล์ ชื่อแพ็กเกจที่ติดตั้งคือ PyYAML แต่ชื่อนำเข้าใน Python คือ `yaml` ทั้งสองชื่อไม่จำเป็นต้องเหมือนกัน

## 3. รู้จัก YAML และกฎแรก

เปิด rules/powershell_encoded.yml กฎนี้เขียนขึ้นสำหรับโปรเจกต์เรา ไม่ได้คัดลอกกฎ SigmaHQ มาอ้างเป็นผลงานตัวเอง โครงสร้างใช้แนวทาง Sigma และยังไม่ใช่การตรวจสอบตาม Sigma specification ทั้งหมด

```yaml
title: PowerShell Encoded Command - Learning Rule
id: d3b5a4a3-6e30-4f64-a789-0b0e24ced501
status: experimental
description: Learning rule for PowerShell process events with an encoded-command marker.
author: Detection Readiness Lab
logsource:
  product: windows
  category: process_creation
  service: sysmon
detection:
  selection_image:
    Image|endswith: powershell.exe
  selection_commandline:
    CommandLine|contains: '-EncodedCommand'
  condition: selection_image and selection_commandline
falsepositives:
  - Authorized administrator scripts using encoded commands
level: medium
```

YAML ใช้ `key: value` และการเยื้องด้วยช่องว่างเพื่อบอกโครงสร้าง ไม่ใช้ tab สำหรับ indentation ระดับที่เยื้องเข้าไปอยู่ภายใต้ key ด้านบน เช่น product อยู่ใน logsource; selection_image อยู่ใน detection อีกที ส่วนขีดที่ต้นบรรทัด falsepositives หมายถึงสมาชิกใน list

| ส่วน | ความหมาย |
|---|---|
| title | ชื่อกฎที่ให้คนอ่าน |
| id | รหัสประจำกฎ ใช้อ้างอิงข้ามเวอร์ชันได้ |
| status | experimental บอกสถานะที่ผู้เขียนกำหนด ไม่ใช่ผลทดสอบของโปรแกรม |
| logsource | ระบุบริบทข้อมูล Windows / process creation / Sysmon |
| selection_image | ชื่อกลุ่มเงื่อนไขที่เราตั้งเอง |
| Image\|endswith | เงื่อนไขว่าค่า Image ลงท้ายด้วยข้อความที่กำหนด |
| selection_commandline | กลุ่มเงื่อนไขอีกกลุ่ม |
| CommandLine\|contains | เงื่อนไขว่าค่า CommandLine มีข้อความที่กำหนด |
| condition | วิธีเชื่อมสองกลุ่ม ในที่นี้ทั้งคู่ต้องตรง (and) |
| falsepositives | เอกสารบอกกิจกรรมปกติที่อาจทำให้เตือน ไม่ใช่คำตอบอ้างอิงรายเหตุการณ์และไม่ได้เพิ่ม Filter อัตโนมัติ |
| level | ระดับที่ผู้เขียนกฎกำหนด ไม่ใช่เปอร์เซ็นต์ความแม่นยำหรือความมั่นใจ |

ตัว `|` ใน key อย่าง Image|endswith เป็นข้อความตามรูปแบบ Sigma ไม่ใช่ Pipe ของ PowerShell และ YAML parser ยังไม่ประมวลผล endswith ให้เรา ส่วนการจับคู่เงื่อนไขต้องเขียนเพิ่มในบทประเมินกฎ

กฎนี้จะพิจารณาชื่อ PowerShell ร่วมกับข้อความ -EncodedCommand ไม่ได้ decode payload ไม่ได้รันคำสั่ง และการตรงกฎไม่เพียงพอให้สรุปว่าเป็นการโจมตี ในบริบทนี้กิจกรรมผู้ดูแลระบบก็ตรงกฎได้

## 4. จาก YAML เป็น dict

แกนหลักของ load_rule ใน detlab/inputs.py คือ:

```python
with path.open("r", encoding="utf-8-sig") as rule_file:
    rule = yaml.safe_load(rule_file)
```

ไม่เหมือน JSONL ที่อ่านเหตุการณ์แยกทีละบรรทัด กฎนี้เป็นเอกสาร YAML เดียวที่โครงสร้างกระจายหลายบรรทัด safe_load จึงอ่านทั้งเอกสารแล้วแปลงโครงสร้างเป็น dict ซ้อนกัน

```python
rule["title"]
rule["logsource"]["product"]
rule["detection"]["selection_image"]["Image|endswith"]
```

แต่ละ [] เลือกสมาชิกทีละระดับ ตัวอย่างสุดท้ายจะได้ข้อความ powershell.exe และ key ยังชื่อ Image|endswith ตามเดิม

safe_load จำกัดการโหลดเป็นข้อมูลแทนการสร้าง Python object แบบอิสระ ไม่ใช่ตัวตัดสินว่ากฎเขียนถูกเชิง detection และไม่ใช่ sandbox สำหรับไฟล์ทุกขนาดหรือทุกโครงสร้าง ในบทนี้ใช้ไฟล์กฎตัวอย่างขนาดเล็กแบบ offline

## 5. รับมือ YAML ผิด

```python
except yaml.YAMLError as error:
    location = str(path)
    mark = getattr(error, "problem_mark", None)
    if mark is not None:
        location += f": line {mark.line + 1}, column {mark.column + 1}"
    problem = getattr(error, "problem", None) or "cannot parse rule document"
    raise ValueError(f"{location}: invalid YAML: {problem}") from error
```

เราจับ YAMLError แล้วเพิ่มตำแหน่งไฟล์ให้ข้อความผิดพลาด บาง error มี problem_mark จึงอ่านด้วย getattr ซึ่งหมายถึง "อ่าน attribute นี้ ถ้าไม่มีให้ใช้ None" แทนการสมมติว่าทุก error มีข้อมูลเท่ากัน

PyYAML นับ line และ column จาก 0 เราบวก 1 เพื่อให้ตรงกับที่คนอ่านเห็นใน Editor ส่วน `is not None` เช็กว่ามีข้อมูลตำแหน่งจริง และ `+=` ต่อข้อความเข้า location เดิม

## 6. อ่านได้แล้วต้องตรวจโครงสร้างต่อ

```python
if not isinstance(rule, dict):
    raise ValueError(f"{path}: rule must be a YAML mapping")
for field in ("title", "id"):
    value = rule.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{path}: {field} must be a non-empty string")
```

mapping ใน YAML แปลงเป็น dict ใน Python ส่วน `("title", "id")` ในโค้ดจริงคือ tuple หรือชุดค่าที่เราวนตรวจทีละชื่อ: รอบแรก field คือ title รอบถัดไปคือ id ไม่ต้องเขียนการตรวจซ้ำสองชุด

จากนั้นใช้แนวเดียวกันตรวจ logsource และ detection ให้เป็น dict ไม่ว่าง และตรวจ detection.condition ให้เป็นข้อความไม่ว่าง ก่อน `return rule`

นี่เป็นการตรวจโครงสร้างพื้นฐาน เช่น อ่าน [] ได้แต่ไม่ใช่กฎที่เราต้องการ ส่วนกฎที่มี condition แบบซับซ้อนอาจอ่านและแสดงได้ในบทนี้ แต่ยังไม่ได้ยืนยันว่าโปรแกรมรองรับการประเมิน เมื่อเพิ่ม engine ต้องปฏิเสธรูปแบบที่ยังไม่รองรับอย่างชัดเจน

## 7. CLI แสดงข้อมูลอย่างไร

ใน detlab/__main__.py เราเพิ่ม subparser ชื่อ inspect-rule พร้อม argument --rule ที่เป็น Path เหมือน --events ในบทก่อน จากนั้นเลือกเรียก load_rule หรือ load_events ตามคำสั่งที่ผู้ใช้เลือก

`yaml.safe_dump(rule["detection"], sort_keys=False)` แปลง dict กลับเป็นข้อความ YAML เพื่อแสดงผล โดย sort_keys=False รักษาลำดับ key แทนการเรียงอักษร การ dump ไม่ใช่การประเมินเงื่อนไขและไม่ได้รับประกันว่าข้อความทุกตัวจะตรงกับไฟล์ต้นฉบับ เช่น เครื่องหมายคำพูดอาจต่างกันแต่ค่าเท่าเดิม ส่วน rstrip() ตัดช่องว่าง/บรรทัดว่างท้ายข้อความก่อน print

## 8. ตรวจและทดลอง

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m pip check
```

ตอนส่งบทเรียนนี้มี 27 tests และ dependency check ผ่าน เพิ่มการตรวจอ่านกฎ, โครงสร้าง/ชนิดข้อมูลไม่ถูกต้อง, YAML ผิดพร้อมตำแหน่ง, tag สร้าง Python object, หลายเอกสารในไฟล์เดียว, BOM/ภาษาไทย และ CLI ของกฎ โดยไม่ลบการทดสอบ Log เดิม

ทำสำเนาเพื่อฝึก:

```powershell
Copy-Item rules/powershell_encoded.yml rules/practice.yml
.\.venv\Scripts\python.exe -m detlab inspect-rule --rule rules/practice.yml
```

1. เปลี่ยน title เป็นชื่อภาษาอังกฤษของคุณ เช่น My First PowerShell Rule แล้วรันใหม่ ชื่อที่แสดงควรเปลี่ยน
2. เปลี่ยน CommandLine|contains จาก '-EncodedCommand' เป็น '-File' แล้วรันใหม่ ค่าที่แสดงควรเปลี่ยน นี่ยังเป็นการอ่านค่ากฎ ไม่ใช่ผลการจับ Log
3. เปลี่ยน title เป็นข้อความว่าง `title: ''` โปรแกรมควรแจ้ง title must be a non-empty string แล้วจบด้วยรหัส 2 ตรวจด้วย $LASTEXITCODE ทันทีหลังรัน
4. แก้คืนให้ถูก แล้วรัน tests ทั้งหมด ควรผ่านเพราะเราแก้ practice.yml ไม่ใช่ไฟล์ตัวอย่างอ้างอิง

## อ้างอิง

- PyYAML safe_load/safe_dump: https://pyyaml.org/wiki/PyYAMLDocumentation
- Sigma rule fields: https://sigmahq.io/docs/basics/rules.html
- Sigma modifiers: https://sigmahq.io/docs/basics/modifiers.html
- Sigma conditions: https://sigmahq.io/docs/basics/conditions.html
