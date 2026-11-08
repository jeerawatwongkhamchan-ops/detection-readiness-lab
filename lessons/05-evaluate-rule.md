# บทที่ 5 — ประเมินกฎกับ Log และอธิบายผลรายเงื่อนไข

> บทนี้บันทึก checkpoint ประเมินเงื่อนไข โปรแกรมปัจจุบันรับ --labels/--output และคำนวณคะแนนได้แล้วตามบทที่ 6–7 จำนวน tests ในบทนี้เป็นของ checkpoint เดิม

## เป้าหมาย

นำกฎที่อ่านได้มาประเมินกับแต่ละเหตุการณ์ แสดงเงื่อนไข ค่าเป้าหมาย ค่าจริง และผล TRUE/FALSE/UNKNOWN แยกผลรวม MATCH, NO MATCH, INSUFFICIENT DATA และ NOT APPLICABLE ก่อนเทียบคำตอบอ้างอิงและคำนวณคะแนนในบทถัดไป

## 1. ลองรัน

```powershell
cd C:\Myproject\detection-readiness-lab
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded.yml --events samples/events.jsonl
```

evaluate เป็นคำสั่งย่อยใหม่ --rule คือกฎ และ --events คือข้อมูล ไม่มี dependency เพิ่ม บทนี้แสดงผลใน Terminal ยังไม่รับ --labels หรือ --output; สอง option นั้นจะเพิ่มเมื่อถึงบทคะแนนและรายงาน

ผลรวมของไฟล์ตัวอย่างเดิม:

```text
Matched: 3 | Not matched: 2 | Insufficient data: 1 | Not applicable: 0
```

| เหตุการณ์ | Image endswith | CommandLine contains | ผลรวม |
|---|---|---|---|
| E-001 | TRUE | TRUE | MATCH |
| E-002 | FALSE | FALSE | NO MATCH |
| E-003 | TRUE | TRUE | MATCH |
| E-004 | TRUE | FALSE | NO MATCH |
| E-005 | TRUE | UNKNOWN (ไม่มี Field) | INSUFFICIENT DATA |
| E-006 | TRUE | TRUE | MATCH |

ผลนี้ไม่ใช้ labels.json เลย E-003 ยังตรงกฎแม้คำตอบอ้างอิงบอกว่าเป็นกิจกรรมปกติ ส่วน E-006 ก็ประเมินเงื่อนไขได้แม้ยังไม่มีคำตอบอ้างอิง เราจึงต้องแยก "ผลกฎ" ออกจาก "ผลให้คะแนน"

## 2. ตรวจว่ารองรับกฎก่อน

ไฟล์ detlab/detection.py มี validate_supported_rule(rule) ตรวจขอบเขต engine ซึ่งต่างจาก load_rule ในบท YAML ที่ตรวจเพียงโครงสร้างพื้นฐาน

รูปแบบที่รองรับในบทนี้ต้องเป็น:

```yaml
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
```

เปลี่ยนข้อความค่าเป้าหมายได้ เช่น -EncodedCommand เป็น -File แต่ชื่อ selector, modifier และวิธีเชื่อมต้องเป็นรูปแบบนี้ ค่าเป้าหมายต้องเป็นข้อความไม่ว่างแบบ literal และไม่มี wildcard * หรือ ? ยังไม่รองรับ list, regex, OR, NOT, ตัวกรองเพิ่มหรือแหล่งข้อมูลแบบอื่น แม้รูปแบบเหล่านั้นอาจเป็น Sigma ที่ถูกต้อง

โปรแกรมปฏิเสธกฎนอกขอบเขตก่อนอ่านผลใด ๆ แม้ไฟล์ Log ว่าง จึงไม่มีกรณีรายงานสำเร็จเพราะข้ามเงื่อนไขที่ยังทำไม่ได้ คำสั่ง inspect-rule ยังแสดงกฎที่อ่านโครงสร้างได้โดยไม่ได้รับรองการรองรับของ engine

## 3. ขั้นแรกของแต่ละเหตุการณ์: ใช้กฎนี้กับแหล่งข้อมูลได้ไหม

evaluate_event รับ rule และ dict ข้อมูลเหตุการณ์ (event["data"] จากตัวอ่าน Log) จากนั้นสร้าง source_checks สองข้อ:

```python
source_checks = [
    _check(event, "logsource", "source", "equals", "Microsoft-Windows-Sysmon"),
    _check(event, "logsource", "EventID", "equals", 1),
]
```

นี่คือการแมป logsource ของกฎมายังรูปแบบ Log ที่เราออกแบบ:

- source ต้องเป็น Microsoft-Windows-Sysmon
- EventID ต้องเป็น integer 1 (Process Creation)
- ค่านี้ต่างจาก event_id เช่น E-001 ซึ่งเป็นรหัสประจำรายการของชุดข้อมูล

| ผลแหล่งข้อมูล | สิ่งที่ทำต่อ |
|---|---|
| ทั้งสองข้อตรง | ประเมิน Image และ CommandLine |
| มีค่าที่ทราบแน่ว่าไม่ตรง เช่น EventID=3 | NOT APPLICABLE และไม่รันเงื่อนไข detection |
| ยังไม่มีข้อที่ทราบว่าไม่ตรง แต่มีข้อมูลแหล่งที่มาหาย/ผิดชนิด | INSUFFICIENT DATA และไม่รัน detection |

ถ้าทราบว่าเป็น provider อื่นแน่แล้ว แม้ EventID หายก็ยัง NOT APPLICABLE พร้อมบอก Field ที่หาย กรณีนี้ต่างจาก NO MATCH เพราะเราไม่ได้ใช้กฎนี้ประเมินพฤติกรรมของมัน

EventID ที่เป็น "1", true หรือ 1.0 ถือว่าผิดชนิดในรูปแบบข้อมูลเวอร์ชันนี้ ไม่แปลงชนิดให้อัตโนมัติ Source ใช้ชื่อ provider ตรงตามที่ระบุ; ส่วนการไม่แยกตัวพิมพ์ใหญ่เล็กด้านล่างใช้กับสองเงื่อนไข detection

## 4. ตรวจเงื่อนไขด้วย _check

ชื่อขึ้นต้นด้วย _ เป็นธรรมเนียมว่าฟังก์ชันช่วยภายในโมดูล ไม่ใช่การล็อกสิทธิ์การเรียก

แต่ละ check เก็บหลักฐานใน dict:

```python
{
    "selection": "selection_image",
    "field": "Image",
    "operator": "endswith",
    "expected": "powershell.exe",
    "actual": "C:\\Windows\\powershell.exe",
    "result": True,
    "reason": "comparison completed"
}
```

selection บอกกลุ่มเงื่อนไข field บอกข้อมูลที่อ่าน operator บอกวิธีเทียบ expected คือค่าในกฎ actual คือค่าใน Log result เป็น True/False/None และ reason อธิบายกรณีที่ยังประเมินไม่ได้

### ถ้า Field หาย

```python
if field not in event:
    check["reason"] = "field is missing"
    return check
```

เราเตรียม result=None ไว้ตั้งแต่เริ่ม ถ้าไม่มี key ก็คืน check ที่ยังไม่ทราบผลทันที CLI จะแสดงเป็น UNKNOWN ส่วน None ไม่ใช่ False

ถ้ามี key แต่ค่าเป็น null, ตัวเลข, list หรือข้อความว่าง ก็ UNKNOWN แต่บันทึกใน invalid_fields แทน missing_fields ถึงทั้งสองแบบแสดง actual=None ได้ในบางกรณี เหตุผลและรายการ Field จะช่วยแยกสาเหตุ

### เปรียบเทียบข้อความ

```python
if operator == "equals":
    check["result"] = actual == expected
elif operator == "endswith":
    check["result"] = actual.casefold().endswith(expected.casefold())
elif operator == "contains":
    check["result"] = expected.casefold() in actual.casefold()
```

- == เทียบค่าที่ source checks ต้องตรงกัน
- casefold() สร้างข้อความสำหรับเปรียบเทียบโดยไม่แยกตัวพิมพ์ใหญ่เล็ก ไม่ได้แก้ค่า actual/expected ที่เก็บไว้เป็นหลักฐาน
- endswith() เช็กว่าลงท้ายด้วยข้อความหรือไม่ ไม่ใช่หาได้ทุกตำแหน่ง เช่น powershell.exe.backup ไม่ผ่าน
- in เช็กว่ามีข้อความเป้าหมายเป็นส่วนหนึ่งของข้อความจริงหรือไม่ เป็นการหา substring ไม่ได้แยก token ของคำสั่งหรือวิเคราะห์ payload

โค้ดไม่ eval() ข้อความ condition และไม่รัน CommandLine การเชื่อมเงื่อนไขใช้เส้นทางที่ประกาศรองรับไว้เท่านั้น

## 5. วนประเมินทั้งสองเงื่อนไข แล้วสรุป

```python
SELECTORS = (
    ("selection_image", "Image", "endswith"),
    ("selection_commandline", "CommandLine", "contains"),
)
```

เป็น tuple ของข้อมูลสามค่าในแต่ละรายการ ทำให้วนอ่านชื่อ selector, Field และวิธีเปรียบเทียบได้:

```python
for selection, field, operator in SELECTORS:
    expected = rule["detection"][selection][f"{field}|{operator}"]
    result["checks"].append(_check(event, selection, field, operator, expected))
```

ชื่อ selector และวิธีเทียบถูกกำหนดไว้ แต่ค่าที่ต้องหาอ่านจากกฎจริง เราจึงทดลองเปลี่ยน -EncodedCommand เป็น -File ได้โดยไม่แก้ engine

แม้เงื่อนไขแรก FALSE เรายังทำข้อสอง เพื่อให้เห็นหลักฐานครบทั้งคู่ ไม่ใช้ short-circuit จนรายละเอียดหาย

จากนั้นโค้ดเช็ก UNKNOWN ก่อน:

```python
if any(check["result"] is None for check in result["checks"]):
    result["reason"] = "Required detection data is incomplete or invalid; readiness policy blocks a final match decision."
else:
    result["status"] = "evaluated"
    result["matched"] = all(check["result"] is True for check in result["checks"])
```

- any(...) เป็นจริงเมื่อมีสมาชิกสักตัวผ่านเงื่อนไข
- all(...) เป็นจริงเมื่อสมาชิกทุกตัวผ่านเงื่อนไข
- generator expression คือส่วน `... for check in ...` ที่ส่งค่าแต่ละรายการให้ any/all ตรวจ
- result เริ่มต้นเป็น status=insufficient_data, matched=None จึงคงสถานะนั้นเมื่อมี UNKNOWN

เมื่อข้อมูลครบ: TRUE+TRUE => MATCH; FALSE+TRUE, TRUE+FALSE, FALSE+FALSE => NO MATCH

เมื่อข้อมูลไม่ครบ: มี UNKNOWN สักข้อ => INSUFFICIENT DATA รวมถึง FALSE+UNKNOWN ด้วย นี่เป็นนโยบายตรวจความพร้อมที่เลือกไว้ ไม่ใช่การอ้างว่าตรรกะ AND จำเป็นต้องเป็น UNKNOWN เมื่อมี FALSE อยู่แล้ว เราตั้งใจให้รายงานข้อมูลไม่ครบเสมอ และจะแสดง FALSE ที่ทราบอยู่แล้วให้เห็นด้วย

## 6. อ่านผลจริงสามเคส

### E-001

```text
E-001 | line 1 | MATCH
[TRUE] Image endswith 'powershell.exe'
[TRUE] CommandLine contains '-EncodedCommand'
```

ทั้งสองเงื่อนไขตรง จึง matched=True แต่ยังไม่เรียก TP เพราะขั้นนี้ไม่อ่าน labels

### E-004

```text
E-004 | line 4 | NO MATCH
[TRUE] Image endswith 'powershell.exe'
[FALSE] CommandLine contains '-EncodedCommand'
```

Image ผ่าน แต่ CommandLine ใช้ -File จึงไม่มี marker ที่กฎนี้หาอยู่ ข้อมูลครบจึงตัดสินไม่ตรงกฎได้

### E-005

```text
E-005 | line 5 | INSUFFICIENT DATA
[TRUE] Image endswith 'powershell.exe'
[UNKNOWN] CommandLine contains '-EncodedCommand' | actual=None
Reason: field is missing
Missing fields: CommandLine
```

ข้อแรกผ่าน แต่ไม่มีข้อมูลให้ทำข้อสอง จึง matched=None ไม่ถูกเปลี่ยนเป็น False แม้มีคำตอบอ้างอิง positive ก็ไม่ได้เติมข้อมูลที่หายหรือให้ผล match แทน

## 7. โครงสร้างผลลัพธ์สำหรับรายงานภายหลัง

evaluate_event คืน dict มี event_id, status, matched, source_checks, checks, missing_fields, invalid_fields และ reason ส่วน CLI เพิ่ม source_line จากตัวอ่านไฟล์แล้วแสดงผล

status ของเครื่องมี evaluated, insufficient_data และ not_applicable เมื่อ evaluated จึงดู matched=True/False เพื่อตั้งข้อความ MATCH/NO MATCH ส่วน matched=None แปลว่ายังไม่มีผลตัดสินการตรงกฎ ทั้งรูปแบบนี้จะนำไปใช้ในขั้นคะแนนและรายงาน HTML/JSON ได้

## 8. แบบฝึกหัด

1. รัน evaluate กับไฟล์ตัวอย่างเดิม แล้วหา E-004 และ E-005 อธิบายว่าทำไมผลรวมต่างกัน
2. ทำสำเนา Log สำหรับฝึก:

```powershell
Copy-Item samples/events.jsonl samples/evaluation-practice.jsonl
```

เปลี่ยน CommandLine ของ E-004 เป็น `powershell.exe -EncodedCommand SAMPLE_PRACTICE` ทายผลก่อนรัน:

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded.yml --events samples/evaluation-practice.jsonl
```

ควรเปลี่ยน E-004 เป็น MATCH และผลรวมเป็น 4 matched / 1 not matched / 1 insufficient data

3. เปลี่ยน CommandLine ของ E-004 ในไฟล์ฝึกเป็น JSON null (ไม่มีเครื่องหมายคำพูด) ตอนนี้ควร UNKNOWN และ Invalid fields: CommandLine ส่วน E-005 เดิมยัง Missing fields: CommandLine ผลรวมจะเป็น 3 matched / 1 not matched / 2 insufficient data
4. ฝึกกฎนอกขอบเขตโดยใช้สำเนากฎเดิมอีกไฟล์:

```powershell
Copy-Item rules/powershell_encoded.yml rules/evaluation-practice.yml
```

เปลี่ยน condition จาก and เป็น or แล้วรัน evaluate กับกฎสำเนานี้ โปรแกรมควรปฏิเสธ Unsupported rule ไม่แสดงผลเหมือนรองรับ OR แล้ว ถ้าต้องการทดสอบต่อให้แก้กลับ

5. ทดสอบ NOT APPLICABLE: ใน Log สำเนา เปลี่ยน EventID ของ E-002 จาก 1 เป็น 3 รันใหม่ ควร NOT APPLICABLE และ Detection checks: Not run เพราะอยู่นอก event type ของกฎ ไม่ใช่ NO MATCH
6. รัน tests ทั้งหมด:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

ตอนส่งบทเรียนนี้มี 63 tests ผ่าน รวมการเปลี่ยนค่ากฎจริง, case-insensitive, missing/invalid fields, FALSE+UNKNOWN, source checks และการปฏิเสธกฎนอกขอบเขต แบบฝึกหัดใช้ไฟล์สำเนาจึงไม่เปลี่ยนชุดข้อมูลอ้างอิงของ tests

## ขอบเขตการแปลผล

นี่เป็น engine ขนาดเล็กตามรูปแบบที่ประกาศ ไม่ใช่ Sigma engine เต็มรูปแบบ ไม่วิเคราะห์คำสั่งเชิงความหมายหรือพิสูจน์ว่าถูกใช้งานโดยผู้โจมตี ชุดตัวอย่างไม่วัดประสิทธิภาพในระบบจริง ขั้นถัดไปจึงนำ matched กับ ground truth มาเทียบ แล้วแยกเคสที่ยังให้คะแนนไม่ได้ออกอย่างชัดเจน
