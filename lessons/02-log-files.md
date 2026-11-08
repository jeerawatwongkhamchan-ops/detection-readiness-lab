# บทที่ 2 — อ่าน Log จากไฟล์

> บทนี้บันทึก checkpoint การอ่าน Log และจำนวน tests ณ ตอนนั้น โปรแกรมปัจจุบันมีความสามารถเพิ่มแล้ว ดู README และบทที่ 6–8 สำหรับเวอร์ชันสมบูรณ์

## เป้าหมายของบทนี้

อ่านหนึ่งเหตุการณ์ต่อหนึ่งบรรทัดจากไฟล์ JSONL เป็น list ของ dict เก็บเลขบรรทัดไว้ย้อนตรวจหลักฐาน และปฏิเสธข้อมูลที่อ่านไม่ได้อย่างชัดเจน บทนี้ยังไม่มีการประเมินกฎหรือกำหนด TP/TN/FP/FN

บทนี้เป็นส่วนอ่าน Log ของ Task 2 ในแผนเดิม การอ่านกฎ YAML และคำตอบอ้างอิงจะทำต่อในบทถัดไป เพื่อให้เรียนทีละเรื่อง ใช้ไลบรารีที่มากับ Python ทั้งหมด ยังไม่ต้องติดตั้งเพิ่ม

## 1. รันผลลัพธ์ที่ทำไว้

```powershell
cd C:\Myproject\detection-readiness-lab
.\.venv\Scripts\python.exe -m detlab inspect --events samples/events.jsonl
```

ควรเห็น `Loaded 6 events from samples\events.jsonl` และรายการ E-001 ถึง E-006 พร้อมเลขบรรทัดและ Image

- `inspect` เป็นคำสั่งย่อยของ detlab ที่เราเพิ่ม เพื่อเปิดดูข้อมูล
- `--events` ระบุ option ว่าจะอ่านไฟล์ไหน
- `samples/events.jsonl` เป็นตำแหน่งไฟล์ที่นับจากโฟลเดอร์ปัจจุบัน หากมีช่องว่าง ให้ใส่เครื่องหมายคำพูดครอบ path
- คำว่า Loaded บอกว่าอ่านและตรวจโครงสร้างผ่าน ไม่ได้หมายความว่าตรวจพบภัยคุกคาม

ดูคู่มือของคำสั่งย่อยได้ด้วย:

```powershell
.\.venv\Scripts\python.exe -m detlab inspect --help
```

## 2. JSONL คืออะไร

เปิด `samples/events.jsonl` หนึ่งบรรทัดเป็น JSON object หนึ่งเหตุการณ์ ตัวอย่างย่อ:

```jsonl
{"event_id":"E-001","Image":"powershell.exe","CommandLine":"powershell.exe -EncodedCommand SAMPLE"}
{"event_id":"E-002","Image":"notepad.exe","CommandLine":"notepad.exe notes.txt"}
```

แต่ละบรรทัดต้องเป็น JSON ที่จบในตัวเอง ไม่ครอบทั้งไฟล์ด้วย [] ไม่ใส่ comma คั่นท้ายบรรทัด และไม่แทรก comment ใน JSON นี้ ใน Editor บรรทัดยาวอาจตัดภาพแสดงผล (word wrap) ได้โดยยังเป็นบรรทัดจริงเดียวกัน

JSONL คือรูปแบบเก็บข้อมูลในไฟล์ ส่วน dict คือโครงสร้างใน Python เมื่ออ่าน JSON object สำเร็จ json.loads จะแปลงเป็น dict ให้เรา เช่น `data["Image"]` เพื่ออ่านชื่อโปรแกรม และ list จะเก็บ dict ของหลายเหตุการณ์ต่อกัน

ตัวอย่างทั้งหมดเป็นข้อมูลสมมติ ข้อความใน CommandLine ไม่ถูกนำไปรัน

`event_id` คือรหัสประจำรายการของชุดข้อมูลเรา เช่น E-001 ต้องไม่ซ้ำกัน ส่วน `EventID` เช่น 1 เป็นชนิดเหตุการณ์ของ Sysmon จึงซ้ำกันหลายรายการได้ Python แยกตัวพิมพ์เล็กใหญ่ของ key

## 3. ตัวอ่านไฟล์ — detlab/inputs.py

### เครื่องมือและฟังก์ชัน

```python
import json
from pathlib import Path


def load_events(path: Path) -> list[dict]:
    events = []
    seen_ids = {}
```

- `json` แปลงข้อความ JSON เป็นข้อมูล Python
- `Path` ช่วยจัดการตำแหน่งและเปิดไฟล์ ไม่ต้องต่อ path ด้วยตัวเอง
- `load_events` เป็นชื่อฟังก์ชันที่เราสร้าง รับ path และคืน list ของ dict
- `events` เป็น list ว่าง ใช้สะสมเหตุการณ์
- `seen_ids` เป็น dict ว่าง เก็บ event_id คู่กับเลขบรรทัดที่พบครั้งแรก เพื่อป้องกันรหัสซ้ำ

### เปิดไฟล์และวนอ่านทีละบรรทัด

```python
with path.open("r", encoding="utf-8-sig") as log_file:
    for line_number, line in enumerate(log_file, start=1):
        if not line.strip():
            continue
```

- `"r"` คือเปิดเพื่ออ่าน
- `utf-8-sig` อ่าน UTF-8 รวมถึงไฟล์ที่มี BOM นำหน้า รองรับข้อความภาษาไทย
- `with` ปิดไฟล์ให้เมื่อออกจากบล็อก แม้เกิดข้อผิดพลาด
- `for` วนทำงานกับแต่ละบรรทัด
- `enumerate(..., start=1)` ให้ทั้งเลขบรรทัดและข้อความ เริ่มนับที่ 1 เพื่อให้ตรงกับ Editor
- `strip()` ตัดช่องว่างหัวท้ายเพื่อเช็กว่าบรรทัดว่างหรือไม่ แต่เราไม่ได้แก้ข้อความต้นฉบับในตัวแปร line
- `continue` ข้ามบรรทัดว่างไปทำรอบต่อไป

ถ้าบรรทัดที่ 2 ว่าง เหตุการณ์ถัดไปยังถูกบันทึกว่ามาจากบรรทัด 3 เราไม่ย้ายเลขบรรทัดให้ชิดกันใหม่

### แปลงข้อความเป็นข้อมูล พร้อมบอกตำแหน่งผิด

```python
location = f"{path}: line {line_number}"
try:
    data = json.loads(line)
except json.JSONDecodeError as error:
    raise ValueError(f"{location}: invalid JSON: {error.msg}") from error
```

`json.loads` รับข้อความหนึ่งบรรทัดและแปลงเป็นข้อมูล ถ้า JSON ผิดจะเกิด exception ชื่อ JSONDecodeError

`try` คือให้ลองทำงาน ส่วน `except` รับมือข้อผิดพลาดชนิดที่ระบุ เราสร้าง ValueError ที่มี path และเลขบรรทัดเพื่อช่วยผู้ใช้หาจุดแก้ ส่วน `from error` เก็บความสัมพันธ์กับสาเหตุเดิมสำหรับการแก้ปัญหา

เราไม่ส่งคืนข้อมูลครึ่งไฟล์เมื่อพบข้อผิดพลาด เพราะคนใช้อาจเข้าใจผิดว่าโปรแกรมอ่านครบแล้ว

### ตรวจโครงสร้างที่จำเป็น

```python
if not isinstance(data, dict):
    raise ValueError(f"{location}: each event must be a JSON object")

event_id = data.get("event_id")
if not isinstance(event_id, str) or not event_id.strip():
    raise ValueError(f"{location}: event_id must be a non-empty string")
```

- `isinstance` ตรวจชนิดข้อมูล เพราะ JSON ที่อ่านได้อาจเป็นตัวเลขหรือ list แทน object
- `.get("event_id")` อ่านค่าโดยให้ None เมื่อไม่มี key แทนการเกิด KeyError แบบการใช้ `data["event_id"]`
- `or` ทำให้ปฏิเสธทั้งรหัสที่ไม่ใช่ข้อความ และข้อความที่ว่าง
- Python หยุดประเมิน `or` เมื่อเงื่อนไขแรกจริง จึงไม่เรียก strip กับรหัสที่เป็นตัวเลข

เราบังคับ event_id เพื่อให้ชี้รายการได้ชัดเจน แต่ยังยอมรับเหตุการณ์ที่ไม่มี CommandLine เพราะต้องเก็บเป็นกรณีข้อมูลไม่พอในบทประเมินความพร้อม แยกให้ออกระหว่างโครงสร้างไฟล์เสียกับหลักฐานไม่ครบ

### ป้องกันรหัสซ้ำและเก็บข้อมูลพร้อมที่มา

```python
if event_id in seen_ids:
    raise ValueError(
        f"{location}: duplicate event_id {event_id!r}; "
        f"first seen on line {seen_ids[event_id]}"
    )

seen_ids[event_id] = line_number
events.append({"source_line": line_number, "data": data})
```

`in` ตรวจว่าเคยมีรหัสนี้แล้วหรือไม่ ถ้าซ้ำต้องแจ้งทั้งบรรทัดใหม่และบรรทัดแรก เพราะในอนาคตรหัสนี้จะใช้เชื่อมคำตอบอ้างอิง การปล่อยให้ซ้ำอาจทำให้ให้คะแนนผิดรายการ

`seen_ids[event_id] = line_number` บันทึกการพบครั้งแรก ส่วน `append` เพิ่มสมาชิกท้าย list เราห่อข้อมูลไว้สองส่วน:

```python
{
    "source_line": 1,
    "data": {
        "event_id": "E-001",
        "Image": "powershell.exe"
    }
}
```

`data` เก็บค่าจาก JSON โดยไม่เปลี่ยน Field เดิม ส่วน `source_line` เป็นข้อมูลที่โปรแกรมเพิ่มเพื่อบอกที่มา นี่เก็บค่าที่อ่านได้ ไม่ใช่สำเนาข้อความดิบทุกตัวอักษร; ไฟล์ต้นทางยังเป็นหลักฐานสำหรับย้อนอ่าน

ท้ายฟังก์ชัน `return events` ส่ง list กลับหลังจากอ่านครบ ไฟล์ว่างจะส่ง list ว่าง การวนอ่านเป็นทีละบรรทัด แต่ผลลัพธ์ทั้งหมดสะสมในหน่วยความจำ เวอร์ชันเรียนรู้นี้จึงเหมาะกับไฟล์ขนาดเล็ก

## 4. ต่อเข้ากับ CLI — detlab/__main__.py

```python
commands = parser.add_subparsers(dest="command")
inspect_parser = commands.add_parser("inspect", help="Read and list JSONL log events")
inspect_parser.add_argument("--events", type=Path, required=True, help="Path to a JSONL log file")
args = parser.parse_args(argv)
```

subparser แยกคำสั่งย่อย เช่น inspect และภายหลัง evaluate ชื่อคำสั่งที่เลือกเก็บใน `args.command` ส่วน `args.events` เป็น Path เพราะเรากำหนด type=Path ถ้าไม่ส่ง --events, argparse จะอธิบายวิธีใช้และออกด้วยรหัส 2

```python
try:
    events = load_events(args.events)
except ValueError as error:
    parser.error(f"{args.events}: {error}")
except OSError as error:
    print(f"detlab: cannot read {args.events}: {error}", file=sys.stderr)
    return 1
```

กรณีเนื้อหาไม่ถูกต้องส่งข้อความผ่าน parser.error แล้วจบด้วย 2 ส่วนเปิดไฟล์ไม่ได้ เช่น ไม่พบไฟล์ เป็น OSError ส่งข้อความไป stderr และจบด้วย 1 กรณีสำเร็จจะแสดงจำนวนและวนพิมพ์แต่ละรายการ แล้วคืน 0

`len(events)` นับจำนวนสมาชิก ส่วน `event["data"]` ดึง dict ของเหตุการณ์ และ `.get("Image", "<missing>")` แสดงข้อความกำกับเมื่อไม่มี Field Image โดยไม่ได้สร้างข้อมูลหลักฐานขึ้นมาแทนใน data

`!r` ใน f-string แสดงรูปแบบ repr ของค่า ทำให้มองเห็นเครื่องหมายคำพูดและอักขระพิเศษ เช่น backslash อาจเห็นเป็น \\ ในหน้าจอ ไม่ได้หมายความว่า path ในหน่วยความจำถูกเพิ่ม backslash จริง

## 5. ตรวจการทำงาน

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

ตอนส่งบทเรียนนี้มี 15 tests: CLI 7 และตัวอ่านไฟล์ 8 ครอบคลุมการอ่านได้จริง, รักษาเลขบรรทัด, Unicode/path มีช่องว่าง, ฟิลด์ตรวจจับหาย, ไฟล์ว่าง, JSON เสีย, รูปแบบรายการผิด, ID ผิด/ซ้ำ และไฟล์ที่ไม่มีอยู่

แบบทดสอบ CLI ที่อ่านไฟล์เสียตรวจด้วยว่าไม่มีการแสดงผล Loaded บางส่วน และไม่แสดง traceback แก่ผู้ใช้ การทดสอบเดิมจากบท 1 ยังอยู่ครบ

## 6. แบบฝึกหัด — ใช้สำเนาเพื่อรักษาตัวอย่างอ้างอิง

```powershell
Copy-Item samples/events.jsonl samples/practice.jsonl
```

1. เปิด samples/practice.jsonl แก้เฉพาะ Image ของ E-002 จาก notepad.exe เป็น calc.exe แล้วรันคำสั่งด้านล่าง สังเกตว่ารายการนั้นเปลี่ยนและยัง Loaded 6 events
2. แทรกบรรทัดว่างก่อน E-002 แล้วรันใหม่ ยังมี 6 เหตุการณ์ แต่ E-002 จะอยู่บรรทัด 3
3. เปลี่ยน event_id ของ E-002 ให้ซ้ำ E-001 แล้วทายผลก่อนรัน โปรแกรมควรปฏิเสธและบอกทั้งสองบรรทัด
4. แก้กลับเป็น E-002 แล้วลองลบเครื่องหมายคำพูดหนึ่งจุด สังเกตข้อความ invalid JSON และเลขบรรทัด จากนั้นใส่คืนให้ถูก

```powershell
.\.venv\Scripts\python.exe -m detlab inspect --events samples/practice.jsonl
$LASTEXITCODE
```

การแก้ practice.jsonl ไม่เปลี่ยนไฟล์ตัวอย่างที่ tests ใช้ ไม่ต้องจำโค้ดทุกบรรทัดก่อนเรียนต่อ แต่ควรอธิบายได้ว่าไฟล์กลายเป็น list ของ dict อย่างไร และเหตุใดเลขบรรทัดกับ event_id จึงสำคัญ
