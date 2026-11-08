# บทที่ 4 — คำตอบอ้างอิงที่แยกจากกฎ

> บทนี้บันทึก checkpoint คำตอบอ้างอิง โปรแกรมปัจจุบันเพิ่มคะแนนและรายงานแล้ว จำนวน tests ในบทนี้เป็นของ checkpoint เดิม ดู README และบทที่ 6–8 สำหรับเวอร์ชันสมบูรณ์

## เป้าหมาย

อ่าน labels.json แล้วเชื่อมคำตอบกับ events.jsonl ด้วย event_id ตรวจคำตอบที่ผิดรูปแบบ/อ้างรหัสที่ไม่มีอยู่ และแยก positive, negative และ unlabeled อย่างถูกต้อง บทนี้ยังไม่มีการจับคู่กฎหรือคำนวณ TP/TN/FP/FN

## 1. Ground truth กับผลของกฎเป็นคนละข้อมูล

กฎบอกวิธีค้นหาพฤติกรรมจาก Log ส่วน ground truth บันทึกสิ่งที่เรารู้จากสถานการณ์ทดสอบหรือหลักฐานอิสระ เมื่อนำผลกฎมาเทียบคำตอบจึงรู้ว่าตรวจพบถูก แจ้งผิด หรือพลาด

สำหรับชุดจำลองนี้ positive หมายถึงกิจกรรม PowerShell เป้าหมายตามเจตนาสถานการณ์ รวมทั้งแบบที่ใช้ encoded-command marker และแบบ script file กฎสาธิตเดิมใช้ marker ที่แคบกว่าเป้าหมาย จึงตั้งใจมีเคสที่พลาด คำสั่งใน Log เพียงอย่างเดียวพิสูจน์เจตนานี้ไม่ได้ ความหมายมาจากการออกแบบสถานการณ์ใน SCENARIOS.md

- expected_positive=true: เรารู้จากสถานการณ์ว่าเป็นกิจกรรมเป้าหมาย ยังไม่แปลว่ากฎตรวจพบแล้ว
- expected_positive=false: เรารู้ว่าเป็นกิจกรรมปกติ/อยู่นอกเป้าหมาย ยังไม่แปลว่ากฎไม่แจ้งเตือน
- ไม่มี label: ยังไม่ทราบคำตอบ ห้ามแปลงเป็น false โดยอัตโนมัติ

คำตอบนี้ใช้กับชุดข้อมูลจำลองและขอบเขตเป้าหมายที่ระบุ การนำไปใช้กับข้อมูลจริงต้องมีการตรวจสอบ/ที่มาของคำตอบ ไม่ให้กฎสร้างคำตอบอ้างอิงให้ตัวเอง และไม่แก้คำตอบเพื่อให้คะแนนดูดีขึ้น

## 2. ลองรัน

```powershell
cd C:\Myproject\detection-readiness-lab
.\.venv\Scripts\python.exe -m detlab inspect-labels --events samples/events.jsonl --labels samples/labels.json
```

`inspect-labels` เป็นคำสั่งย่อยใหม่ ใช้ --events ระบุไฟล์เหตุการณ์และ --labels ระบุคำตอบ แยกเป็นสองไฟล์แล้วเชื่อมด้วยรหัส ไม่ใช้ตำแหน่งแถว การสลับลำดับ Log ไม่ควรเปลี่ยนคำตอบของ event_id เดิม

ผลสรุปที่คาดหวัง:

```text
6 events: 5 labeled, 1 unlabeled
Positive: 3 | Negative: 2
```

ตามด้วยแต่ละรหัสพร้อม Source และ Rationale โดย E-006 เป็น UNLABELED แล้วลงท้ายว่าไม่มี detection/scoring

## 3. โครงสร้าง labels.json

ไฟล์นี้เป็น JSON object เดียวที่มีหลายบรรทัด ไม่ใช่ JSONL โดยมี event_id เป็น key และรายละเอียดคำตอบเป็น value ตัวอย่างหนึ่งรายการ:

```json
{
  "E-001": {
    "expected_positive": true,
    "source": "SCENARIO-01",
    "rationale": "Controlled target scenario defined independently of the rule."
  }
}
```

- E-001 ต้องตรงกับ event_id ในไฟล์เหตุการณ์
- expected_positive ต้องเป็น JSON boolean true หรือ false ไม่มีเครื่องหมายคำพูด
- source ระบุที่มาของคำตอบ ในตัวอย่างคือรหัสสถานการณ์จำลอง
- rationale บอกเหตุผลและข้อจำกัดของคำตอบ

ต่างจาก YAML ที่ใช้การเยื้องบอกโครงสร้าง JSON ใช้ {} และ comma คั่นสมาชิก และต้องมีเครื่องหมายคำพูดรอบชื่อ key ข้อความ true ใน JSON แปลงเป็น True ใน Python; false แปลงเป็น False

| ID | คำตอบอ้างอิง | สิ่งที่ต้องเข้าใจ |
|---|---|---|
| E-001 | Positive | กิจกรรมเป้าหมายที่มี marker ตามสถานการณ์ |
| E-002 | Negative | กิจกรรม Notepad ปกติ |
| E-003 | Negative | ผู้ดูแลระบบได้รับอนุญาต แม้ข้อความอาจตรงกฎ |
| E-004 | Positive | กิจกรรมเป้าหมายที่ใช้ script file แทน marker |
| E-005 | Positive | ทราบเจตนาจากสถานการณ์ แต่ Log ขาด CommandLine |
| E-006 | Unlabeled | ไม่มีคำตอบอ้างอิง ไม่เดาให้เป็น negative |

E-005 แสดงว่า "เรารู้คำตอบ" กับ "ข้อมูลพอให้กฎประเมิน" เป็นคนละเรื่อง ถึงมี label=true ก็ไม่ได้ทำให้ CommandLine ที่หายไปกลับมา และไม่ควรถูกให้คะแนนในกลุ่มเหตุการณ์ที่ประเมินได้

## 4. ตัวอ่านคำตอบ — load_labels ใน detlab/inputs.py

```python
def load_labels(path: Path | None, event_ids: set[str]) -> dict[str, dict]:
    if path is None:
        return {}
```

path อาจเป็นตำแหน่งไฟล์หรือ None ส่วน event_ids เป็น set ของรหัสที่มีอยู่จริง set คือชุดสมาชิกที่ไม่ซ้ำ ใช้เช็กการมีอยู่ด้วย `in` ได้สะดวก

การส่ง None หมายถึงไม่ได้ให้ไฟล์คำตอบ ฟังก์ชันจึงคืน dict ว่าง {} ไม่ได้สร้าง label=false ให้ทุกเหตุการณ์ คำสั่ง inspect-labels ของบทนี้บังคับให้ส่งไฟล์เพื่อฝึกตรวจคำตอบ แต่ฟังก์ชันเตรียมรองรับกรณีไม่มีคำตอบสำหรับขั้น evaluate ภายหลัง

```python
with path.open("r", encoding="utf-8-sig") as label_file:
    labels = json.load(label_file, object_pairs_hook=_unique_pairs)
```

json.load อ่านจากไฟล์ทั้งเอกสาร ส่วน json.loads ในบท Log อ่านจากข้อความหนึ่งบรรทัด ชื่อคล้ายกันแต่รับข้อมูลต่างแบบ

object_pairs_hook ให้ฟังก์ชัน _unique_pairs ตรวจคู่ key/value ก่อนสร้าง dict เพื่อไม่ให้ key ที่ซ้ำทับคำตอบเดิมเงียบ ๆ เช่น E-001 มีสองคำตอบ หรือ expected_positive ถูกเขียนสองครั้ง ไม่ต้องจำ option นี้ก่อนเข้าใจวงจรหลัก แต่ควรรู้ว่ามันป้องกันข้อมูลกำกวม

เมื่อ JSON ผิด ตัวอ่านจะเพิ่มชื่อไฟล์ เลขบรรทัดและคอลัมน์ในข้อผิดพลาด เมื่อเป็น key ซ้ำจะระบุชื่อ key; ไม่อ้างเลขบรรทัดที่ไม่มีข้อมูลให้

## 5. วนตรวจแต่ละคำตอบ

```python
for event_id, label in labels.items():
    if event_id not in event_ids:
        raise ValueError(f"{path}: label event_id {event_id!r} not found in events")
```

.items() ให้ทั้ง key และ value: รอบหนึ่ง event_id เป็น E-001 และ label เป็น dict ของคำตอบ ถ้าไม่พบรหัสนี้ใน Log เราปฏิเสธทันที เพื่อไม่ให้คำตอบผิดไฟล์ถูกนำไปคิดคะแนน

```python
if not isinstance(label.get("expected_positive"), bool):
    raise ValueError(f"{path}: {event_id}: expected_positive must be a boolean")
```

ห้ามใช้ข้อความ "false", ตัวเลข 0/1 หรือ null แทน boolean เพราะอาจเกิดการตีความผิด เช่น bool("false") ใน Python ได้ True เนื่องจากเป็นข้อความที่ไม่ว่าง เราจึงตรวจชนิดตรง ๆ แทนแปลงให้เอง

จากนั้นวนตรวจ source และ rationale ให้เป็นข้อความไม่ว่าง ด้วยวิธีเดียวกับ title/id ในบท YAML และ return labels เมื่ออ่าน/ตรวจทั้งหมดผ่าน

## 6. เชื่อมเหตุการณ์กับคำตอบใน CLI

```python
event_ids = {event["data"]["event_id"] for event in events}
labels = load_labels(input_path, event_ids)
```

บรรทัดแรกเป็น set comprehension: วนแต่ละเหตุการณ์ เลือก event_id แล้วสร้าง set ส่วน input_path ตรงนี้คือไฟล์ --labels ที่ CLI เลือกหลังอ่าน Log แล้ว

```python
label = labels.get(event_id)
if label is None:
    print(f"  {event_id}: UNLABELED")
    continue
```

.get คืน None เมื่อไม่มีรหัสนี้ เราจึงแสดง UNLABELED อย่างชัดเจน และไม่สร้างคำตอบใหม่ ส่วน expected_positive=false ยังมี label เป็น dict จึงไม่ถูกนับเป็น UNLABELED

```python
expected = "POSITIVE" if label["expected_positive"] else "NEGATIVE"
```

นี่คือ if/else แบบเขียนเป็นค่าในบรรทัดเดียว: ถ้าเงื่อนไขจริงเลือกข้อความแรก ไม่จริงเลือกข้อความหลัง จากนั้นแสดง source/rationale ของ label โดยไม่ได้ตัดสินผลตรวจจับ

ตัวสรุปใช้ `sum(label["expected_positive"] for label in labels.values())` นับ positive เพราะ True นับเป็น 1 และ False เป็น 0 จำนวน negative คือจำนวน label ทั้งหมดลบ positive ไม่รวมเหตุการณ์ที่ยังไม่ทราบคำตอบ

## 7. แบบฝึกหัด

```powershell
Copy-Item samples/labels.json samples/practice-labels.json
.\.venv\Scripts\python.exe -m detlab inspect-labels --events samples/events.jsonl --labels samples/practice-labels.json
```

1. แก้เฉพาะ rationale ของ E-002 ในไฟล์ฝึก เช่นเติมข้อความภาษาอังกฤษว่า Edited for practice แล้วรันใหม่ เหตุผลควรเปลี่ยน แต่จำนวนยัง 3 positive / 2 negative / 1 unlabeled
2. เปลี่ยน true ของ E-001 เป็น "true" โดยใส่เครื่องหมายคำพูด แล้วรันใหม่ ควรปฏิเสธว่า expected_positive must be a boolean จากนั้นแก้คืน
3. เปลี่ยน key E-001 เป็น E-999 โปรแกรมควรปฏิเสธเพราะไม่มีเหตุการณ์นั้นใน Log จากนั้นแก้คืน
4. สังเกตว่า E-006 ไม่มีในไฟล์คำตอบ จึง UNLABELED ไม่ต้องเติม false โดยไม่มีหลักฐาน
5. คืนไฟล์ฝึกให้ถูกแล้วรัน tests:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

ตอนส่งบทเรียนนี้มี 42 tests ผ่าน ใช้ไฟล์ตัวอย่างอ้างอิง ไม่ใช้ไฟล์ฝึก ไม่มี dependency เพิ่มในบทนี้

สิ่งที่ควรอธิบายได้: ทำไม label=false ต่างจากไม่มี label, ทำไมคำตอบเชื่อมด้วย ID และทำไมยังไม่เรียก E-001 ว่า TP จนกว่าจะนำผลกฎมาเทียบ
