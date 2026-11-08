# บทที่ 6 — เทียบคำตอบและคำนวณคะแนน

โค้ดอยู่ที่ detlab/scoring.py การทำงานส่วนนี้ไม่แก้กฎ ไม่แก้ Log และไม่สร้างคำตอบอ้างอิงใหม่ รับผลจาก engine แล้วเทียบกับ label ที่อ่านแยกไว้

## classify: หนึ่งเหตุการณ์ได้ประเภทอะไร

```python
def classify(result: dict, label: dict | None) -> str | None:
    if result["status"] != "evaluated" or label is None:
        return None
    if label["expected_positive"]:
        return "TP" if result["matched"] else "FN"
    return "FP" if result["matched"] else "TN"
```

เริ่มจากประตูคัดกรอง: ต้องประเมินได้และมีคำตอบก่อน กรณีข้อมูลไม่ครบ แหล่งข้อมูลไม่ตรง หรือไม่ทราบคำตอบ จะได้ None ไม่ใช่ TN

ถ้าคำตอบจริงเป็น positive: กฎพบคือ TP, ไม่พบคือ FN ถ้าคำตอบเป็น negative: กฎพบคือ FP, ไม่พบคือ TN

ในตัวอย่าง E-001=TP, E-002=TN, E-003=FP, E-004=FN ส่วน E-005 ข้อมูลไม่ครบและ E-006 ไม่มีคำตอบจึงไม่ให้คะแนน

## summarize: รวมจำนวนและคำนวณอัตรา

summarize วนแต่ละผล ใช้ classify เดียวกันในการนับ confusion matrix แล้วสร้าง counts, metrics และ coverage ไม่เดาจากข้อความแสดงผลใน CLI หรือ HTML

| Metric | สูตร | คำถาม |
|---|---|---|
| Precision | TP / (TP + FP) | ในรายการที่แจ้งเตือนและมีคำตอบ แจ้งถูกกี่ส่วน |
| Recall | TP / (TP + FN) | ในกิจกรรมเป้าหมายที่ให้คะแนนได้ ตรวจพบกี่ส่วน |
| F1 | 2TP / (2TP + FP + FN) | คะแนนร่วมของ precision และ recall |
| FPR | FP / (FP + TN) | ในกิจกรรมปกติที่ให้คะแนนได้ แจ้งผิดกี่ส่วน |
| FNR | FN / (FN + TP) | ในกิจกรรมเป้าหมายที่ให้คะแนนได้ พลาดกี่ส่วน |

_rate คืน dict ที่มี value, numerator, denominator และ formula ถ้าตัวหารเป็น 0 จะคืน value=None เป็น JSON null และแสดง N/A ใน HTML/CLI ไม่สร้างค่า 0 หรือ 100% ขึ้นมาเอง

ผลตัวอย่างทุก metric เป็น 50% เพราะ TP/TN/FP/FN อย่างละ 1 ตัวเลขนี้ออกแบบมาให้ทดสอบการคำนวณ ไม่ใช่คำกล่าวว่ากฎเหมาะกับ production หรือว่าซอฟต์แวร์ทำงานถูกเพียงครึ่งเดียว

## จำนวนทั้งหมดกับจำนวนที่ให้คะแนนได้

มี 6 เหตุการณ์ แต่ประเมินเงื่อนไขได้ 5 และให้คะแนนได้ 4 กฎตรง 3 รายการ แต่ precision ใช้ TP+FP=2 เพราะ E-006 ยังไม่มีคำตอบ E-005 มี label แต่ Log ไม่พอ จึงไม่เพิ่ม FN ในรายงานระดับ event นี้

Coverage จึงแสดงทั้ง evaluated/applicable, labeled evaluated/evaluated, evaluated/all และ scored/all โดยมีตัวหารชัดเจน หากไม่ทราบ source จะไม่แอบนับเป็น confirmed applicable

## ทดลอง

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded.yml --events samples/events.jsonl --labels samples/labels.json
```

ถ้าไม่ส่ง --labels ยังประเมินเงื่อนไขได้ แต่ไม่มีคำตอบให้คิดคะแนน ลองสังเกตความต่างโดยไม่เปลี่ยนคำตอบให้ตรงกับผลกฎ

อ้างอิงสูตร: [Precision](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.precision_score.html), [Recall](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.recall_score.html), [F1](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.f1_score.html) ใช้เป็นเอกสารอ้างอิงเท่านั้น โปรแกรมไม่ต้องติดตั้ง scikit-learn
