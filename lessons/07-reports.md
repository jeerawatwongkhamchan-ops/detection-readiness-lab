# บทที่ 7 — ผลวิเคราะห์หนึ่งชุด ส่งออกสองรูปแบบ

โค้ดแบ่งเป็น detlab/report.py สำหรับประกอบข้อมูลและเขียนไฟล์, detlab/rendering.py สำหรับแสดงผล และ detlab/templates/ สำหรับ HTML/CSS/JavaScript

## build_report: สร้างข้อมูลกลาง

1. _snapshot อ่าน bytes ของแต่ละไฟล์ครั้งเดียว คำนวณ SHA-256 แล้ว decode UTF-8 จาก bytes ชุดนั้น
2. parse_rule/parse_events/parse_labels แปลงข้อความชุดเดียวกัน ไม่เปิดไฟล์อ่านใหม่เพื่อหาค่า Hash ภายหลัง
3. evaluate_event ให้ trace รายเงื่อนไข แล้วแนบเลขบรรทัด raw event และข้อความบรรทัดต้นฉบับ
4. แนบ label, classification, เหตุผลที่ไม่ให้คะแนน และข้อเสนอให้ตรวจสอบต่อ
5. summarize รวมคะแนนและ coverage

ผลลัพธ์ทั้งหมดคือ dict กลางที่ JSON และ HTML ใช้ร่วมกัน Timestamp ของการรันระบุ UTC ชัดเจน ส่วนเวลาในเหตุการณ์เก็บตามที่ส่งมา ไม่เดาเขตเวลาหรือผู้ใช้ที่หายไป

## JSON สำหรับโปรแกรมอื่น

json.dumps แปลง dict เป็นข้อความ โดย ensure_ascii=False เก็บภาษาไทยอ่านได้, indent=2 จัดบรรทัด และ allow_nan=False ไม่ปล่อย JSON ที่มี NaN/Infinity ออกมา

schema_version=1.0 ระบุรูปแบบข้อมูล ดู docs/REPORT_FORMAT.md สำหรับการอ่านต่อด้วย Python

## HTML สำหรับคนตรวจหลักฐาน

render_html รับ dict เดียวกัน แสดงภาพรวม confusion matrix, metric พร้อมตัวหาร, ความพร้อมข้อมูล และรายการเหตุการณ์

_h ใช้ html.escape กับข้อมูลจากไฟล์ทุกครั้งก่อนใส่ใน HTML เช่น <script> จะถูกแสดงเป็นข้อความ ไม่กลายเป็น tag ส่วนข้อความใน Log ไม่ถูกใส่ใน JavaScript ที่รันได้

string.Template แทน placeholder ครั้งเดียว ค่าจากข้อมูลที่มีคำว่า $script จึงไม่ถูกตีความเป็น template ซ้ำ

JavaScript มีหน้าที่กรอง ค้นหา และเปิดรายละเอียดเท่านั้น ใช้ textContent แสดงข้อความ ไม่ใช้ innerHTML กับ Log และไม่คำนวณคะแนนใหม่

Content Security Policy อนุญาตเฉพาะสคริปต์คงที่ที่ Hash ตรงกัน บล็อกการเชื่อมต่อภายนอก ทั้งนี้ HTML escaping เป็นหลักสำคัญ ไม่พึ่ง CSP เพียงอย่างเดียว

## การเขียนสองไฟล์

write_reports ตรวจว่าปลายทางไม่ชนไฟล์ input และไม่ใช่ symlink จากนั้นเตรียมทั้งสองไฟล์ในโฟลเดอร์ชั่วคราวก่อนเผยแพร่

ถ้าไม่ส่ง --overwrite ไฟล์เดิมจะไม่ถูกทับ วิธี hard link เผยแพร่ไฟล์ที่เตรียมครบแล้วโดยไม่แทนที่ผู้เขียนไฟล์อีกคน หากส่ง --overwrite จะสำรองไฟล์เดิมและใช้ os.replace แทนที่ ถ้าเกิด OSError ระหว่างขั้นเผยแพร่ จะคืนไฟล์ที่เปลี่ยนไปหรือถอนไฟล์ใหม่ของรอบนั้น

นี่รับมือข้อผิดพลาด I/O ปกติ ไม่ใช่ transaction สองไฟล์ที่รับประกันความสมบูรณ์เมื่อไฟดับหรือ process ถูก kill ทุกจังหวะ การเผยแพร่แบบไม่ overwrite ต้องใช้ filesystem ที่รองรับ hard links เช่น NTFS/ext4

## ทดลอง

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded.yml --events samples/events.jsonl --labels samples/labels.json --output output/my-report
```

เปิด output/my-report/report.html แล้วลองกด FP, ค้นหา SCENARIO-04, เปิด E-005 และตรวจ raw line จากนั้นเปิด report.json ดู classification และ excluded_reason ของรายการเดียวกัน

รันซ้ำที่เดิมต้องเพิ่ม --overwrite โดยตั้งใจ หากต้องการเก็บรายงานก่อนหน้า ให้ใช้ output คนละโฟลเดอร์
