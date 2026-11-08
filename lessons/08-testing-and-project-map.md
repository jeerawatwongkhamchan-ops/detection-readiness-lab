# บทที่ 8 — อ่านโปรเจกต์ที่เสร็จแล้วและทดสอบด้วยตัวเอง

## แผนที่โค้ด

```text
__main__.py รับ CLI และจัดลำดับงาน
  -> inputs.py อ่าน/ตรวจข้อมูลจาก snapshots
  -> detection.py ประเมิน source และ predicates
  -> scoring.py เทียบ ground truth และคำนวณอัตรา
  -> report.py รวมหลักฐานและเตรียมสองไฟล์
  -> rendering.py + templates แสดง HTML
  -> console.py แสดงผล Terminal
```

## การเสริมตัวอ่านหลังบทที่ 3–4

โค้ดปัจจุบันใช้ _UniqueRuleLoader ซึ่งสืบทอด yaml.SafeLoader เพื่อปฏิเสธ YAML key ซ้ำและ nesting ลึกเกิน แทนการใช้ safe_load ตรง ๆ แนวคิดการโหลดเป็นข้อมูลอย่างปลอดภัยยังเหมือนเดิม ไม่มี Python object constructor ที่ไม่ปลอดภัย

JSON ใช้ _json_data ร่วมกัน ปฏิเสธ key ซ้ำ, NaN/Infinity/float overflow และ nesting เกิน 64 ระดับ พร้อมจำกัดแต่ละไฟล์ 10 MiB และ Log ไม่เกิน 5,000 เหตุการณ์ เวอร์ชันนี้เหมาะกับแล็บและชุดทดสอบ offline

ฟังก์ชัน load_* เดิมยังรับ Path เหมือนเดิม ส่วน parse_* รับข้อความ เพื่อให้ report ใช้ bytes ที่อ่านจริงทั้งสำหรับการประเมินและ Hash ได้

## Unit และ integration tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

อ่าน tests/test_scoring.py ก่อนเพื่อดูเงื่อนไขให้คะแนน แล้ว tests/test_report.py เพื่อดูการไม่ทับ input, การ rollback และการที่ bytes เปลี่ยนหลังอ่านก็ไม่ทำให้หลักฐานกับ Hash คนละชุด

การทดสอบบางข้อสร้างความผิดพลาด I/O จำลองที่ขอบเขต os.replace/os.link แต่ยังใช้ไฟล์จริง ไม่ได้ทดสอบเพียงว่ามีการเรียก mock

## Browser tests (เครื่องมือพัฒนาเสริม)

```powershell
npm.cmd ci --prefix tools/browser --ignore-scripts
.\.venv\Scripts\python.exe -m tests.make_browser_fixtures
node tests/browser.cjs
```

ใช้ Chrome ที่ติดตั้งอยู่ สร้างโปรไฟล์ทดสอบแยกและไม่เข้าถึงบัญชีหรือแท็บส่วนตัว ทดสอบ filter/search, การกด matrix, การเปิดหลักฐาน, คีย์บอร์ด, หน้าจอหลายขนาด, axe accessibility, ไม่มีข้อมูล/ไม่มี label และ Log ที่มี HTML/JavaScript เป็นข้อความ ต้องไม่มีการรัน payload หรือเชื่อมต่อเครือข่ายจากรายงาน

ถ้าใช้ Chromium ที่ Playwright ติดตั้งเอง ให้ตั้ง DETLAB_BROWSER=chromium ตาม CI config; Node ไม่จำเป็นสำหรับผู้ใช้โปรแกรม Python ปกติ

## Build และ CI

pyproject.toml ระบุชื่อแพ็กเกจ dependency, ไฟล์ template และคำสั่ง detlab เมื่อติดตั้งแพ็กเกจแล้ว

.github/workflows/tests.yml เตรียมทดสอบ Python 3.10/3.14 บน Windows/Ubuntu พร้อม browser และ audit jobs การเขียน workflow ไม่ได้หมายความว่ารันบน GitHub ผ่านแล้ว ต้องนำขึ้น repository และดูผลจริงก่อนอ้างเช่นนั้น

## ฝึกอธิบายตอนสัมภาษณ์

1. เดินจาก E-004 ใน Log ไปถึง FALSE ของ CommandLine แล้วเทียบ label ให้เป็น FN
2. อธิบายว่าทำไม E-005 มี label positive แต่ยังไม่เพิ่ม FN
3. อธิบายว่าทำไม E-006 MATCH แต่ยังไม่เป็น TP
4. เปิด HTML และ JSON ของเหตุการณ์เดียวกัน แล้วชี้ที่มาและเลขบรรทัด
5. บอกข้อจำกัดที่ยังไม่รองรับและอย่าอ้างว่าเป็น Sigma engine เต็มรูปแบบ

สิ่งที่สร้างเพิ่มคือการเชื่อม readiness, condition traces, independent labels, metrics และ reproducible evidence เข้าด้วยกัน ไม่จำเป็นต้องอ้างว่าเป็นอัลกอริทึมตรวจจับที่ไม่มีใครเคยทำ
