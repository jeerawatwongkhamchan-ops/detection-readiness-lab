# เปรียบเทียบกฎเดิมกับกฎ v2

ทดสอบในเครื่องวันที่ 2026-11-06 โดยเก็บ `rules/powershell_encoded.yml` เดิมไม่เปลี่ยน และเพิ่ม `rules/powershell_encoded_v2.yml` ใช้ข้อมูลและ labels ชุดเดียวกันทั้งสองกฎ ตรวจ hash ก่อนเปรียบเทียบ ข้อมูลและคำสั่งใน Log ไม่ถูก execute

## เปลี่ยนอะไร

| จุดตรวจ | เดิม | v2 |
|---|---|---|
| Image | ข้อความลงท้าย powershell.exe | ชื่อไฟล์สุดท้ายต้องเท่ากับ powershell.exe แบบไม่แยกตัวพิมพ์ |
| CommandLine | มีข้อความ -EncodedCommand ที่ตำแหน่งใดก็ได้ | แยก argument แล้วหา startup switch -enc หรือ -EncodedCommand พร้อมค่าถัดไป |
| ข้อความหลัง -Command/-File หรือ implicit script | อาจถูกนับเป็น marker | หยุดก่อน body/อาร์กิวเมนต์ของสคริปต์ |
| Syntax ที่ไม่รองรับ/หลักฐานกำกวม | ตรวจ substring ตามเดิม | UNKNOWN และแยกออกจากคะแนน |

`win_basename` แยก path ตาม slash/backslash จึงไม่รับชื่อ splunk-powershell.exe หรือ otherpowershell.exe แต่ยังรับ powershell.exe แบบชื่อเปล่าหรือ full path ได้ ตัวอ่าน startup arguments รองรับ space/tab, double quotes, backslash และตัวเลือกที่ระบุใน detlab/powershell.py ไม่ใช่ PowerShell interpreter

เหตุผลที่ต้องหยุดที่ body อ้างอิง [Microsoft PowerShell.exe](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1): ค่าหลัง File เป็นข้อมูลของสคริปต์ และค่าหลัง Command เป็นคำสั่ง ไม่ใช่ host options; ส่วนการแยก quote/backslash ใช้ [กติกา Microsoft](https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments?view=msvc-170) เป็นพื้นฐาน โดยจงใจถือ quote ไม่ครบเป็น UNKNOWN แทนการเดา

## ชุดจำลองที่มีคำตอบอ้างอิง

17 เหตุการณ์: ให้คะแนนได้ 16 อีก 1 ขาด CommandLine และถูกแยกออกเหมือนกันทั้งสองกฎ Labels ถูกกำหนดจากสถานการณ์ก่อนรัน ไม่ได้สร้างจากผลแจ้งเตือน ดู samples/comparison/README.md

เป้าหมายของ labels ชุดนี้คือ **กิจกรรมที่ควรสืบสวนตามสถานการณ์และการอนุญาต** จึงกำหนด encoded automation ที่ได้รับอนุญาตเป็น negative แม้ว่าจะมีพฤติกรรม encoded จริง กฎสองเงื่อนไขนี้ไม่สามารถตัดสินการอนุญาตได้ด้วยตัวเอง

| ผล | เดิม | v2 |
|---|---:|---:|
| TP | 1 | 4 |
| TN | 6 | 10 |
| FP | 6 | 2 |
| FN | 3 | 0 |
| Precision | 14.3% (1/7) | 66.7% (4/6) |
| Recall | 25% (1/4) | 100% (4/4) |
| FPR | 50% (6/12) | 16.7% (2/12) |

นี่เป็นคะแนนจากชุดพัฒนาขนาดเล็กที่ออกแบบให้เห็น tradeoff ไม่ใช่ประสิทธิภาพ production หรือผลจาก held-out dataset

- ตรวจเพิ่ม C02–C04: -enc, ตัวพิมพ์ผสม, quoted path และ startup options อื่นก่อน -enc เปลี่ยนจาก FN เป็น TP
- แก้ FP เดิม 5 กรณี: C07/C08 ชื่อ executable คล้ายกัน; C10 marker ใน command body; C11 marker เป็น script argument; C16 marker หลัง implicit script path
- **เกิด FP ใหม่ 1 กรณี C06**: ผู้ดูแลระบบที่ได้รับอนุญาตใช้ -enc เปลี่ยนจาก TN เป็น FP
- C05 ซึ่งเป็น administrator ใช้ชื่อเต็มยังเป็น FP เหมือนเดิม ไม่ได้เพิ่ม whitelist เพื่อทำคะแนนให้ดีขึ้น
- ดังนั้น FP รวมลด 6 → 2 แต่ห้ามสรุปว่าไม่เกิด FP ใหม่

หากเปลี่ยนเป้าหมายเป็นเพียง “มี encoded host switch หรือไม่” กรณี C05/C06 จะเป็น behavior-positive แทน ต้องประกาศเป้าหมายใหม่ก่อนเปลี่ยน labels ห้ามเปลี่ยนคำตอบเพื่อให้กฎดูดีขึ้น

## Log ภายนอกชุดเดิม

| ชุด | ทั้งหมด | อยู่ในขอบเขตและประเมินได้ | แจ้งเตือนเดิม → ใหม่ |
|---|---:|---:|---:|
| OTRF Empire | 2,067 | 5 | 0 → 1 |
| OTRF HTTP listener | 110 | 0 | 0 → 0 |
| Splunk encoded PowerShell | 1,185 | 64 | 0 → 1 |
| รวม | 3,362 | 69 | 0 → 2 |

รายการเพิ่มคือ OTRF RecordNumber 251258 และ Splunk EventRecordID 33445 ซึ่งใช้ -enc ทั้งคู่ Image check ยัง TRUE แต่ CommandLine check เปลี่ยน FALSE → TRUE ส่วน collector splunk-powershell.exe 18 รายการไม่ผ่าน Image ของ v2; เดิมผ่าน Image แต่ไม่เคยผ่าน CommandLine จึงไม่ใช่การลด FP ที่พิสูจน์จาก Log จริง

ข้อมูลนี้เป็น machine-generated lab telemetry จาก [OTRF](https://github.com/OTRF/Security-Datasets) และ [Splunk](https://github.com/splunk/attack_data) ไม่ใช่เหตุเจาะระบบจริงที่ยืนยันแล้ว ไม่มี per-event ground truth จึง **ยังตอบไม่ได้ว่า 2 alerts นี้เป็น TP หรือ FP** คะแนนทั้งหมดเป็น N/A ไม่ใช่ศูนย์ รายละเอียดแหล่งข้อมูล/ลิขสิทธิ์/hash อยู่ใน PUBLIC_LOG_EVALUATION.md และ tools/public_log_sources.json

ชุดบทเรียนเดิม 6 เหตุการณ์ให้ผลเท่าเดิม: TP/TN/FP/FN อย่างละ 1 อีก 2 รายการไม่ถูกให้คะแนน (ข้อมูลไม่ครบ/ไม่มี label) โดยไม่แก้ labels เดิม กฎใหม่ยังไม่ตรวจสถานการณ์โจมตีผ่าน -File ที่ไม่มี encoded host switch

## รันและอ่านผล

หลังเตรียมข้อมูลภายนอกตาม PUBLIC_LOG_EVALUATION.md แล้ว:

```powershell
.\.venv\Scripts\python.exe -m tools.compare_rules
node tests/rule_comparison_browser.cjs
```

โปรแกรมจงใจเขียนทับผลของตัวเองใต้ output/rule-comparison และหยุดหาก hash ของกฎเดิมหรือ normalized public input เปลี่ยนไปจาก baseline

- `output/rule-comparison/labeled-fixtures/old/report.html` และ `new/report.html`: ดูคะแนน/หลักฐานรายเหตุการณ์ กรอง FP แล้วค้นหา C06 เพื่อดู FP ใหม่
- `output/rule-comparison/public-process-creation/old/report.html` และ `new/report.html`: ดู 69 เหตุการณ์จริง กรอง Matched เพื่อดู 2 alerts ของ v2
- ทุกโฟลเดอร์มี report.json; `output/rule-comparison/comparison.json` รวม input/rule hashes, สรุปคะแนนและหลักฐานรายการที่เปลี่ยน

ผลตรวจ: Python 106 tests ผ่าน; CLI v2 ส่งออก HTML/JSON ได้; Chrome ตรวจรายงานเปรียบเทียบ 6 หน้า, match counts, กรณี FP ใหม่, หน้าจอ 320/1440 px และ axe ผ่าน ไม่มี external HTTP requests หรือ browser errors; browser regression เดิมผ่านด้วย

## ข้อจำกัด

กฎใหม่ใช้ **local Detlab operators ไม่ใช่ standard Sigma modifiers** ดู RULE_V2.md ไม่รับ pwsh.exe/ไบนารีเปลี่ยนชื่อ ไม่รองรับ abbreviation ทุกรูปแบบ เช่น -e หรือ syntax/obfuscation ทุกชนิด ชื่อไฟล์ไม่พิสูจน์ว่าเป็นไบนารี Microsoft ตัวจริง และการมี switch พร้อมค่าไม่ได้ยืนยัน Base64 ถูกต้องหรือรันสำเร็จ ไม่มีการ decode/execute payload และไม่ได้อนุมานการอนุญาตจากชื่อ user

การทดสอบนี้ใช้ข้อมูลที่ช่วยปรับกฎด้วย จึงยังไม่ใช่ held-out validation และไม่ยืนยันว่าจะไม่มี FP เพิ่มในองค์กรจริง Existing dist/0.1.0 artifacts เป็นรุ่นก่อนการปรับนี้; ให้รันจาก source tree ตามคำสั่งด้านบน
