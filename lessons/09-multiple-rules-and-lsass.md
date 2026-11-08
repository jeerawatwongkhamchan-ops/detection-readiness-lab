# บทที่ 9 — สำรวจ Log หลายชนิดและประเมินหลายกฎ

รอบนี้เราเปลี่ยนจากการถามว่า “กฎนี้จับอะไรได้” มาเพิ่มคำถามว่า “ข้อมูลทั้งหมดมีกฎอะไรใช้ได้บ้าง” โดยยังเก็บคำสั่ง evaluate เดิมไว้ครบ หน้าสรุปเป็น HTML offline ที่สร้างหลังรัน CLI ไม่ใช่เว็บอัปโหลดไฟล์ และยังต้องใช้ normalized JSONL ตามรูปแบบที่ประกาศไว้

## 1. ทดลองใช้ก่อนอ่านโค้ด

เปิด PowerShell ในโฟลเดอร์โปรเจกต์:

```powershell
cd C:\Myproject\detection-readiness-lab
.\.venv\Scripts\python.exe -m detlab evaluate-pack --rules rules/powershell_encoded_v2.yml rules/lsass_access.yml --events samples/multi/events.jsonl --labels samples/multi/labels.json --output output/multi-demo --overwrite
```

`evaluate-pack` คือ subcommand ใหม่ `--rules` รับรายชื่อไฟล์หลายไฟล์ (1–16 กฎที่มี ID ไม่ซ้ำกัน) `--events` ยังรับไฟล์เดียว `--labels` เป็นตัวเลือก `--output` ระบุโฟลเดอร์รายงาน และ `--overwrite` ยืนยันให้แทนที่หน้าสรุปเดิม ถ้าไม่ต้องการให้คะแนนให้ตัด `--labels` และชื่อไฟล์ตามหลังออก ผลกฎยังทำงาน แต่คะแนนจะเป็น N/A

เปิด output/multi-demo/report.html ในเบราว์เซอร์ จะเห็นจำนวนทุกชนิด Log กฎที่โหลด และทุกเหตุการณ์ ค้นหา `L03` แล้วขยาย evidence เพื่อดู scanner ที่ได้รับอนุญาต จากนั้นเปิดลิงก์ LSASS ใน Rules & evidence และกรอง FP เพื่อดูว่าทำไมกฎยังแจ้งเตือนกรณีนี้

ผลเดโมที่ควรได้: 16 input events; 12 covered; 3 no applicable rule; 1 source unresolved; 9 unique evaluated; 4 incomplete; 5 events with matches. ตัวเลข 9 กับ 4 ไม่ใช่หมวดที่นำไปบวกกับ 12: covered บอกว่ามีกฎตรงแหล่งข้อมูล ส่วน evaluated/incomplete บอกว่าหลักฐานสำหรับกฎพอหรือไม่

## 2. Python รับชื่อกฎหลายไฟล์อย่างไร

ใน detlab/__main__.py ใช้ `nargs="+"` กับ argparse ทำให้ `args.rules` เป็น list ของ Path แทน Path เดียว แล้วส่งให้ `build_pack(args.rules, args.events, args.labels)` Python ใช้ loop อ่านกฎแต่ละไฟล์ ตรวจขอบเขตที่รองรับ และตรวจ ID ซ้ำด้วย set

ในโปรเจกต์นี้ยังรองรับเฉพาะ profiles ที่ประกาศไว้ ไม่ได้แปลว่าใส่ Sigma ใด ๆ ก็ได้ แต่คุณเพิ่มไฟล์ที่ใช้ profile เดิมและเปลี่ยนค่าที่อนุญาตได้ โดยไม่แก้ Python กฎ v2 และ LSASS ใช้ local Detlab operators ไม่ใช่ standard Sigma modifiers

## 3. ทำไมต้องอ่าน snapshot ร่วมกัน

`build_pack` ใน detlab/pack.py อ่านไฟล์ Log ครั้งเดียว เก็บข้อความและ SHA-256 ของ bytes ชุดนั้น แล้วส่งข้อมูลเดียวกันให้ทุกกฎผ่าน `assemble_report` ใน detlab/report.py กฎสองไฟล์จึงไม่ได้แอบใช้ Log คนละเวอร์ชันหากไฟล์ต้นทางเปลี่ยนระหว่างทำงาน

`build_report` เดิมยังอ่าน snapshot และใช้ตัวประกอบรายงานเดียวกัน ช่วยให้ source checks, การจัดประเภทและคะแนนไม่มี implementation สองชุดที่ให้ผลต่างกัน

## 4. เลือกกฎให้ตรง Log

`check_source` ใน detlab/detection.py ตรวจทั้ง provider และชนิดข้อมูลของ EventID:

- PowerShell profile ต้องเป็น Microsoft-Windows-Sysmon และ integer EventID 1
- LSASS profile ต้องเป็น Microsoft-Windows-Sysmon และ integer EventID 10
- EventID 10 ของ provider อื่นใช้กฎ LSASS นี้ไม่ได้
- string `"10"`, float `10.0` หรือ boolean ไม่ถูกแปลงเป็น integer ให้เอง

pack.py ส่งเหตุการณ์ไปยังกฎที่ตรงหรือยังเป็นไปได้เพราะ source context ไม่ครบ เหตุการณ์ที่ไม่ตรงกฎใดเลยยังอยู่ใน inventory พร้อม raw evidence ไม่ถูกทิ้ง คอลัมน์ coverage แยกเป็น covered, no_applicable_rule และ source_unknown

family_id เป็นหมายเลขตระกูล Log ที่ Python กำหนดไว้ให้ UI โดยตรง เพื่อไม่ให้ JavaScript รวม integer 10 กับ float 10.0 ซึ่งมีความหมายต่างกันในสัญญาข้อมูลของเรา

## 5. กฎ LSASS ตรวจอะไร

ใน rules/lsass_access.yml มีสองเงื่อนไข:

```yaml
detection:
  selection_target:
    TargetImage|win_basename: lsass.exe
  selection_access:
    GrantedAccess|bitmask_any: '0x0010'
  condition: selection_target and selection_access
```

เงื่อนไขแรกแยกชื่อไฟล์จาก path แล้วเทียบแบบไม่แยกตัวพิมพ์ จึงรับ LSASS.EXE แต่ไม่รับ notlsass.exe หรือ lsass.exe.old เงื่อนไขที่สองไม่เทียบข้อความและไม่ใช่ whitelist ของ mask บางค่า แต่ตรวจสิทธิ์เป็นบิต:

```python
bool(actual_mask & expected_mask)
```

`&` เป็น bitwise AND: คงไว้เฉพาะบิตที่ทั้งสองเลขมีร่วมกัน `0x1410 & 0x0010` ได้ `0x0010` จึงเป็น TRUE; `0x1000 & 0x0010` ได้ 0 จึงเป็น FALSE ค่า 0x0010 คือ PROCESS_VM_READ ตาม Microsoft

`access_mask` รับเฉพาะ integer 32 บิตที่ไม่ติดลบ หรือ string ฐานสิบหกที่ขึ้นต้นด้วย 0x ไม่รับ bool แม้ Python จะถือว่า bool เกี่ยวข้องกับ int จึงต้องใช้ `type(value) is int` แทนการยอมรับ bool โดยไม่ตั้งใจ

เมื่อไม่มี TargetImage/GrantedAccess หรือ mask ผิดรูปแบบ ผลเป็น UNKNOWN และไม่ถูกให้คะแนน แม้ชื่อ target จะไม่ตรงก็ตาม นี่คือ policy FALSE + UNKNOWN เดิมของเรา SourceImage เป็นข้อมูลประกอบว่าใครเข้าถึง ไม่ใช่หลักฐานว่าได้รับอนุญาต จึงไม่เพิ่ม whitelist จากชื่อ scanner/user

Sysmon 10 บันทึกการเปิดเข้าถึงโปรเซส สิทธิ์อ่านที่ได้รับ **ไม่ได้ยืนยันว่ามีการอ่านหน่วยความจำจริง ขโมยรหัสผ่าน หรือเป็นการกระทำที่ไม่ได้รับอนุญาต** ต้องตรวจ process identity, signer/hash, call trace, เวลาและบริบทเพิ่มเติม

แหล่งอ้างอิง: [Sysmon ProcessAccess](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)

## 6. ทำไม labels ต้องแยกตามกฎ

samples/multi/labels.json เป็น nested dict:

```json
{
  "rule-id": {
    "event-id": {
      "expected_positive": true,
      "source": "scenario-reference",
      "rationale": "เหตุผลที่กำหนดคำตอบนี้"
    }
  }
}
```

คำตอบอ้างอิงของการเรียก encoded PowerShell ใช้แทนคำตอบของการเข้าถึง LSASS ไม่ได้ โปรแกรมจึงปฏิเสธ rule ID ที่ไม่รู้จัก, event ID ที่ไม่มี หรือ label ที่ระบุข้ามขอบเขตกฎ สำหรับข้อมูลที่ source ยังไม่ยืนยันก็ไม่รับ label เข้ามาทำคะแนนผ่านการเดา

เดโม PowerShell: TP1/TN1/FP1/FN0; LSASS: TP2/TN3/FP1/FN0 จุดประสงค์ของ labels นี้คือนโยบายการสืบสวนที่รวมการอนุญาตด้วย L03 เป็น authorized scanner จึงนับ FP แม้กฎตรวจพฤติกรรม read-right ได้ถูกต้อง ถ้าเปลี่ยนเป้าหมายเป็นเพียงตรวจพฤติกรรม ต้องประกาศเป้าหมายและ labels ใหม่อย่างชัดเจน

ไม่มี global confusion matrix เพราะแต่ละกฎมีคำถามและคำตอบอ้างอิงของตัวเอง ส่วน coverage นับ unique event IDs ไม่ใช่ผลรวมการประเมินทุกกฎ ถ้าเหตุการณ์หนึ่งเข้าได้สองกฎ ยอด event-rule evaluations เพิ่มสอง แต่ยอด unique covered เพิ่มหนึ่ง

## 7. หน้าสรุปและการส่งออก

detlab/pack_rendering.py สร้างหน้าจากโมเดลเดียวกับ JSON; templates/pack.js ค้นหา กรอง และแบ่งหน้าครั้งละ 25/50/100 แถว จึงไม่ต้องสร้างทุกแถวใน DOM พร้อมกัน แต่ไฟล์ HTML ยังบรรจุหลักฐานทั้งหมดไว้ให้เปิด offline ได้ ข้อมูล dynamic ใช้ textContent ไม่ใช้ innerHTML และ escape `<` ใน embedded JSON ป้องกัน log text ปิด script tag

detlab/pack_export.py สร้างโฟลเดอร์รายงานย่อยรุ่นใหม่ก่อน แล้วจึงเผยแพร่ report.html/report.json หน้าสรุป หากเขียนรายงานย่อยไม่สำเร็จ หน้าสรุปเดิมไม่ถูกแทนที่ เมื่อ overwrite โฟลเดอร์รุ่นเก่ายังอยู่เพื่อให้ลิงก์เก่าใช้ได้ จึงอาจใช้พื้นที่เพิ่ม; ความล้มเหลวอาจเหลือโฟลเดอร์ที่ไม่มีหน้าสรุปอ้างถึง การป้องกันนี้ครอบคลุม ordinary I/O failures ไม่ใช่ atomic transaction ข้ามไฟล์เมื่อไฟดับ

รายงานย่อยระบุ Original input events และ Routed events แยกกัน เช่น LSASS ของเดโมมี input เดิม 16 เหตุการณ์ แต่ routed 9 เหตุการณ์ (8 ProcessAccess + 1 source unresolved) ตัวหารในหน้ารายงานจึงไม่ทำให้เข้าใจว่าประเมินทุกเหตุการณ์ด้วยกฎนี้แล้ว

## 8. ผลกับข้อมูลภายนอกและแบบฝึกหัด

ชุดเดิม 3,362 เหตุการณ์: covered/evaluated 1,475 (Process Creation 69 + Process Access 1,406); no applicable rule 1,887; source unresolved 0; matches 2 จาก PowerShell และ LSASS 0

เพิ่มชุด OTRF LSASS แยกอีก 184 เหตุการณ์: covered/evaluated 69 (Process Creation 1 + Process Access 68); no applicable rule 115; LSASS matches 2 รายการ บรรทัดต้นทาง 74/76; PowerShell matches 0 ทั้งสองชุดไม่มี labels รายเหตุการณ์ คะแนนจึงเป็น N/A และห้ามเรียก match เหล่านี้ว่า TP/FN/FP ตามชื่อชุดข้อมูล

หลังดาวน์โหลด pinned sources และรัน tools.public_log_benchmark ตามเอกสารเดิมแล้ว ใช้ `.\.venv\Scripts\python.exe -m tools.run_public_pack` เพื่อสร้าง output/multi-public และ output/multi-lsass-public พร้อมไฟล์ validation.json แหล่งข้อมูลใหม่และ hash อยู่ใน tools/public_log_sources.json ไม่มีการ execute ข้อความใน Log

แบบฝึกหัด: ลองเปลี่ยน mask ใน L01 เป็น 0x1000 แล้วทำนายผลรายเงื่อนไขก่อนรัน; เพิ่มไฟล์กฎ LSASS ที่มี ID ใหม่และ mask 0x0400 แล้วอธิบายว่าทำไม unique coverage เท่าเดิมแต่ event-rule evaluations เพิ่ม; ลองลบ labels ทั้งหมดแล้วดูว่าทำไมจำนวน match ไม่เปลี่ยนแต่คะแนนกลายเป็น N/A
