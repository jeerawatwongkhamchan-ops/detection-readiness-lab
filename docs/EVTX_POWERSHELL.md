# บทที่ 46 — จาก Sysmon EVTX ไปถึงรายงาน PowerShell

## 1. นำเข้า log จาก Windows

ใช้ไฟล์ `.evtx` ที่ export จาก **Microsoft-Windows-Sysmon/Operational** บนเครื่องทดลองที่ได้รับอนุญาต ใน Event Viewer เปิด channel นี้ กรอง Event ID `1` และเลือกช่วงเวลาสั้น ๆ แล้วเลือก **Save Filtered Log File As…** บันทึกเป็น `sysmon-process.evtx` ไว้ในโฟลเดอร์ `output/` ของโปรเจกต์ สร้างโฟลเดอร์นี้ก่อนหากยังไม่มี ใช้ Python ใน `.venv` ตามขั้นตอนใน [README](../README.md)

```powershell
.\.venv\Scripts\python.exe -m detlab import-evtx --input output/sysmon-process.evtx --output output/sysmon-process.jsonl
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/powershell_encoded_v2.yml --events output/sysmon-process.jsonl --output output/sysmon-powershell
```

คำสั่งแรกพิมพ์ JSON สรุป `scanned`, `imported`, `skipped`, `missing_fields` และ `source_sha256` ตัวนับ field ขาดรวมทั้งค่าที่ว่าง ถ้า import ได้ 0 รายการ ให้ตรวจ provider และ Event ID ของไฟล์ที่ export เลือกชื่อ output ใหม่เมื่อจะนำเข้าอีกครั้ง

คำสั่งที่สองสร้าง `output/sysmon-powershell/report.html` และ `report.json` เปิด HTML แล้วขยายแถวเพื่อดูเงื่อนไข `Image` และ `CommandLine` ดู `external_provenance.record_id` ใน JSON แล้วเทียบกับ `EventRecordID` ของไฟล์ต้นฉบับในแท็บ **Details → XML View** ของ Event Viewer ค่า SHA256 ช่วยยืนยันว่าใช้ไฟล์เดียวกัน รายงานอาจมีชื่อเครื่องและอาร์กิวเมนต์ที่ละเอียดอ่อน ควรตรวจข้อมูลก่อนส่งต่อ

## 2. ตัวนำเข้าทำงานอย่างไร

`detlab/evtx.py` อ่านสำเนาของ archive ที่คำนวณ SHA256 แล้วผ่าน `wevtutil qe` ซึ่งเป็นตัวอ่าน Windows Event Log จากนั้น Python เลือก provider `Microsoft-Windows-Sysmon` และ Event ID `1` จาก XML `System` แล้วเก็บค่า `EventData` เช่น `Image`, `CommandLine` และ `ParentImage` ตามที่อ่านได้ `event_id` ประกอบจาก hash ของ archive และ Record ID จึงใช้โยง labels กลับไปยังไฟล์เดิมได้ ผลลัพธ์ JSONL นำไปประเมินบนระบบอื่นได้

เมื่อ field ขาด ตัวนำเข้าจะเก็บช่องว่างตามหลักฐานและให้ evaluator ตัดสิน `UNKNOWN` ตามเงื่อนไขของกฎ ตัวนำเข้าจำกัดไฟล์ EVTX ที่ 64 MiB, XML ที่อ่านกลับมาที่ 32 MiB, จำนวน record ที่สแกนที่ 5,000 และ JSONL ที่ 10 MiB หากเกินเพดาน ให้กรอง export ให้แคบลงแล้วลองใหม่ คำสั่งนี้อ่าน archive แบบออฟไลน์และปฏิบัติต่อ `CommandLine` เป็นข้อความหลักฐาน ดู [Microsoft wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) และ [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon#event-id-1-process-creation)

## 3. วัด FP/FN ด้วย labels ที่กำหนดไว้ก่อน

```powershell
.\.venv\Scripts\python.exe -m tools.run_evtx_case
```

สคริปต์สร้าง Windows Event XML จำลองจาก [แผนสถานการณ์](../samples/evtx_case/scenarios.json) แล้วส่งเข้า Python normalizer ตัวเดียวกับตัวนำเข้า EVTX จากนั้นประเมินกฎเดิม v1 และ v2 ด้วย labels ชุดเดียวกัน เปิด `output/evtx-case/v1/report.html`, `output/evtx-case/v2/report.html` หรือ `output/evtx-case/summary.json` การรันซ้ำสร้างรายงานชุดนี้ใหม่

| กฎ | TP | TN | FP | FN | UNKNOWN |
| --- | ---: | ---: | ---: | ---: | ---: |
| v1 — ตรวจ substring | 1 | 1 | 2 | 2 | 1 |
| v2 — ตรวจชื่อ executable และ startup argument | 2 | 2 | 1 | 1 | 1 |

- **Record 2** เป็นการจำลองด้วย `-enc` จึงเปลี่ยนจาก FN เป็น TP เมื่อ v2 รองรับรูปย่อ
- **Record 4** พิมพ์คำว่า `-EncodedCommand` ใน command body จึงเปลี่ยนจาก FP เป็น TN เมื่อ v2 ตรวจเฉพาะ startup argument
- **Record 3** เป็นงาน inventory ที่ได้รับอนุญาตและยังเป็น FP ทั้งสองกฎ ข้อมูล `Image` และ `CommandLine` เหมือนกรณีจำลองที่ตั้งใจให้แจ้งเตือน จึงต้องมีบริบทเพิ่มเพื่อแยกเจตนา
- **Record 5** ใช้ `pwsh.exe` จึงเป็น FN ตามเป้าหมายการทดลองที่นับ PowerShell ทั้งสองรุ่น ข้อกำหนดของกฎทั้งคู่รองรับเฉพาะ `powershell.exe`
- **Record 7** ขาด `CommandLine` จึงเป็น UNKNOWN และอยู่นอกตัวหารของ FP/FN

ผลนี้มาจาก 7 สถานการณ์จำลองที่ตั้งใจทดสอบขอบเขตของกฎ ให้ใช้เป็น regression case เมื่อต้องการปรับกฎ และใช้ log อีกชุดที่เก็บและกำกับ labels แยกกันเพื่อวัดผลบนสภาพแวดล้อมของคุณ

ถ้าจะเก็บ log จริงในเครื่องทดลอง ให้เขียนแผนกำกับแต่ละกิจกรรมก่อนรัน แล้วบันทึกเวลาและ Record ID ของ process ที่สร้างขึ้น ตัวอย่างนี้ใช้ payload ที่พิมพ์ข้อความเพียงอย่างเดียวเพื่อทดสอบการเก็บ `-enc` ส่วนกรณีปกติใช้ `-Command` โดยตรง

```powershell
$marker = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'Detlab lab marker'"))
powershell.exe -NoProfile -enc $marker
powershell.exe -NoProfile -Command "Write-Output 'Normal lab check'"
```

หลัง export และนำเข้า ให้โยงบันทึกการทดลองกับ `external_provenance.record_id` แล้วใช้ `event_id` ของ JSONL เป็น key ของ labels กำหนด `expected_positive`, `source` และ `rationale` จากแผนและบันทึกที่ตรวจสอบแล้ว รัน `evaluate` พร้อม `--labels` ดู [รูปแบบ label ตัวอย่าง](../samples/labels.json)

## 4. GitHub Actions ตรวจอะไร

Python jobs ทั้ง Windows และ Ubuntu รันทดสอบ normalizer และเคส FP/FN แบบออฟไลน์ ส่วน Windows มีขั้นตอนดาวน์โหลด EVTX สาธารณะขนาด 69,632 bytes จาก revision ที่ระบุ ตรวจ SHA256 แล้วรัน CLI ตั้งแต่นำเข้าถึงสร้างรายงานจริง ไฟล์ตัวอย่างมี Sysmon Event 1 สองรายการ คือ `cmd.exe` และ `rundll32.exe` คาดว่าประเมินได้ทั้งคู่และไม่ตรงกฎ PowerShell การทดสอบนี้ใช้ตรวจ native import และ Record ID โดยปล่อยผลคุณภาพเป็น N/A เพราะไฟล์ไม่มี labels รายเหตุการณ์ ดู [workflow](../.github/workflows/tests.yml) และ [ต้นทาง EVTX](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/4ceed2f4706daf601c212a8f91c113dd85349a2c/Execution/exec_sysmon_1_lolbin_rundll32_advpack_RegisterOCX.evtx)
