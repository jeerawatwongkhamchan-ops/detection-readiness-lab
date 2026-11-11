# บทที่ 47 — จาก Sysmon Event 10 ถึงรายงาน LSASS

## 1. แปลงไฟล์ EVTX

ใน Windows Event Viewer เปิด `Microsoft-Windows-Sysmon/Operational` บนเครื่องทดลองที่ได้รับอนุญาต กรอง Event ID `10` ในช่วงเวลาที่ต้องการ แล้วบันทึกด้วย **Save Filtered Log File As…** เก็บไฟล์ไว้ที่ `output/sysmon-access.evtx` หลังติดตั้งโปรเจกต์ตาม [README](../README.md) ให้รันจากโฟลเดอร์โปรเจกต์

```powershell
.\.venv\Scripts\python.exe -m detlab import-evtx --event-id 10 --input output/sysmon-access.evtx --output output/sysmon-access.jsonl
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/lsass_access.yml --events output/sysmon-access.jsonl --output output/lsass-report
```

ตัวนำเข้าเลือก provider `Microsoft-Windows-Sysmon` และ Event ID `10` เก็บ `SourceImage`, `TargetImage`, `GrantedAccess` และ field อื่นที่มี เช่น `CallTrace` ตามที่อ่านได้ ตัวนับ `missing_fields` แสดงจำนวนรายการที่ `TargetImage` หรือ `GrantedAccess` ขาดหรือว่าง ใช้ `external_provenance.record_id` และ SHA256 เพื่อย้อนตรวจในไฟล์ต้นฉบับ เลือกชื่อ JSONL ใหม่เมื่อจะนำเข้าอีกครั้ง ค่าเริ่มต้นของ `--event-id` คือ `1` และใช้เพดานเดียวกับ [ตัวนำเข้า PowerShell](EVTX_POWERSHELL.md)

## 2. อ่านผลกฎและไฟล์จริง

เปิด `output/lsass-report/report.html` กฎต้องผ่านสองเงื่อนไข คือชื่อไฟล์ปลายทางตรงกับ `lsass.exe` และ `GrantedAccess` มีบิต `PROCESS_VM_READ` (`0x0010`) Event 10 แสดงการเปิด process และสิทธิ์ที่ได้รับ การจะสรุปว่ามีการอ่านหน่วยความจำหรือขโมย credentials ต้องตรวจหลักฐานเพิ่มเติม [Sysmon ProcessAccess](https://learn.microsoft.com/sysinternals/downloads/sysmon#event-id-10-processaccess) · [Process Access Rights](https://learn.microsoft.com/windows/win32/procthread/process-security-and-access-rights)

ไฟล์ EVTX สาธารณะจากแล็บที่ใช้ทดสอบมี 1 รายการ Record `4807` แสดง `mimikatz.exe` เปิด `lsass.exe` ด้วย `GrantedAccess = 0x1010` ดังนั้นทั้งชื่อปลายทางและบิตอ่านผ่าน กฎจึง match 1 รายการ ผล TP/TN/FP/FN เป็น N/A เพราะไม่ได้ใส่ labels รายเหตุการณ์ให้ไฟล์สาธารณะ [ต้นทาง EVTX ที่ pin ไว้](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/4ceed2f4706daf601c212a8f91c113dd85349a2c/Credential%20Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx)

## 3. วัด FP/FN ด้วยเคสจำลอง

```powershell
.\.venv\Scripts\python.exe -m tools.run_lsass_evtx_case
```

สคริปต์อ่าน [XML จำลอง](../samples/lsass_evtx_case/source.xml) ผ่าน normalizer ตัวเดียวกับไฟล์ EVTX และนำ [labels ที่กำหนดก่อนรัน](../samples/lsass_evtx_case/labels.json) มาให้กฎ เปิด `output/evtx-lsass-case/report.html` หรือ `report.json` การรันซ้ำสร้างรายงานชุดนี้ใหม่

| ผล | จำนวน | เหตุผล |
| --- | ---: | --- |
| TP | 1 | เคสจำลองเปิด LSASS โดยไม่ได้รับอนุญาตและมีสิทธิ์อ่าน |
| TN | 2 | การ query ที่ได้รับอนุญาตและการอ่าน process ชื่อ `notlsass.exe` |
| FP | 1 | scanner ที่ได้รับอนุญาตมีสิทธิ์อ่าน LSASS |
| FN | 1 | เคสจำลองสำรวจ LSASS โดยไม่ได้รับอนุญาต มีเพียงสิทธิ์ query จึงไม่เข้าเงื่อนไขสิทธิ์อ่าน |
| UNKNOWN | 1 | ขาด `GrantedAccess` จึงประเมินไม่ได้และไม่คิดในตัวหาร |

ขอบเขตของเคสจำลองครอบคลุมทั้งการสำรวจและการเปิด LSASS ที่มีสิทธิ์อ่าน ส่วนกฎที่ใช้ตรวจเฉพาะสิทธิ์อ่าน FP และ FN ในตารางจึงบอกข้อจำกัดเมื่อใช้กฎกับเป้าหมายนี้ ชุดทดสอบมี 6 เหตุการณ์ จึงใช้ตรวจพฤติกรรมซ้ำได้เมื่อแก้โค้ด

## 4. CI ตรวจอะไร

Python jobs บน Windows และ Ubuntu ตรวจผลของเคสจำลอง ส่วน Windows ดาวน์โหลด EVTX สาธารณะจาก revision ที่กำหนด ตรวจขนาดและ SHA256 แล้วรันทั้งคำสั่งนำเข้าและกฎ LSASS พร้อมยืนยัน Event ID, Record ID, access mask และผล match เดิม ดู [GitHub Actions workflow](../.github/workflows/tests.yml)
