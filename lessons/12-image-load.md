# บทที่ 12: เพิ่มกฎ DLL load และอ่าน coverage อย่างถูกต้อง

## 1. เลือกจากชนิด Log ที่มีอยู่

ก่อนเพิ่มกฎนี้ ชุด public lab เดิม 3,362 เหตุการณ์ ประเมินได้ 1,605 รายการ และยังไม่มีกฎรองรับ 1,757 รายการ
Sysmon12 มี 433 รายการ ส่วน Sysmon7 มี 332 รายการ เราเลือก Sysmon7 เพื่อเพิ่มงานสืบสวนการโหลด DLL ซึ่งเป็นพฤติกรรมอีกกลุ่มหนึ่งจาก Registry ที่มีอยู่แล้ว
การเลือกกฎจึงพิจารณาทั้งจำนวนข้อมูลและประโยชน์ในการสืบสวน ไม่ใช้จำนวนอย่างเดียว

## 2. กฎตรวจอะไร

อ่าน [กฎ](../rules/unsigned_dll_user_temp.yml) โดยแยกการตรวจแหล่งข้อมูลออกจากเงื่อนไข:

1. ต้องเป็น `Microsoft-Windows-Sysmon` และ EventID **จำนวนเต็ม 7** ก่อน
2. `ImageLoaded|candidate_dll_location: UserTemp` ต้องเป็นไฟล์ `.dll` ในตำแหน่งที่กำหนด
3. `Signed|boolean_equals: false` ต้องมีค่า false ที่บันทึกไว้อย่างชัดเจน
4. สองเงื่อนไขต้องเป็น TRUE ทั้งคู่จึงแจ้งเตือน

ตำแหน่งเป้าหมายคือ `C:\Users\ชื่อผู้ใช้\AppData`, `Downloads`, `Desktop`, `C:\Windows\Temp` และ `C:\Temp` รวมโฟลเดอร์ย่อย และรองรับอักษรไดรฟ์อื่นด้วย
แยก path เป็นส่วนด้วย backslash เพื่อไม่ให้ `Tempest` ตรงกับ `Temp` หรือ `.dll.bak` ตรงกับ `.dll`
นี่เป็น operator เฉพาะของ Detlab ไม่ใช่การรองรับ Sigma ทั้งหมด

## 3. Python แต่ละส่วนทำหน้าที่อะไร

ใน [image_load.py](../detlab/image_load.py):

- `recorded_boolean(value)` ใช้ `type(value) is bool` รับ boolean จริง และรับ string `true`/`false` โดยไม่สนตัวพิมพ์ ค่า `0`, `1`, `error`, `-` หรือไม่มีข้อมูล จะเกิด `ValueError` เพื่อส่งต่อเป็น UNKNOWN
- `candidate_dll_location(value)` คืน tuple `(ผล, เหตุผล)` โดยผลอาจเป็น `True`, `False` หรือ `None` ตัวสุดท้ายแทน UNKNOWN
- `casefold()` ทำให้เปรียบเทียบชื่อโดยไม่สนตัวพิมพ์ และ `split()` แยกส่วนของ path
- ตรวจ drive-rooted path ก่อนเทียบชื่อโฟลเดอร์; relative/device/environment paths, dot components, ADS และอักขระที่ไม่รองรับจะเป็น UNKNOWN
- UNC ที่อ่านโครงสร้างได้อยู่ภายนอกขอบเขต local path นี้ จึง FALSE โดยไม่ตัดสินว่าปลอดภัย

ใน [detection.py](../detlab/detection.py) เพิ่ม source contract `image_load → 7`, ตรวจรูปแบบกฎตายตัว แล้วเรียกสองฟังก์ชันข้างต้นจาก `_check()`
ใช้ engine เดิมเก็บค่าต้นฉบับ ผลแต่ละเงื่อนไข และเหตุผล จึงเปิดดูได้ทั้ง HTML และ JSON
ใน [report.py](../detlab/report.py) เพิ่ม Image, ImageLoaded, Signed, Signature, SignatureStatus และ Hashes เป็นบริบทสืบสวนเมื่อมีข้อมูล

ตัวอย่าง `Signed: "false"` กับ `ImageLoaded: "C:\Temp\example.dll"` ให้ TRUE ทั้งสองเงื่อนไขและ match
ถ้า Signed เป็น `error` จะเป็น UNKNOWN แม้ path ตรง; ห้ามตีความว่าข้อมูลลายเซ็นที่อ่านไม่ได้เท่ากับ unsigned
ถ้า Signed เป็น `false` แต่ path อยู่ System32 จะไม่ match กฎนี้ และไม่ได้หมายความว่าไฟล์นั้นปลอดภัย

กฎอ่านเฉพาะ telemetry: ไม่โหลด DLL ไม่ตรวจ ACL จริง ไม่ตรวจลายเซ็นเชิงเข้ารหัส และไม่ยืนยันว่าเกิด DLL side-loading

## 4. ทดสอบพร้อมคำตอบอ้างอิง

[ตัวอย่าง 22 รายการ](../samples/image_load/README.md) มีทั้งข้อมูลครบ ข้อมูลไม่ครบ แหล่งข้อมูลผิด และ positive controls ของสี่กฎเดิม
กฎ DLL ประเมิน/ให้คะแนนได้ 10 รายการ: **TP=3, TN=4, FP=3, FN=0** อีก 6 รายการที่ส่งเข้ากฎนี้ยังไม่ครบหรือ source ไม่ชัดเจน จึงไม่เข้า matrix
FP คือ developer build, updater และ installer ที่ scenario ระบุว่าได้รับอนุญาต แม้จะตรงพฤติกรรมที่กฎค้นหา
อย่าเอา FN=0 ของตัวอย่างเล็กนี้ไปอ้างว่าจับการโจมตีได้ทั้งหมด

```powershell
.\.venv\Scripts\python.exe -m tools.compare_image_pack
.\.venv\Scripts\python.exe -m unittest tests.test_image_load tests.test_image_pack -v
```

เปิด `output/image-comparison/synthetic/after/report.html` แล้วเลือกกฎ DLL; กรอง FP และเปิด D04 เพื่ออ่านหลักฐานและเหตุผลอนุมัติของ developer
ตัวเลข 22 ในหน้ารวมกับ 16 ในหน้ากฎต่างกัน เพราะหน้ากฎมีเฉพาะรายการที่เกี่ยวข้อง/อาจเกี่ยวข้อง รวม source ที่ยังไม่ชัดเจน

## 5. เทียบ public lab เดิมแบบควบคุม

```powershell
.\.venv\Scripts\python.exe -m tools.compare_image_pack --public
node tests/image_browser.cjs --public
```

คำสั่ง public ใช้แหล่งข้อมูลเดิมที่เตรียมไว้ตาม catalog พร้อมตรวจ hash; ไม่ได้ดาวน์โหลดหรือเปลี่ยนเครื่องผู้ใช้
[compare_image_pack.py](../tools/compare_image_pack.py) เรียก comparator เดิม ซึ่งยืนยันว่า input และผลของสี่กฎเดิมเหมือนกันก่อนสรุปความต่าง

| ตัวชี้วัดบน 3,362 เหตุการณ์เดิม | ก่อน 4 กฎ | หลัง 5 กฎ |
|---|---:|---:|
| มี source ที่กฎรองรับและข้อมูลครบให้ประเมิน | 1,605 | 1,937 |
| สัดส่วนประเมินได้ต่อทั้งหมด | 47.74% | 57.61% |
| ยังไม่มีกฎรองรับ | 1,757 | 1,425 |
| เหตุการณ์ที่ match กฎใดกฎหนึ่ง | 3 | 3 |

เพิ่ม **332 รายการ หรือ 9.88 จุดเปอร์เซ็นต์** จากการคำนวณก่อนปัดเศษ ไม่ใช่เพิ่ม 332 alerts
ทั้ง 332 รายการมี path และ Signed ที่อ่านได้ แต่ไม่พบ DLL ในตำแหน่งเป้าหมาย จึงไม่แจ้งเตือนเพิ่ม
16 รายการบันทึก Signed=false แต่อยู่นอกตำแหน่งเป้าหมาย เราไม่มีหลักฐานพอจะเรียกว่า benign หรือ FP
ข้อมูลนี้เป็น telemetry จาก public attack-emulation lab ไม่ใช่หลักฐาน incident จริงขององค์กร และไม่มีคำตอบรายเหตุการณ์อิสระ จึงให้ TP/TN/FP/FN และอัตราคุณภาพเป็น N/A

รายงานอยู่ `output/image-comparison/original-public/before/report.html` และ `after/report.html` พร้อม JSON; comparison.json มี inventory ก่อน/หลังด้วย
ดู [ชนิด Log ที่ยังไม่มีกฎรองรับทั้งหมด](../docs/UNSUPPORTED_LOG_TYPES.md): 34 กลุ่ม รวม 1,425 รายการ หลังรอบนี้

## 6. ข้อจำกัดและแนวทางปรับต่อ

กฎนี้พลาด DLL ที่ signed, อยู่ที่อื่น, telemetry ไม่ครบ หรือมีรูปแบบ path ที่ยังไม่รองรับได้
หากจะลด FP ต้องอาศัยหลักฐานประกอบ เช่น hash, signer, parent process, deployment record และการอนุมัติ; ไม่ควรยกเว้น Temp/AppData ทั้งโฟลเดอร์
หากจะวัดประสิทธิผลจริง ให้เพิ่ม positive/negative ที่บันทึกจาก lab แยกชุดและมีผู้ตรวจ label โดยอิสระ โดยเก็บชุดทดสอบไว้ต่างหากจากชุดที่ใช้ปรับกฎ

อ้างอิง: [Microsoft Sysmon Event7](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [การอ่านและปรับ Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/read-tune-sysmon-events), [กฎชื่อไฟล์ Windows](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)
