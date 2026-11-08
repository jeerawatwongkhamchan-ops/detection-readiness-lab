# บทที่ 21: ตรวจไฟล์สคริปต์ที่ถูกสร้างหรือเขียนทับด้วย Sysmon11

## 1. เลือกกฎจาก563เหตุการณ์ที่เหลือ

Sysmon11มี25รายการพร้อม TargetFilename และ Image จึงเพิ่มพฤติกรรมที่ตรวจได้จากเหตุการณ์เดียวก่อน
4658/223เป็นhandle close, PowerShell800/126ไม่มีpayload และ4690/112ต้องเชื่อมบริบทเพิ่มเติม กลุ่มใหญ่เหล่านี้จึงยังไม่ใช่ทางลัดไปสู่การตรวจภัยที่แม่นยำ
Event11บอกการสร้างหรือเขียนทับไฟล์ ไม่ได้พิสูจน์ว่าไฟล์ถูกรัน ตาม[เอกสาร Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## 2. กฎและผลรายเงื่อนไข

[script_file_create.yml](../rules/script_file_create.yml) ใช้ source=Microsoft-Windows-Sysmon และ EventID=11 แบบจำนวนเต็ม

```yaml
detection:
  selection_path:
    TargetFilename|candidate_script_location: UserTemp
  selection_extension:
    TargetFilename|script_extension: PowerShell/WSH/HTA/Batch
  condition: selection_path and selection_extension
```

เงื่อนไขแรกตรวจส่วนประกอบ path: Users/ชื่อผู้ใช้/AppData, Downloads, Desktop หรือ Windows/Temp หรือ Temp ที่รากdrive รวมโฟลเดอร์ย่อย ต้องมีชื่อไฟล์ต่อท้าย
เงื่อนไขสองตรวจนามสกุลสุดท้ายในรายการ .ps1 .psm1 .vbs .vbe .js .jse .hta .bat .cmd
เป็นoperatorเฉพาะDetlab ไม่ใช่Sigmaเต็มรูปแบบ และตั้งระดับlowสำหรับสืบสวนต่อ

| TargetFilename | path | extension | สรุป |
|---|---|---|---|
| C:/Users/lab/AppData/Local/Temp/task.ps1 | TRUE | TRUE | match |
| C:/Temp/task.ps1.txt | TRUE | FALSE | ไม่match |
| C:/Windows/Tempest/task.ps1 | FALSE | TRUE | ไม่match |
| C:/Temp/task.py | TRUE | FALSE | ไม่match: scopeยังไม่รวมPython |
| task.ps1 | UNKNOWN | TRUE | ข้อมูลไม่พอเรื่องตำแหน่ง |
| C:/Temp/../task.ps1 | UNKNOWN | UNKNOWN | pathกำกวม ไม่เดาหรือresolve |
| ไม่มีTargetFilename | UNKNOWN | UNKNOWN | ขาดข้อมูล ไม่นับเป็นTN |

ชื่อไฟล์สคริปต์และตำแหน่งที่ดูเขียนได้ไม่ยืนยันเนื้อหา, ACLจริง หรือการไม่ได้รับอนุญาต

## 3. Pythonทีละส่วน

[file_create.py](../detlab/file_create.py) มีฟังก์ชันสองตัว คืน `(ผล, เหตุผล)` ซึ่งผลเป็น True, False หรือ None สำหรับUNKNOWN

1. `windows_path_parts()` ที่แยกจากตัวตรวจDNSเดิมใน [dns_queries.py](../detlab/dns_queries.py) ตรวจข้อความpathก่อน ไม่เปิดไฟล์และไม่เปลี่ยนเครื่องหมายบนระบบจริง กฎDNS/WFPยังใช้ผลและข้อความเดิม
2. `re.match(r'^[A-Za-z]:[\\/]', value)` บังคับdrive-rooted pathในเงื่อนไขตำแหน่ง เช่น C:/ หรือ D:\\ ไม่เดาUNC/device pathหรือขยาย %TEMP%
3. list comprehension `[part.lower() for part in parts]` ทำรายการส่วนประกอบเป็นตัวเล็ก แล้วเทียบแต่ละตำแหน่งตรงๆ จึงไม่หลง Tempest/NotAppData ส่วนชื่อผู้ใช้ภาษาไทยยังรองรับ
4. `rfind('.')` หาเครื่องหมายจุดสุดท้าย แล้ว `suffix.isascii()` กับ membership ใน `EXTENSIONS` ตรวจเฉพาะนามสกุลที่ตกลงไว้ ทำให้ task.ps1.txt ไม่match และอักษรเลียนแบบUnicodeไม่กลายเป็นนามสกุลจริง
5. pathที่มีADS, dot/empty component, DOS device, control หรือtrailing dot/spaceให้UNKNOWN เพื่อเก็บข้อจำกัดไว้ในรายงาน

[detection.py](../detlab/detection.py) เพิ่มsource contract, selectorสองตัว และoperatorใหม่ ใช้AND/UNKNOWN policyเดิม ทั้งสองpredicateอ่านTargetFilenameเดียวกันจึงเก็บหลักฐานสองแถว แต่required/missing/invalid fieldsไม่ซ้ำ
[report.py](../detlab/report.py) เพิ่ม Image, TargetFilename, ProcessGuid, CreationUtcTime ตามที่ได้รับ โดยImageไม่บังคับ และCreationUtcTimeไม่ใช่ประวัติเวลาที่ตรวจยืนยันแล้ว

## 4. TP/TN/FP/FN และตัวอย่างที่ข้อมูลไม่ครบ

[ชุดจำลอง32รายการ](../samples/script_file/README.md) ส่งเข้ากฎใหม่17รายการ:16sourceตรง+1sourceไม่ชัด ประเมินได้11 ให้ **TP3/TN4/FP3/FN1** อีก6UNKNOWNไม่เข้าmatrix
FP F04เป็นpolicy testที่scenarioอนุมัติไว้, F05เป็นupdater, F06เป็นdeveloper ไม่ใช้ชื่อไฟล์เป็นหลักฐานอนุมัติโดยอัตโนมัติ
FN F11เป็นPython stagingที่scenarioต้องการตรวจ แต่ .py ยังอยู่นอกscope เป็นscope-limit FN ไม่ใช่หลักฐานการรันPython
precision50%/recall75%เป็นของfixtureที่จงใจใส่กรณีท้าทาย ไม่ใช่ความแม่นในองค์กรจริง

```powershell
.\.venv\Scripts\python.exe -m tools.compare_file_pack
.\.venv\Scripts\python.exe -m unittest tests.test_script_file tests.test_file_pack -v
```

เปิด output/script-file-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFP แล้วเปิดF04 ดูlabelอนุมัติและผลสองเงื่อนไข
F03แสดงกรณีที่ไม่มีImageแต่ยังตัดสินจากTargetFilenameได้ F12–F16แสดงข้อมูลไม่พอและpathกำกวม

## 5. เปรียบเทียบpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_file_pack --public
node tests/file_browser.cjs --public
```

ใช้ข้อมูลที่เตรียมไว้จากpublic attack-emulation lab พร้อมตรวจhash ไม่ใช่logเหตุการณ์โจมตีจริงขององค์กร
[comparator](../tools/compare_file_pack.py) ตรวจว่าinputและกฎ/ผล/labelsของ13profileเดิมเหมือนเดิม

| ตัวชี้วัด | ก่อน13กฎ | หลัง14กฎ |
|---|---:|---:|
| sourceที่มีกฎรองรับ | 2,799 (83.25%) | 2,824 (84.00%) |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,796 (83.16%) | 2,821 (83.91%) |
| ยังไม่มีกฎรองรับ | 563 | 538 |
| sourceรองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,928 | 2,953 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 159 | 162 |

Event11ใหม่ประเมินได้25/25:match3,ไม่match22 เพิ่มsource/evaluated coverage25/3362=0.74จุดเปอร์เซ็นต์ (ค่าปัดเศษแต่ละปลายจึงต่างกัน0.75)
3matchมีชื่อ__PSScriptPolicyTest_... สอดคล้องกับรูปแบบไฟล์ตรวจนโยบายที่[เอกสารPowerShell](https://learn.microsoft.com/en-us/powershell/scripting/security/app-control/application-control)อธิบาย จึงเป็นจุดเสี่ยงงานปกติที่ควรตรวจต่อ
ไม่มีlabelอิสระยืนยันเหตุการณ์เหล่านี้ จึงยังนับTP/FPไม่ได้ และ22ไม่matchก็ไม่ใช่TNอัตโนมัติ public precision/recall/FPRยังN/A ไม่มีการwhitelistชื่อpolicy test

## 6. อ่านรายงานและใช้กับข้อมูลของตัวเอง

เปิด output/script-file-comparison/original-public/after/report.html เพื่อดู14กฎ เลือกกฎใหม่เพื่อดู25รายการ กรองMatchedจะเห็น3รายการและเปิดผลแต่ละpredicateได้
JSONคู่กันที่report.jsonเก็บraw event, hashinput, scope, actual/expected, TRUE/FALSE/UNKNOWN, labelและคำแนะนำ เหมาะให้โปรแกรมอื่นนำไปใช้

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/script_file_create.yml --events samples/script_file/events.jsonl --output output/my-script-file --overwrite
```

คำสั่งนี้อ่านJSONLและสร้างHTML/JSON ใช้logของตัวเองได้หลังnormalizeฟิลด์ให้ตรงcontract รักษาหลักฐานต้นฉบับและไม่เดาprovider/ชนิดEventID
ก่อนยกเว้นงานปกติให้ตรวจcreator identity, hash/เนื้อหา, approvalและผลต่อpositive fixtures ห้ามเชื่อชื่อไฟล์อย่างเดียว
ดู[ชนิดlogที่ยังไม่รองรับ538รายการ](../docs/UNSUPPORTED_LOG_TYPES.md) เพื่อวางงานถัดไป
