# บทที่ 10 — Registry Run/RunOnce และการเทียบ coverage

รอบนี้เพิ่มกฎที่สามโดยใช้ระบบ pack เดิม ไม่แก้ labels หรือผลของกฎ PowerShell/LSASS เดิม และไม่เขียน Registry ของเครื่องเราเลย โปรแกรมอ่านเฉพาะข้อมูลใน Log

## 1. เริ่มรันและเปิดดู

จากโฟลเดอร์โปรเจกต์:

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate-pack --rules rules/powershell_encoded_v2.yml rules/lsass_access.yml rules/registry_run.yml --events samples/registry/events.jsonl --labels samples/registry/labels.json --output output/registry-demo --overwrite
.\.venv\Scripts\python.exe -m tools.compare_registry_pack
```

คำสั่งแรกสร้างหน้าสรุปสามกฎ คำสั่งที่สองสร้างรายงานก่อน/หลังใต้ output/registry-comparison/synthetic/before และ after พร้อม comparison.json ใช้ข้อมูลเดียวกัน แต่ชุด before ยังไม่มีกฎ Registry จึงไม่มีคะแนนสำหรับ Registry ไม่ใช่ FP/TN เท่ากับศูนย์

เปิด report.html ในโฟลเดอร์ after เลือกกฎ Registry แล้วกรอง FP ค้นหา R05 และขยายหลักฐาน จะเห็นการตั้งค่า RunOnce โดย installer ที่สถานการณ์อนุญาตไว้ กฎตรวจพฤติกรรมได้แต่ไม่รู้บริบทการอนุญาต

## 2. Run และ RunOnce คืออะไร

Windows ใช้ Run/RunOnce สำหรับลงทะเบียนคำสั่งที่เกี่ยวกับการเริ่มโปรแกรมเมื่อผู้ใช้ log on โดย Run ใช้ซ้ำ ส่วน RunOnce ใช้ครั้งเดียวตามเงื่อนไขของ Windows ทั้งสองใช้ได้ในตำแหน่งสำหรับเครื่องหรือผู้ใช้ ข้อกำหนดสิทธิ์และการทำงานต่างกัน จึงห้ามสรุปจากการเขียน value เพียงครั้งเดียวว่าโปรแกรมรันสำเร็จ

อ้างอิง [Microsoft Run/RunOnce](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)

กฎรุ่นนี้ใช้ Sysmon Event ID **13: Value Set** ส่วน Event12 สร้าง/ลบ key และ Event14 เปลี่ยนชื่อยังอยู่นอกขอบเขต อ่านความหมายได้ใน [เอกสาร Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## 3. YAML ระบุเงื่อนไขอย่างไร

rules/registry_run.yml ใช้ logsource category registry_set ซึ่ง detlab/detection.py จับคู่กับ integer EventID 13 แล้วประเมินสองเงื่อนไข:

```yaml
detection:
  selection_path:
    TargetObject|registry_run_value: Run/RunOnce
  selection_action:
    EventType|equals: SetValue
  condition: selection_path and selection_action
```

TargetObject คือ path ของ value ที่ถูกตั้งค่า ส่วน EventType ต้องเป็น string SetValue ตรงตาม source contract ทั้งคู่ต้อง TRUE จึง MATCH การขาดข้อมูลหรือหลักฐานกำกวมทำให้ UNKNOWN แม้อีกเงื่อนไขเป็น FALSE ตามนโยบายเดิม

registry_run_value เป็น local operator ของ Detlab ไม่ใช่ตัวรองรับ Sigma ทั่วไป กฎนี้เป็น profile คงรูป ไม่รับ RunOnceEx หรือ action อื่นมาเปลี่ยนความหมายโดยเงียบ ๆ

## 4. Python ตรวจ path อย่างไร

detlab/registry.py มี `run_value_path` ซึ่งรับ string แล้วคืน tuple `(ผล, เหตุผล)` ผลเป็น True, False หรือ None โดย None แทน UNKNOWN

1. ใช้ `casefold()` เทียบแบบไม่แยกตัวพิมพ์ และ `split("\\")` แยกส่วนของ path โดยไม่แก้ raw evidence
2. จับคู่ hive aliases ที่ประกาศไว้: HKLM/HKEY_LOCAL_MACHINE, HKCU/HKEY_CURRENT_USER, HKU/HKEY_USERS กับ SID-shaped hive และ native \REGISTRY\MACHINE/USER ไม่แปลง root ที่ไม่รู้จักให้เอง
3. รองรับส่วน Wow6432Node ที่ตำแหน่งหลัง Software แบบชัดเจน ไม่ใช้ค้นหาข้อความ Wow6432Node ที่ใดก็ได้
4. เทียบส่วน Software → Microsoft → Windows → CurrentVersion → Run หรือ RunOnce แบบตรงตัว แล้วตรวจส่วนชื่อ value

การเทียบเป็นส่วนช่วยแยก RunOnceEx, RunBackup, RunTime และชื่อ value ที่แค่มีคำว่า Run ออก ไม่ได้ใช้ `"run" in path` ซึ่งจะจับข้อความกว้างเกินเป้าหมาย

ตัวอย่าง `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater` ได้ TRUE แต่ `HKLM\System\...\RunTime\SecureTimeTickCount` ได้ FALSE เพราะเป็นตำแหน่งคนละอย่าง ไม่ใช่ข้อสรุปว่าเหตุการณ์นั้นปลอดภัยจากการโจมตีทุกแบบ

รายละเอียดที่ต้องระวัง: [Microsoft ระบุว่า value name มี backslash ได้](https://learn.microsoft.com/en-us/windows/win32/sysinfo/structure-of-the-registry) ดังนั้น `Run\Settings\App` อาจเป็น subkey หรือ value ชื่อ Settings\App ก็ได้ TargetObject ที่รวมข้อมูลเป็น string เดียวแยกไม่ได้ รุ่นนี้จึงตอบ UNKNOWN แทน TN หรือ TP ที่เดาขึ้นมา เช่นเดียวกับ path ที่เหลือแต่ชื่อ key และไม่มีส่วน value

ไม่แทน `/` ด้วย `\` เพราะ `/` อาจเป็นส่วนหนึ่งของชื่อจริง ไม่ strip ข้อมูลหรือขยาย hive abbreviation ที่ไม่ประกาศ และไม่ decode/execute ข้อความใน Details

## 5. รายงานเพิ่มอะไร

detlab/report.py ใช้ required_fields ตาม profile จึงแสดง source, EventID, TargetObject และ EventType สำหรับกฎนี้ โดยเพิ่ม Image, Details และ path ใน context สำหรับอ่านหลักฐาน Image/Details ไม่ใช่ predicate ที่ใช้ตัดสินการอนุญาต จึงไม่แต่งข้อมูลขึ้นมาเมื่อไม่มี

HTML/JSON แสดงค่าจริง ค่าที่คาด เงื่อนไข ผลและเหตุผลรายข้อ พร้อม Original input events กับ Routed events แยกกัน กลไกส่งออกและหน้าสรุปใช้ของเดิม ไม่ต้องสร้าง UI หรือการให้คะแนนอีกชุด

## 6. ผลกับชุดจำลอง

18 เหตุการณ์ มี Registry Event13 ที่ยืนยัน source ได้ 13 รายการ และอีก 1 ที่ EventID เป็น string จึงยัง unresolved กฎ Registry ให้คะแนนได้ 8 รายการ:

| ผล | จำนวน |
|---|---:|
| TP | 3 |
| TN | 2 |
| FP | 3 |
| FN | 0 |

R04 เป็น updater ที่ได้รับอนุญาต, R05 เป็น installer ใช้ RunOnce เพื่อจบ setup, R14 เป็นโปรแกรม 32-bit ที่ลงทะเบียน startup อย่างถูกต้อง ทั้งสามเป็น FP ตาม **นโยบายการสืบสวน** แม้พฤติกรรมเขียน Run value จะเกิดจริง หากเป้าหมายเป็นเพียงตรวจพฤติกรรม ก็ต้องประกาศเป้าหมายและ labels ให้ต่างออกไป ห้ามเปลี่ยน labels เพียงเพื่อให้คะแนนดูดี

อีก 6 รายการไม่ถูกให้คะแนน: R07 path กำกวม, R09/R11 ข้อมูลขาด, R10 hive ไม่รองรับ, R12 ขาดส่วน value และ R18 source type ผิด สถานการณ์จริงที่เรารู้จาก fixture ไม่ถูกนำมาเติมหลักฐานที่หายไป

ภาพรวม pack: covered 2 → 15 แต่ evaluated 2 → 10 จึงต้องแยก “มีกฎตรงชนิดข้อมูล” ออกจาก “หลักฐานพอให้ตัดสิน” ผลของสองกฎเดิมไม่เปลี่ยน ไม่คำนวณ confusion matrix รวมทุกกฎ

## 7. เทียบข้อมูลภายนอกอย่างยุติธรรม

tools/compare_registry_pack.py อ่านทั้ง pack แล้วตรวจว่า hash ของ Log ตรงกัน hash ของกฎที่ใช้ร่วมกันตรงกัน และผล/คะแนนของกฎเดิมเหมือนเดิม ก่อนเผยแพร่รายงาน หากไฟล์เปลี่ยนระหว่างรันจะหยุด แม้ผลในชุดข้อมูลเล็กจะยังบังเอิญเท่ากัน

labels ของ before เป็น subset ของคำตอบอ้างอิงที่ผู้ใช้ให้สำหรับสองกฎเดิม ไม่ได้สร้างจากผล matched/classification ของกฎ การเปรียบเทียบจึงไม่เอาคำทำนายไปทำเป็นคำตอบ

| ชุดข้อมูล | ทั้งหมด | Covered/evaluated เดิม → ใหม่ | Registry matches ใหม่ |
|---|---:|---:|---:|
| OTRF/Splunk เดิม | 3,362 | 1,475 → 1,604 | 0 |
| OTRF Registry Run แยกต่างหาก | 657 | 30 → 43 | 1 |

ชุดเดิมเพิ่ม 129 เหตุการณ์ เป็น Event13 ทั้งหมดในชุดนี้ coverage จาก 43.87% → 47.71% เพิ่ม 3.84 percentage points อีก 1,758 รายการยังไม่มีกฎที่ใช้ได้ Event12 จำนวน 433 รายการยังไม่ถูกนับเป็นตรวจ Registry value ได้

ชุดเพิ่มเติมเป็น machine-generated attack-emulation lab ไม่ใช่เหตุโจมตีองค์กรที่ยืนยันแล้ว มี match ที่ normalized ID otrf-registry-run:289 ซึ่งเป็น HKLM\...\Run\Updater ทั้งสองชุดไม่มี per-event labels คะแนนคุณภาพจึงเป็น N/A และไม่เรียก match นั้นว่า TP หรือ FP ตามชื่อชุดข้อมูล

แหล่งข้อมูล MIT ของ [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets) ถูกตรึง commit, URL, byte count และ SHA-256 ไว้ใน tools/public_log_sources.json เก็บ raw zip และ provenance ของ member ไว้แยกจากไฟล์ normalized ไม่มีการรันคำสั่งใน Log

หลังดาวน์โหลด catalog ตาม docs/PUBLIC_LOG_EVALUATION.md และรัน original benchmark แล้ว:

```powershell
.\.venv\Scripts\python.exe -m tools.compare_registry_pack --public
node tests/registry_browser.cjs --public
```

ดู output/registry-comparison/original-public/before และ after สำหรับชุดเดิม; registry-lab สำหรับชุดใหม่; comparison.json รวม hash, ตัวหาร, coverage delta และรายละเอียด match โดย false_positive_event_ids ของข้อมูลไม่มี label เป็น null ไม่ใช่ลิสต์ว่างที่ชวนให้เข้าใจว่าไม่มี FP

## 8. แบบฝึกหัด

ลองเปลี่ยน R01 จาก Run เป็น RunOnceEx แล้วทำนายผลรายเงื่อนไข; ลบ EventType ของ R08 แล้วอธิบายว่าทำไม FALSE + UNKNOWN ยังไม่ใช่ TN; ลอง R07 แล้วดูเหตุผลของความกำกวม; และอธิบายว่าการเพิ่ม whitelist ให้ทุก installer อาจซ่อนเหตุการณ์อะไรได้บ้าง โดยไม่ต้องแก้ Registry จริงของเครื่อง
