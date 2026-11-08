# บทที่ 24: ขยายpackเป็น32กฎ และตรวจRawAccessRead

## 1. ขยายเพดานโดยรักษาพฤติกรรมเดิม

[pack.py](../detlab/pack.py) เปลี่ยนค่ากลางจาก16เป็น32:

```python
MAX_RULES = 32

if not 1 <= len(rule_paths) <= MAX_RULES:
    raise ValueError(f"A pack requires 1 to {MAX_RULES} rule files")
```

`len()`นับไฟล์กฎ แล้วตรวจว่าอยู่ในช่วง1ถึง32ก่อนอ่านไฟล์ ยังต้องมีrule IDไม่ซ้ำ และlabelแยกตามrule IDเหมือนเดิม
การขยายcapไม่เพิ่มความสามารถตรวจภัยเอง จึงแยกทดสอบจากการเพิ่มกฎพฤติกรรมใหม่

[test_pack_capacity.py](../tests/test_pack_capacity.py) สร้างสำเนากฎที่มีIDต่างกันเพื่อทดสอบกลไก ไม่ได้อ้างว่า32สำเนาคือ32พฤติกรรม:

- รับ17และ32กฎ โดยเหตุการณ์เดียวตรงทุกกฎยังนับunique coverage/evaluated/matchedเพียง1 แต่event-rule pairsเป็น17หรือ32
- labelของกฎสุดท้ายไม่รั่วไปกฎอื่น
- ปฏิเสธ0และ33กฎก่อนอ่านไฟล์ และยังปฏิเสธIDซ้ำภายใน32กฎ
- CLIรับ32กฎ ปฏิเสธ33ด้วยexit2พร้อมข้อความอ่านได้ ไม่มีtraceback
- ส่งออกchild reportsครบ32คู่ และbrowserเปิดกฎแรก/สุดท้ายได้

input limitต่อไฟล์10MiB/5000sourceevents/depth64เดิมไม่เปลี่ยน รายงานอาจใหญ่ขึ้นเมื่อมีหลายกฎ ไม่ใช่คำรับรองproduction-scale performance
เปรียบเทียบผลactual16-rule packหลังขยายcapกับรายงานv0.16เดิมแล้ว summary/events/per-rule outcomesยังเหมือนเดิม

## 2. เลือกกฎจาก517เหตุการณ์

Sysmon9มี9รายการพร้อมImage/Device มากกว่า4673/7และPipeConnect/5 จึงเลือกการอ่านดิสก์แบบraw
กลุ่มใหญ่4658/223,800/126,4690/112ยังต้องเชื่อมobject/process contextหรือขาดpayload ไม่เดาidentityเพียงเพื่อเพิ่มcoverage
[Sysmon Event9](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)บันทึกการอ่านdriveแบบraw แต่ไม่ได้บอกว่าอ่านได้ไฟล์หรือcredentialsอะไร และไม่ได้ตัดสินความชอบด้วยการอนุมัติ

## 3. กฎสองเงื่อนไข

[raw_disk_executable.yml](../rules/raw_disk_executable.yml) รับcanonical source=Microsoft-Windows-Sysmon และEventID=9แบบจำนวนเต็ม

```yaml
detection:
  selection_image:
    Image|recorded_executable: EXE
  selection_device:
    Device|raw_disk_device: NativeDisk
  condition: selection_image and selection_device
```

เงื่อนไขแรกตรวจว่าชื่อไฟล์Imageที่รองรับลงท้าย`.exe`จริง ไม่ใช่เพียงมีข้อความexeอยู่ข้างใน
เงื่อนไขสองตรวจDeviceเป็นnative disk rootตรงรูปแบบ`\Device\HarddiskVolumeN`หรือ`\Device\HarddiskN\DRN` โดยNเป็นตัวเลขASCIIหนึ่งหลักขึ้นไป
เป็นfixed Detlab profileระดับlowสำหรับสืบสวนต่อ ไม่ใช่Sigma engineทั่วไป

| Image / Device | ผล |
|---|---|
| reader.exe / \Device\HarddiskVolume1 | TRUE + TRUE → match |
| System.exe / \Device\Harddisk0\DR0 | match: ชื่อSystem.exeยังเป็นEXE |
| System / \Device\HarddiskVolume1 | ไม่match: pseudoimageไม่มีนามสกุลEXE |
| reader.exe.bak / native diskที่รองรับ | ไม่match: นามสกุลสุดท้ายไม่ใช่EXE |
| reader.exe / \Device\CdRom0 | ไม่match: optical rootอยู่นอกdisk subset |
| reader.exe / \\.\PhysicalDrive0 | UNKNOWN: aliasนี้ยังไม่รองรับ |
| System / ไม่มีDevice | FALSE + UNKNOWN → UNKNOWN |

Systemที่อยู่นอกscopeไม่ใช่ข้อสรุปว่างานนั้นปลอดภัย การอ่านrawผ่านdriver/System-contextอาจต้องมีกฎหรือหลักฐานอีกแบบ

## 4. Pythonทีละส่วน

[raw_access.py](../detlab/raw_access.py) เพิ่มสองฟังก์ชัน คืน`(ผล, เหตุผล)`:

1. `recorded_executable()` ใช้`windows_path_parts()`เดิมตรวจlexical path โดยไม่เปิดไฟล์ ไม่resolve drive และไม่เปลี่ยนผลDNS/WFPเดิม
2. `parts[-1][-4:]` เลือก4ตัวอักษรสุดท้ายของชื่อไฟล์ แล้วเทียบASCII`.exe`แบบไม่สนตัวพิมพ์เล็กใหญ่ จึงไม่หลง`.exe.bak`หรืออักษรUnicodeเลียนแบบ แต่ชื่อไฟล์ภาษาไทยที่ลงท้าย`.exe`ยังรองรับ
3. `raw_disk_device()` ใช้regex`fullmatch()`ตรวจข้อความทั้งค่า ไม่ใช้substring จึงไม่หลงHarddiskVolume1extraหรือfile pathที่ต่อท้ายroot
4. รองรับเฉพาะnativeรูปแบบที่ประกาศไว้ ค่ากำกวม/namespaceอื่นคืนNoneเป็นUNKNOWN ไม่ขยายaliasหรือเดาdrive
5. indexเช่นVolume1เป็นเพียงsyntaxที่พบในlog ไม่ยืนยันว่าเป็นdriveCหรือdeviceจริงในเครื่องที่รันโปรแกรม

[detection.py](../detlab/detection.py) เพิ่มsource/selectors/operators Required fieldsคือsource,EventID,Image,Device และใช้AND/UNKNOWN policyเดิม
[report.py](../detlab/report.py) เก็บImage, Device, ProcessGuidและcontextเดิมตามต้นฉบับ ถ้าProcessIdไม่มีข้อมูลจะไม่ใช้ExecutionProcessIDของproviderแทน
ไม่เปิดdisk, เรียกEXEหรือทำOS operationจากlog และไม่อนุมานrecovered content/credential theftจากeventเดียว

## 5. ชุดจำลองและFP/FN

[35ตัวอย่าง](../samples/raw_access/README.md) ส่งเข้ากฎใหม่17รายการ:16sourceตรง+1sourceUNKNOWN ประเมินและให้คะแนน11 ได้ **TP3/TN4/FP3/FN1** อีก6UNKNOWNไม่เข้าmatrix

- R01–R03: scenarioระบุraw readจากEXEที่ไม่ได้รับอนุญาต รวมSystem.exeและProcessIdที่ไม่มีข้อมูล
- R04–R06: Backup, Forensic imagingและDisk diagnosticsที่ได้รับอนุมัติ กฎยังmatchพฤติกรรมจึงเป็นFPเมื่อเป้าหมายเฝ้าระวังงานไม่ได้รับอนุญาต
- R11: scenarioระบุdriver/System-context raw readที่ไม่ได้รับอนุญาต แต่Image=Systemอยู่นอกEXE subset จึงเป็นscope-limit FN
- TNบางรายการเป็นparser boundary control ตัวอย่างR07กับR11ชี้ว่าข้อมูลpredicateคล้ายกันอาจต้องมีlabelต่างกันจากหลักฐานอนุมัติภายนอก

precision50%/recall75%ของfixtureที่จงใจใส่กรณีท้าทายไม่ใช่ความแม่นในองค์กรจริง

```powershell
.\.venv\Scripts\python.exe -m tools.compare_raw_pack
.\.venv\Scripts\python.exe -m unittest tests.test_pack_capacity tests.test_raw_access tests.test_raw_pack -v
```

เปิด output/raw-access-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPแล้วเปิดR04–R06 เพื่อเทียบlabelกับpredicateทั้งสอง
R02แสดงSystem.exe ส่วนR11แสดงFNจากSystem-context และR14แสดงnamespaceที่ยังไม่รองรับ

## 6. เปรียบเทียบpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_raw_pack --public
.\.venv\Scripts\python.exe -m tests.make_capacity_fixtures
node tests/raw_browser.cjs --public
```

[comparator](../tools/compare_raw_pack.py) ใช้public attack-emulation labเดิมพร้อมตรวจhash ไม่ใช่หลักฐานincidentจริงขององค์กร และตรวจ16rule snapshots/ผล/labelsเดิมให้เหมือนเดิม

| ตัวชี้วัด | ก่อน16กฎ | หลัง17กฎ |
|---|---:|---:|
| เหตุการณ์ที่มีกฎรองรับ | 2,845 (84.62%) | 2,854 (84.89%) |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,842 (84.53%) | 2,851 (84.80%) |
| ยังไม่มีกฎรองรับ | 517 | 508 |
| รองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,974 | 2,983 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 174 | 174 |

เพิ่มsource/evaluated coverage9/3362=0.2677จุดเปอร์เซ็นต์ กฎใหม่ประเมิน9/9และไม่matchทั้ง9 เพราะบันทึกImage=System, Deviceเป็นHarddiskVolume1/2/3
ไม่มีlabelอิสระยืนยันการอนุมัติ จึงยังไม่ใช่TN และไม่ใช้ผล0matchสรุปว่าFPR=0 qualityprecision/recall/FPRยังN/A
กฎเก่าทั้ง16ผลเดิมไม่เปลี่ยนและไม่มีalertเพิ่มในpublicรอบนี้ การประเมินได้มากขึ้นไม่ใช่อัตราตรวจจับattackที่สูงขึ้นโดยอัตโนมัติ

## 7. ใช้กับlogของตัวเอง

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/raw_disk_executable.yml --events samples/raw_access/events.jsonl --output output/my-raw-access --overwrite
```

เปลี่ยนeventsเป็นJSONLที่normalizeตรงcontractพร้อมprovenance รายงานHTMLอ่านผลรายเงื่อนไข ส่วนJSONมีraw/checks/context/label/hashให้โปรแกรมอื่นใช้ต่อ
ก่อนทำexceptionให้ตรวจimage identity/hash/signer, process tree, userและapprovalของbackup/forensic/diagnostic อย่าใช้ชื่อEXEหรือSystemเป็นหลักฐานความปลอดภัย
ดู[ชนิดLogที่ยังไม่รองรับ508เหตุการณ์](../docs/UNSUPPORTED_LOG_TYPES.md) ตอนนี้มี17กฎและรองรับได้สูงสุด32ต่อpack
