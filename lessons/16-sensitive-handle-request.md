# บทที่ 16: แยกคำขอ4656ออกจากการใช้สิทธิ์4663

## 1. ทำไมเลือกกฎนี้จาก896เหตุการณ์

4656มี112รายการที่มี ObjectType/ObjectName/AccessMask พร้อม เหมาะกับตรวจคำขอสิทธิ์ก่อนขั้นใช้งาน
4658มี223รายการแต่เป็นการปิดhandle, PowerShell800มี126รายการแต่ไม่มีข้อความคำสั่งในชุดนี้ จึงไม่ได้เลือกจำนวนที่มากที่สุดเพียงอย่างเดียว
4103/87และDNS55ยังเป็นทางเลือกที่มีประโยชน์ในรอบต่อไป

4656บอกว่าขอhandle/สิทธิ์ ส่วน4663ที่ทำก่อนหน้าบอกการใช้สิทธิ์กับobject อย่ารวมความหมายสองชนิดนี้
กฎใหม่ตรวจคำขอทั้งกรณี success/failure ไม่สรุปว่าได้รับสิทธิ์ อ่านข้อมูล หรือกู้credentialsแล้ว
ชื่อprocess/SYSTEM/administratorไม่ใช่หลักฐานการอนุมัติ

## 2. กฎและสามเงื่อนไข

[sensitive_registry_handle.yml](../rules/sensitive_registry_handle.yml): source canonical Microsoft-Windows-Security-Auditing + EventIDจำนวนเต็ม4656

```yaml
logsource:
  product: windows
  category: registry_sensitive_handle
  service: security
detection:
  selection_type:
    ObjectType|equals: Key
  selection_path:
    ObjectName|sensitive_registry_tree: SAM/SECURITY/LSA
  selection_access:
    AccessMask|bitmask_any: '0x1'
  condition: selection_type and selection_path and selection_access
```

เป็นfixed profileเฉพาะDetlab ไม่ใช่Sigmaเต็มรูปแบบ
ใช้predicateเดิมสามตัว: Key, machine SAM/SECURITY/LSA tree และ requested KEY_QUERY_VALUE bit0x1
0x20019มีbitนี้เช่นเดียวกับ0x1 ส่วน0x2ไม่มี การตีความbitต้องดูObjectTypeด้วย ไม่เอาความหมายRegistryไปใช้กับFile

## 3. Python เปลี่ยนส่วนไหน

[detection.py](../detlab/detection.py) เพิ่ม source contract4656, ให้categoryใหม่ใช้ selector tupleเดิม และตรวจschemaกฎตายตัว
`selector_specs()`คืนรายการเงื่อนไขให้loopเดิมประเมินทีละตัว; AND ต้องTRUEทั้งสาม
`comparison_policy()`แสดงว่าเป็นrequested right ส่วนmask reasonของ4656ระบุว่า grant/use ไม่ได้ถูกอนุมาน โดยไม่เปลี่ยนข้อความused-rightของ4663

[sensitive_registry.py](../detlab/sensitive_registry.py) ใช้ร่วมกันโดยไม่แก้parserเดิม: แยกpathเป็นส่วน เทียบhive/ชื่อคีย์แบบไม่สนตัวพิมพ์ รองรับnative MACHINE/HKLM/ชื่อเต็ม
SAMBackup/LsaBackupไม่ตรง, missing/empty/unknown hiveเป็นUNKNOWN และnumbered control setsตรวจตามที่บันทึกโดยไม่อ้างว่าactive

[report.py](../detlab/report.py) ใช้บริบทobject/process/subject/logon/HandleIdร่วมกัน แล้วเพิ่มKeywords/AccessReason/PrivilegeListแบบrawสำหรับ4656
ไม่มีdecoderผลauditหรือการอนุมัติอัตโนมัติ และไม่เดาresultที่ไม่มีข้อมูล
คำแนะนำชี้ให้ตรวจoriginal outcomeและเชื่อม4663ด้วยhost/process/subject/object/handle/time ไม่ใช่เทียบHandleIdอย่างเดียว; โปรแกรมยังไม่ได้ทำcorrelationหรือdedupincidentให้

## 4. อ่านชุดจำลองและFP

[ตัวอย่าง27รายการ](../samples/sensitive_handle/README.md) มีrequest positives/negatives/ข้อมูลเสียและpositive controlsของแปดกฎเดิม
กฎใหม่รับ17รายการ:16sourceตรง +1sourceไม่ชัด ให้คะแนน11รายการเป็น **TP3/TN4/FP3/FN1** อีก6รายการUNKNOWNไม่เข้าmatrix

FPคือH04backupขออ่านSAM, H05security auditขอLSA และH06endpoint scannerขอSECURITY โดยscenarioระบุการอนุมัติอย่างอิสระ
H02มีfailure audit Keywordsแต่ยังmatchเพราะกฎค้นหาคำขอ ไม่ได้ค้นหาเฉพาะการอ่านสำเร็จ
FN H11เป็นคำขอไปconfigurationของcredential providerอื่นนอกสามtree แสดงscope limit ไม่ใช่หลักฐานว่าคำขอนั้นสำเร็จหรือมีความลับอยู่
TNบางรายการเป็นinjected type/mask controls จึงไม่ใช่ชุดประมาณความแม่นยำในการใช้งานจริง

```powershell
.\.venv\Scripts\python.exe -m tools.compare_handle_pack
.\.venv\Scripts\python.exe -m unittest tests.test_sensitive_handle tests.test_handle_pack -v
```

เปิด `output/handle-request-comparison/synthetic/after/report.html` เลือกกฎใหม่ กรองFPแล้วเปิดH04เพื่ออ่านสามpredicateและเหตุผลอนุมัติ
H27เป็นpositiveของ4663เดิม ไม่ถูกนำlabelนั้นมาให้กฎ4656 และไม่มีการสรุปว่าเป็นrequest-usepairโดยอัตโนมัติ

## 5. ผลบนpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_handle_pack --public
node tests/handle_browser.cjs --public
```

ใช้inputที่เตรียมไว้พร้อมตรวจhash [comparator](../tools/compare_handle_pack.py) ตรวจว่าแปดrule snapshotsและผล/labelsเดิมไม่เปลี่ยน

| ตัวชี้วัด | ก่อน8กฎ | หลัง9กฎ |
|---|---:|---:|
| sourceที่มีกฎรองรับ | 2,466 | 2,578 |
| สัดส่วนsource coverage | 73.35% | 76.68% |
| ข้อมูลครบให้ประเมิน | 2,466 | 2,577 |
| สัดส่วนประเมินได้ต่อทั้งหมด | 73.35% | 76.65% |
| ยังไม่มีกฎรองรับ | 896 | 784 |
| มีsourceรองรับแต่ข้อมูลสำหรับกฎไม่ครบ | 0 | 1 |
| คู่event–rule | 2,595 | 2,707 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 73 | 143 |

เพิ่ม112source eventsแต่ประเมินได้เพิ่ม111:source coverageเพิ่ม3.33จุดเปอร์เซ็นต์ ส่วนevaluated coverageเพิ่ม3.30จุดเปอร์เซ็นต์
หนึ่งรายการคือotrf-empire:252 เป็นFileและC:\Windows\WinSxS\FileMaps path ไม่ใช่Registry hive แม้ObjectTypeไม่ตรง กฎยังเจอpathที่แปลเป็นRegistryไม่ได้ จึงUNKNOWNตามFALSE+UNKNOWN policyเดิม ไม่เปลี่ยนนโยบายเพื่อให้ตัวเลขครบ
“มีฟิลด์”จึงไม่เท่ากับ“ฟิลด์ตีความตามกฎนี้ได้”

กฎใหม่70matchesเป็นคำขอLSA ไม่ใช่70การอ่านสำเร็จหรือ70TP เหตุการณ์คำขอกับ4663อาจเป็นกิจกรรมเดียวกัน ห้ามบวกเป็นจำนวนincidentใหม่โดยไม่มีcorrelation
public dataเป็นattack-emulation lab ไม่มีindependent labels จึงไม่ระบุpublic FP/TN และmetricsเป็นN/A
41evaluated nonmatchesไม่ถือเป็น41TNอัตโนมัติ ส่วน1UNKNOWNไม่ใช่TN/FN

รายงานอยู่ `output/handle-request-comparison/original-public/before/report.html` และ `after/report.html` พร้อมJSON/comparison.json
[ยังไม่มีกฎรองรับ31กลุ่ม รวม784รายการ](../docs/UNSUPPORTED_LOG_TYPES.md) แยกจาก1รายการที่มีsourceรองรับแต่ยังUNKNOWN

## 6. ข้อจำกัดและการใช้ต่อ

คำขอที่ได้รับอนุมัติก็ตรงได้ จึงคาดว่าจะมีnoiseจากbackup/security tools/งานระบบ ต้องตรวจapproval, process identity/hash, subjectและบริบทก่อนยกเว้น
audit/SACLไม่ครอบคลุมก็อาจไม่มีLog ไม่ควรตีความว่าปลอดภัย
ไม่มีRegistry API,credential toolหรือการเปลี่ยนaudit configurationถูกเรียกจากโปรเจกต์นี้

อ้างอิง: [Microsoft4656](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4656), [Microsoft4663](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663), [Registry access rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights)
