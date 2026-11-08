# บทที่ 23: Sysmon3 และกิจกรรมเครือข่ายจาก script host

## 1. เลือกกฎจาก527เหตุการณ์ที่เหลือ

Sysmon3มี10รายการพร้อมImage/Initiated จึงเพิ่มพฤติกรรมที่อ่านได้จากเหตุการณ์เดียว ส่วนSysmon9มี9รายการ
กลุ่มใหญ่4658/223, PowerShell800/126 และ4690/112ยังต้องเชื่อมบริบทหรือขาดpayloadสำหรับตรวจพฤติกรรมที่มีความหมาย จึงไม่เพิ่มกฎที่เพียงนับว่าอ่านได้
[เอกสารSysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)ระบุว่าEvent3บันทึกTCP/UDP network activityพร้อมprocess context ต่างจากWFP5156ที่บอกpermission
เราจะเฝ้าดูกิจกรรมที่เริ่มจากscript hostในเครื่อง รวมinternal/loopback โดยยังไม่ตัดสินว่าเป็นC2หรือมีapplication exchangeสำเร็จ

## 2. กฎสองเงื่อนไข

[script_host_network.yml](../rules/script_host_network.yml) รับsource=Microsoft-Windows-Sysmon และEventID=3แบบจำนวนเต็ม

```yaml
detection:
  selection_image:
    Image|script_host: PowerShell/WSH/HTA
  selection_initiated:
    Initiated|sysmon_initiated: Local
  condition: selection_image and selection_initiated
```

เงื่อนไขแรกใช้ตัวตรวจชื่อเดิมจากกฎDNS: basenameตรงกับpowershell.exe,pwsh.exe,wscript.exe,cscript.exe,mshta.exe
ไม่หลงnotpowershell.exeหรือpowershell.exe.bak และชื่อไฟล์อย่างเดียวไม่ยืนยันbinary authenticity
เงื่อนไขสองใช้Initiatedที่บันทึกว่าการเชื่อมต่อเริ่มจากฝั่งเครื่องนี้ ไม่ใช้WFP Directionหรือportมาเดาแทน
เป็นfixed Detlab profileระดับlow ไม่ใช่Sigma engineทั่วไป

| Image / Initiated | ผล |
|---|---|
| powershell.exe / true | TRUE + TRUE → match |
| wscript.exe / boolean True | match |
| powershell.exe / false | ไม่match: ไม่ได้เริ่มจากlocalตามflag |
| python.exe / true | ไม่match: นอกรายการhost |
| notpowershell.exe / true | ไม่match: ชื่อไม่ตรง |
| powershell.exe / 1 หรือข้อความ"1" | UNKNOWN: ไม่แปลงnumeric aliasเอง |
| ไม่มีImageหรือInitiated | UNKNOWN |
| python.exe / null | FALSE + UNKNOWN → UNKNOWN |

## 3. Pythonทีละส่วน

[network_events.py](../detlab/network_events.py) เพิ่ม`sysmon_initiated(value)` คืน `(ผล, เหตุผล)`:

1. `type(value) is bool` รับbooleanจริงก่อน เพราะPythonถือว่าboolเกี่ยวข้องกับinteger แต่เราไม่ยอมแปลง1/0เป็นหลักฐานทิศทาง
2. `isinstance(value, str)` ตรวจข้อความ แล้วใช้`isascii()`กับ`lower()`รับเฉพาะtrue/falseแบบตรงตัว ไม่รับUnicodeเลียนแบบ, yes, outbound หรือช่องว่างเกิน
3. คืนTrue/Falseสำหรับค่าที่รองรับ ส่วนค่าที่อ่านไม่ได้คืนNoneพร้อมเหตุผลเพื่อแสดงUNKNOWN
4. เหตุผลกำกับว่าค่านี้คือlocal-initiation flagของnetwork event ยังไม่ยืนยันapplication success, transfer, authorizationหรือC2

[detection.py](../detlab/detection.py) เพิ่มsource contract/selector/operator ตรวจoperatorใหม่นี้ก่อนgeneric string guard เพื่อรองรับbooleanจริงแม้ค่ากฎใช้คำว่าLocal
ตัวตรวจชื่อhostเดิมไม่แก้พฤติกรรม และไม่เปลี่ยนboolean parserของSignedในกฎDLL
Required fieldsคือsource,EventID,Image,Initiated การขาดข้อมูลต้องไม่กลายเป็นTN

## 4. รายงานเก็บอะไรบ้าง

[report.py](../detlab/report.py) เพิ่มImage/ProcessGuid, Initiated, Protocol, SourceIp/Port/Hostname, DestinationIp/Port/Hostnameตามที่ได้รับ
endpoint/protocolเป็นoptional raw context ไม่ใช่predicate จึงยังmatchได้เมื่อไม่มีข้อมูลเหล่านี้ โดยไม่เติมค่าที่หายเอง
ไม่มีการresolvehostname, lookupIP, เปิดsocketหรือเรียกโปรแกรมในlog และไม่ใช้ExecutionProcessIDของproviderเป็นactor PID
port80อย่างเดียวไม่ยืนยันHTTP รวมถึงไม่มีการcorrelateDNS/WFP/processหรือรวมเป็นincidentให้อัตโนมัติ

## 5. ชุดจำลองและFP/FN

[34ตัวอย่าง](../samples/script_network/README.md) มี17รายการrouteเข้ากฎใหม่:16sourceตรง+1sourceUNKNOWN ประเมินและให้คะแนน11 ได้ **TP3/TN4/FP3/FN1** อีก6UNKNOWNไม่เข้าmatrix

- N01–N03: scenarioระบุว่าไม่ได้รับอนุญาตให้เริ่มnetwork activityจากPowerShell/WSH/HTA จึงเป็นTP รวมUDPและกรณีendpointไม่มีข้อมูล
- N04–N06: healthcheckภายใน, updater และdeveloper loopbackที่scenarioอนุมัติแล้ว กฎยังmatchพฤติกรรมจึงเป็นFPเมื่อใช้เป้าหมายเฝ้าระวังงานไม่ได้รับอนุญาต
- N11: Python network activityที่scenarioไม่ได้อนุมัติ อยู่นอกfixed host listจึงเป็นscope-limit FN
- TNมีทั้งknown-other hosts, remote-initiationและparser boundary controls ไม่ใช่ข้อมูลวัดproductionทั้งหมด

precision50%/recall75%ใช้กับfixtureที่จงใจใส่กรณีท้าทายนี้เท่านั้น ไม่ใช่ค่าความแม่นในองค์กร

```powershell
.\.venv\Scripts\python.exe -m tools.compare_network_pack
.\.venv\Scripts\python.exe -m unittest tests.test_script_network tests.test_network_pack -v
```

เปิด output/script-network-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPแล้วเปิดN04–N06 เปรียบเทียบlabelอนุมัติกับสองpredicate
N02เก็บIPv6และUDPต้นฉบับ N03มีInitiatedเป็นbooleanและendpointขาด ส่วนN16สาธิตFALSE+UNKNOWN

## 6. เปรียบเทียบpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_network_pack --public
node tests/network_browser.cjs --public
```

[comparator](../tools/compare_network_pack.py) ใช้public attack-emulation labที่เตรียมไว้พร้อมตรวจhash ไม่ใช่หลักฐานincidentจริงขององค์กร
ตรวจ15rule snapshots/ผล/labelsและinput hashให้เหมือนเดิมก่อนส่งออกbefore/after HTML+JSON

| ตัวชี้วัด | ก่อน15กฎ | หลัง16กฎ |
|---|---:|---:|
| เหตุการณ์ที่มีกฎรองรับ | 2,835 (84.32%) | 2,845 (84.62%) |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,832 (84.24%) | 2,842 (84.53%) |
| ยังไม่มีกฎรองรับ | 527 | 517 |
| รองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,964 | 2,974 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 173 | 174 |

เพิ่มsource/evaluated coverage10/3362=0.2974จุดเปอร์เซ็นต์ Coverageคือข้อมูลที่ประเมินได้ ไม่ใช่อัตราตรวจจับattack
กฎใหม่ประเมิน10/10, match1,ไม่match9 รายการmatchคือotrf-empire:1478 PowerShell/Initiated=true/Protocol=tcp ไป10.10.10.5:80
ปลายทางเป็นprivate IPแต่ยังอยู่ในscope ไม่มีlabelอิสระยืนยันการอนุมัติ จึงยังนับTP/FPไม่ได้ และ9nonmatchก็ยังไม่ใช่TN publicprecision/recall/FPRเป็นN/A
ไม่สรุปHTTP, download, command execution, transferหรือC2จากport80หรือบริบทชื่อdataset ไม่รวมเหตุการณ์ที่อาจเกี่ยวข้องให้เป็นincidentอัตโนมัติ

## 7. ใช้กับข้อมูลตัวเอง

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate --rule rules/script_host_network.yml --events samples/script_network/events.jsonl --output output/my-script-network --overwrite
```

เปลี่ยนeventsเป็นJSONLที่normalizeตรงcontractและเก็บprovenanceไว้ HTMLอ่านผลรายเงื่อนไข ส่วนJSONมีraw/checks/context/label/hashให้โปรแกรมอื่นใช้ต่อ
ก่อนทำexceptionให้ตรวจprocess identity/hash/parent, user/approvalและnetwork evidenceเพิ่ม ไม่ยกเว้นprivate IPหรือloopbackทั้งหมดโดยไม่มีเป้าหมายชัดเจน
ดู[ชนิดที่ยังไม่รองรับ517เหตุการณ์](../docs/UNSUPPORTED_LOG_TYPES.md) ปัจจุบันpackมี16กฎพอดีกับเพดานที่ประกาศไว้ การเพิ่มpackใหญ่กว่านี้ต้องเปลี่ยนและทดสอบขอบเขตต่างหาก
