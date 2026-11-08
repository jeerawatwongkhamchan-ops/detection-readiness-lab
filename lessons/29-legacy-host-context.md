# บทที่29: อ่านhost contextจากPowerShell800อย่างมีขอบเขต

## เลือกกฎจาก379รายการ

PowerShell800มี126รายการ แต่ไม่มีstructured HostApplication fieldโดยตรง ใน100รายการมีMessageที่แสดงContext Information/HostApplication จึงเพิ่มtext parserเฉพาะรูปแบบภาษาอังกฤษแทนการเดาฟิลด์
กฎตรวจstartup -enc/-EncodedCommandของhostที่รายงาน ไม่ตรวจpipelinebody และไม่ถือว่าeventใหม่เป็นprocessใหม่ ส่วน4658/223รายการยังต้องเชื่อมobject/identityเพิ่มเติม
[เอกสารMicrosoft](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_eventlogs?view=powershell-5.1)อธิบายpipeline/module loggingและระบุข้อจำกัดด้านความปลอดภัยของclassic event log จึงต้องรักษาprovenanceและไม่ถือข้อความเป็นหลักฐานauthenticity

## กฎสองเงื่อนไข

[legacy_host_encoded.yml](../rules/legacy_host_encoded.yml) ใช้canonical source=PowerShell แบบlegacy และEventID800integer:

1. Messageมีhost contextภาษาอังกฤษรูปแบบที่รองรับอย่างไม่กำกวม
2. HostApplicationที่สกัดได้มีencoded WindowsPowerShell startup argumentตามparserเดิม

Required fieldsคือsource/EventID/Message ไม่ใช้structured HostApplicationหรือERROR_EVT_UNRESOLVEDมาแทนโดยอัตโนมัติ กฎMicrosoft-Windows-PowerShell4103เดิมยังแยกprovider/typeเหมือนเดิม

## Pythonทีละส่วน

[legacy_host.py](../detlab/legacy_host.py) ทำงานดังนี้:

1. ตรวจtextและprefixที่รองรับ แปลงCRLFเป็นLFเฉพาะสำเนาสำหรับparse ส่วนrawMessageไม่เปลี่ยน NUL/bareCRอยู่นอกcontractให้UNKNOWN
2. splitlinesเป็นรายการบรรทัด หาContext Information/Details/HostApplication/CommandLine โดยต้องมีอย่างละหนึ่งและอยู่ในลำดับที่กำหนด หากซ้ำหรืออยู่ผิดส่วนให้UNKNOWN ไม่เลือกค่าตัวแรกทิ้งความกำกวม
3. อ่านเฉพาะmetadataก่อนCommandLine ในรูปแบบtab+key=value โดยkeyต้องอยู่ในwhitelistและไม่ซ้ำ ตรวจHostName/HostApplicationและfragment indicesที่เป็นบวกseq<=total
4. คืนmetadataพร้อมhost_application_lineเป็นเลขบรรทัดในMessageเดิมสำหรับตามรอยการสกัด ไม่ใช้UserIdในข้อความเป็นบัญชีผู้กระทำที่ยืนยันแล้ว
5. เรียกencoded_switchเดิมกับHostApplicationเท่านั้น ไม่อ่านpipelinebodyเป็นstartupcommand ไม่ถอดBase64หรือรันข้อความ

fragment1/2หรือ2/2ยังตรวจhost contextได้ถ้าmetadataในrecordนั้นครบ แต่ไม่ประกอบbodyและไม่อ้างว่าpipelineสมบูรณ์หรือทำงานสำเร็จ
[detection.py](../detlab/detection.py) เก็บสองpredicateบนMessageเดียวกัน แต่required/missing/invalid fieldsไม่ซ้ำ ส่วน[report.py](../detlab/report.py) เก็บmetadataที่สกัดกับข้อความดิบและเลขบรรทัด ไม่ใช้ExecutionProcessIDเป็นPIDของhost

| ตัวอย่าง | ผล |
|---|---|
| contextครบ + powershell.exe -enc SAMPLE | match |
| contextครบ + -File example.ps1 -enc SAMPLE | ไม่match: markerเป็นscript argument |
| contextครบ + ordinary host | ไม่match |
| HostApplicationซ้ำ/ขอบเขตซ้ำ | UNKNOWN |
| Messageขาด/ภาษาอื่น/bareCR | UNKNOWN |

ข้อความที่ดูเหมือนcontextทั้งชุดอาจถูกปลอมได้ parserตรวจรูปแบบ ไม่รับรองความจริงของlog

## ผลpublicเดิม3,362รายการ

| ตัวชี้วัด | ก่อน21 | หลัง22 |
|---|---:|---:|
| มีกฎรองรับ | 2,983 (88.73%) | 3,109 (92.47%) |
| ประเมินได้ | 2,979 (88.61%) | 3,078 (91.55%) |
| ไม่มีกฎรองรับ | 379 | 253 |
| รองรับแต่UNKNOWN | 4 | 31 |
| คู่event–rule | 3,112 | 3,238 |
| matched events | 291 | 390 |

source coverageเพิ่ม126 แต่ประเมินเพิ่ม99 อีก27UNKNOWN:26ไม่มีMessageและotrf-empire:1793มีbareCRที่ไม่รองรับ ไม่ลดเงื่อนไขเพื่อเพิ่มคะแนน
99matchทั้งหมดมีHostIdเดียวกัน จึงไม่ใช่99process/99attacks/99incidents เก็บHostId/RunspaceId/PipelineIdและfragmentindicesเป็นreported textสำหรับตรวจต่อ ไม่correlateให้เอง
ไม่มีlabelอิสระยืนยันการอนุมัติ จึงยังไม่รู้TP/FP publicqualityเป็นN/A ข้อมูลเป็นpublic attack-emulation labไม่ใช่incidentจริงขององค์กร ผล21กฎเดิมไม่เปลี่ยน

## ชุดจำลองและวิธีใช้

[40ตัวอย่าง](../samples/legacy_host/README.md) กฎใหม่route17:16sourceตรง+1sourceUNKNOWN ให้คะแนน11เป็นTP3/TN4/FP3/FN1 อีก6UNKNOWNไม่เข้าmatrix
FP E04–E06เป็นencodedmanagement/developer/healthcheckที่อนุมัติ FN E11เป็นCore/pwsh hostที่ไม่ได้อนุมัติแต่นอกparserWindowsPowerShell scope บางTNเป็นcontrols จึงไม่ใช่production accuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_legacy_pack --public
.\.venv\Scripts\python.exe -m unittest tests.test_legacy_host tests.test_legacy_pack -v
```

เปิดoutput/legacy-host-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPเปิดE04–E06 ดูHostApplicationกับเลขบรรทัด แล้วดูE02เพื่อเข้าใจfragmentcontext
publicafterเลือกกฎใหม่ กรองInsufficient dataและค้นหาotrf-empire:1793เพื่ออ่านเหตุผลbareCR HTMLอ่านรายละเอียด ส่วนJSONมีraw/checks/extracted_host_context/line/labels/hashให้โปรแกรมอื่นใช้ต่อ
ก่อนทำexceptionต้องตรวจprovenanceและapprovalอิสระ อย่าใช้จำนวนpipelineeventsเป็นจำนวนการโจมตี ดู[ชนิดที่เหลือ253รายการ](../docs/UNSUPPORTED_LOG_TYPES.md)
