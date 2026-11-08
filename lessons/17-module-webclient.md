# บทที่ 17: PowerShell4103 และ New-Object WebClient

## 1. เลือกจาก784เหตุการณ์ที่เหลือ

4103มี87รายการพร้อมPayloadครบ จึงเลือกเพิ่มหลักฐานการสร้างnetwork clientจากPowerShell แทน4658/223ที่เป็นhandle-close, PowerShell800/126ที่ไม่มีคำสั่ง หรือ4690/112ที่เป็นhandle duplicationและยังไม่มีbinary identityให้ระบุพฤติกรรมที่เลือกได้ง่าย
DNS55ก็มีประโยชน์ แต่มีจำนวนข้อมูลน้อยกว่าและจะเป็นอีกพฤติกรรมหนึ่ง
กฎนี้เพิ่มขอบเขตการสืบสวน ไม่ได้ยืนยันว่าเกิดdownloadหรือexecutionจากnetwork

## 2. กฎและsource contract

[powershell_module_webclient.yml](../rules/powershell_module_webclient.yml) ใช้canonical Microsoft-Windows-PowerShell กับEventIDจำนวนเต็ม4103

```yaml
logsource:
  product: windows
  category: powershell_module_webclient
  service: powershell
detection:
  selection_command:
    Payload|module_command: New-Object
  selection_type:
    Payload|module_typename: System.Net.WebClient
  condition: selection_command and selection_type
```

ทั้งสองpredicateอ่านPayloadเดียวกัน แต่ถามคนละเรื่อง: เป็นcmdlet New-Objectหรือไม่ และมีTypeNameตรงWebClientหรือไม่
markerและoperatorเป็นรูปแบบแคบที่Detlabรองรับ ไม่ใช่parserPowerShellทั่วไปหรือSigmaเต็มรูปแบบ

## 3. Pythonอ่านหลักฐานอย่างไร

ใน [module_logging.py](../detlab/module_logging.py) ฟังก์ชัน `module_check()` คืน `(ผล, เหตุผล)` โดยTrue/False/Noneแทนตรง/ไม่ตรง/UNKNOWN

1. ปฏิเสธcontrol charactersที่ไม่รองรับ รวมDEL/C1และUnicode line separators เพื่อไม่ให้ `splitlines()` เปลี่ยนตัวอักษรแปลกเป็นrecordที่ดูถูกต้อง
2. แยกบรรทัดและตัดเฉพาะspace/tabรอบบรรทัด ไม่แก้ข้อความvalueต้นฉบับ
3. ต้องมีCommandInvocationหนึ่งบรรทัดเท่านั้นและเป็นบรรทัดแรก ชื่อในวงเล็บต้องตรงกับชื่อในquote
4. `HEADER.fullmatch()` ตรวจทั้งบรรทัดตามASCII command grammar ไม่ค้นแค่substring
5. ถ้าเป็นcmdletอื่น ให้FALSEสำหรับเป้าหมายNew-Objectโดยไม่แปลscriptในargument
6. สำหรับNew-Object ทุกบรรทัดbindingต้องเป็นsingle-lineรูปแบบที่รองรับ และต้องมีTypeNameเพียงหนึ่งรายการ
7. `TYPENAME.fullmatch()` อ่านvalueเป็นASCII literalแล้วเปรียบเทียบแบบไม่สนตัวพิมพ์ ไม่resolveตัวแปร/alias/expression

ตัวอย่างที่ตรง:

```text
CommandInvocation(New-Object): "New-Object"
ParameterBinding(New-Object): name="TypeName"; value="System.Net.WebClient"
```

Write-Outputที่argumentกล่าวถึงWebClientไม่ตรง, WebClientBackupไม่ตรง และHttpClientไม่อยู่ในscope
หากargumentหลายบรรทัดฝังข้อความคล้ายParameterBinding โปรแกรมจะUNKNOWN ไม่ดึงmarkerด้านในมาเป็นTypeName
หลายCommandInvocationในeventเดียวจะUNKNOWN แม้มีWebClient เพราะยังไม่มีตัวจับคู่parameterแต่ละinvocationที่สมบูรณ์
รองรับEnglish renderingแคบ ๆ เท่านั้น ชื่อแบบmodule-qualified/aliasและformatอื่นต้องมีparserเพิ่มก่อน

## 4. Engineและรายงาน

[detection.py](../detlab/detection.py) เพิ่มfixed profile/sourceและเรียกoperatorใหม่จากloopเดิม โดยใช้ANDและreadiness policyเดิม
เมื่อสองpredicateใช้Payloadร่วมกัน รายการmissing/invalid fieldจะนับPayloadหนึ่งครั้งต่อevent แต่ยังเก็บcheckสองแถวพร้อมเหตุผลครบ
[report.py](../detlab/report.py) เก็บPayload,ContextInfo,ActivityID,Channelและเวลาที่ให้มาเป็นบริบท
ไม่parseContextInfoเป็นidentityหรือhost commandโดยอัตโนมัติ และไม่execute/decodeข้อความใด
การมีNew-ObjectและTypeNameไม่ได้ยืนยันว่าobjectสร้างสำเร็จ ใช้network ดาวน์โหลด หรือรันสิ่งที่ดาวน์โหลดแล้ว

## 5. ชุดจำลองและFP/FN

[ตัวอย่าง28รายการ](../samples/module_webclient/README.md) ส่งเข้ากฎใหม่17รายการ:16sourceตรง+1sourceไม่ชัด ให้คะแนน11รายการเป็น **TP3/TN4/FP3/FN1** อีก6รายการUNKNOWNไม่เข้าmatrix
FP M04healthcheck, M05updater, M06developer testมีการอนุมัติในscenarioแยกจากผลกฎ
FN M11เป็นHttpClientซึ่งเป้าหมายสืบสวนnetwork-clientกว้างกว่ากฎWebClient ไม่มีการอ้างว่าเกิดdownloadจริง
TNบางรายการเป็นnear-miss/format controlsที่สร้างขึ้น ไม่ใช่ชุดประมาณproductionaccuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_module_pack
.\.venv\Scripts\python.exe -m unittest tests.test_module_webclient tests.test_module_pack -v
```

เปิด `output/module-webclient-comparison/synthetic/after/report.html` เลือกกฎใหม่ กรองFPแล้วเปิดM04เพื่ออ่านcommand/typeและเหตุผลอนุมัติ
ดูM14เพื่อเข้าใจเหตุผลmulti-invocation UNKNOWN หรือกรองFNเพื่ออ่านขอบเขตHttpClient

## 6. ผลpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_module_pack --public
node tests/module_browser.cjs --public
```

ใช้inputที่เตรียมไว้พร้อมตรวจhash [comparator](../tools/compare_module_pack.py) ยืนยันว่าเก้าrule snapshotsและผล/labelsเดิมเหมือนกัน

| ตัวชี้วัด | ก่อน9กฎ | หลัง10กฎ |
|---|---:|---:|
| sourceที่มีกฎรองรับ | 2,578 | 2,665 |
| Source coverage | 76.68% | 79.27% |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,577 | 2,662 |
| สัดส่วนประเมินได้ต่อทั้งหมด | 76.65% | 79.18% |
| ยังไม่มีกฎรองรับ | 784 | 697 |
| sourceรองรับแต่ยังUNKNOWN | 1 | 3 |
| คู่event–rule | 2,707 | 2,794 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 143 | 155 |

เพิ่ม87source events/+2.59จุดเปอร์เซ็นต์ แต่ประเมินได้เพิ่ม85/+2.53จุดเปอร์เซ็นต์
4103สองรายการotrf-empire:1505และ:1802มีหลายinvocation จึงUNKNOWNตามขอบเขตparser ไม่เปลี่ยนกฎเพื่อให้ตัวเลขครบ
23New-Object eventsมี12WebClientตรงliteral รวมตัวพิมพ์สลับ และ11ชนิดอื่น ส่วนอีก62evaluated eventsเป็นcmdletอื่น
12matchesนี้เป็นtelemetryจากattack-emulation labที่ยังไม่มีlabelอิสระ ไม่ใช่12TPหรือ12downloads
73nonmatchesก็ยังไม่ใช่73TN ส่วนmetricsคุณภาพเป็นN/AและFP IDsเป็นnull
นอกจากนี้ยังมีUNKNOWNเดิมหนึ่งFile-pathจาก4656 รวมทั้งหมด3รายการ แยกจาก697รายการที่ยังไม่มีsource-compatible rule

รายงานอยู่ `output/module-webclient-comparison/original-public/before/report.html` และ `after/report.html` พร้อมJSON/comparison.json
[Logที่ยังไม่มีกฎรองรับ](../docs/UNSUPPORTED_LOG_TYPES.md) เหลือ30กลุ่ม รวม697รายการ

## 7. ข้อจำกัดและการปรับต่อ

กฎไม่ครอบคลุมHttpClient, Invoke-WebRequest, static constructor, alias, expression/obfuscationหรือทุกformatของ4103
ไม่ควรเพิ่มข้อยกเว้นจากชื่อscript/ผู้ใช้เพียงอย่างเดียว ควรตรวจapproval, process tree, script provenance และnetwork evidence
หากจะขยายmulti-invocationให้ปลอดภัย ต้องแยกsection/parameterตามgrammarและทดสอบembedded markersก่อน ไม่ใช่ค้นสองคำในPayloadทั้งหมด

อ้างอิง: [Microsoft module logging4103และตัวอย่างmarkers](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/windows/debug-customscriptextension-runcommand-scripts)
