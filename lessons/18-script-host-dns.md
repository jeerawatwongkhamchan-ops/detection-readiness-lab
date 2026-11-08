# บทที่ 18: DNS query จาก PowerShell และ script hosts

## 1. เลือกจาก697เหตุการณ์ที่เหลือ

Sysmon22มี55รายการ พร้อมImage/QueryNameครบ จึงเลือกเพิ่มมุมสืบสวนDNSจากscript hosts
4658มี223รายการแต่เป็นhandle-close, PowerShell800มี126รายการแต่ไม่มีข้อความคำสั่ง และ4690มี112รายการที่ต้องเชื่อมprocess identity/handleบริบทเพิ่มเติมเพื่อระบุพฤติกรรมที่มีประโยชน์ชัดเจน
5156ก็มีnetworkข้อมูล แต่มี41รายการ รอบนี้เลือกDNS55ก่อน
กฎนี้เป็นสัญญาณระดับlowสำหรับตรวจต่อ ไม่ใช่การยืนยันC2

## 2. อ่านกฎและsource contract

[script_host_dns.yml](../rules/script_host_dns.yml) ใช้canonical Microsoft-Windows-Sysmon กับEventIDจำนวนเต็ม22

```yaml
logsource:
  product: windows
  category: dns_query_script
  service: sysmon
detection:
  selection_image:
    Image|script_host: PowerShell/WSH/HTA
  selection_query:
    QueryName|dns_name: ASCII
  condition: selection_image and selection_query
```

ต้องตรงสองเงื่อนไข: ชื่อexecutableอยู่ในรายการที่กำหนด และQueryNameอ่านได้ตามรูปแบบASCIIที่รองรับ
รายการชื่อคือpowershell.exe, pwsh.exe, wscript.exe, cscript.exe, mshta.exe เท่านั้น
รองรับqueryที่สำเร็จ/ล้มเหลว/cachedและชื่อlocal/internalด้วย QueryStatusไม่ใช่predicate
operator/profileเป็นของDetlab ไม่ใช่Sigmaเต็มรูปแบบ และไม่ได้ใช้ชื่อdomainตัดสินชื่อเสียงหรือความเป็นexternal

## 3. Pythonตรวจชื่อโปรแกรมอย่างไร

ใน [dns_queries.py](../detlab/dns_queries.py) ฟังก์ชัน `script_host()` คืน `(ผล, เหตุผล)`

1. ตรวจcontrol/forbidden path characters ก่อน ไม่พยายามตีความข้อความที่กำกวม
2. แปลงslashเพื่อแยกส่วนpath รองรับbare filenameหรือdrive-rooted path โดยไม่เข้าไปอ่านไฟล์จริง
3. empty/dot/ADS/trailing-space-or-dotและnamespaceที่ไม่มีmappingเป็นUNKNOWN
4. ชื่อDOS-deviceเช่นCON, NUL.txt, COM1รวมcase/extension variantsเป็นUNKNOWN ไม่ถือเป็นfolderปกติ
5. เทียบbasenameASCIIแบบไม่สนตัวพิมพ์กับsetคงที่ จึงไม่ตรงnotpowershell.exeหรือpowershell.exe.bak และไม่foldอักษรUnicodeคล้ายASCIIให้เป็นชื่อเป้าหมาย

Unicodeในชื่อdirectoryยังเก็บได้ แต่ basenameต้องตรงliteralASCII การตรงชื่อไฟล์ไม่พิสูจน์binary identity, signerหรือการอนุมัติ

## 4. PythonตรวจQueryNameอย่างไร

`dns_name()` ตรวจข้อความASCII ไม่ให้มีwhitespace/control แล้วตัดroot dotท้ายได้หนึ่งตัว
ใช้ `LABEL.fullmatch()` ตรวจทุกส่วน: ความยาวต่อlabelไม่เกิน63, ชื่อรวมไม่เกิน253หลังตัดroot dot และรองรับunderscoreสำหรับชื่อservice
ชื่อsingle-labelเช่นlocalhost/WORKSTATION5, internal FQDNและreverse namesก็อยู่ในscope
URL, path, Unicode, empty labelsหรือsyntaxที่ไม่รองรับเป็นUNKNOWN ไม่มีการแก้ชื่อ/IDNA conversion/lookupให้เอง

[detection.py](../detlab/detection.py) เพิ่มfixed profileกับสองoperator โดยใช้ANDและFALSE+UNKNOWN policyเดิม
[report.py](../detlab/report.py) เพิ่มImage, QueryName, QueryStatus, QueryResults และProcessGuidเป็นบริบทดิบ ไม่เปลี่ยนstatusเป็นคำรับรองว่าติดต่อปลายทางได้
DNSqueryไม่ได้ยืนยันresolutionสำเร็จ, network connection, downloadหรือC2 จึงต้องตรวจprocess tree, identity, approvalและnetwork evidenceเพิ่มเติม

## 5. ฝึกอ่านFP/FNและข้อมูลไม่ครบ

[ตัวอย่าง29รายการ](../samples/script_dns/README.md) มีlabelจากscenarioแยกจากผลกฎ
กฎใหม่รับ17รายการ:16sourceตรง+1sourceไม่ชัด ให้คะแนน11รายการเป็น **TP3/TN4/FP3/FN1** อีก6รายการUNKNOWNไม่เข้าmatrix
FPคือB04PowerShell healthcheck query localhost, B05updater query internal name และB06developer DNS test โดยทุกกรณีได้รับอนุญาตในscenario
FN B11เป็นPython DNSqueryที่ไม่ได้รับอนุญาตแต่อยู่นอกรายการscript hosts กฎจึงพลาดเมื่อเป้าหมายสืบสวนกว้างกว่า ทั้งนี้ไม่ยืนยันC2
TNบางรายการเป็นnear-miss controlsที่สร้างขึ้น ไม่ใช่ข้อมูลประมาณproduction accuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_dns_pack
.\.venv\Scripts\python.exe -m unittest tests.test_script_dns tests.test_dns_pack -v
```

เปิด `output/script-dns-comparison/synthetic/after/report.html` เลือกกฎใหม่ กรองFPแล้วเปิดB04 จะเห็นชื่อโปรแกรม/QueryNameและเหตุผลอนุมัติ
B02มีstatusไม่ใช่0แต่ยังตรง เพราะคำถามของกฎคือมีqueryที่บันทึกจากscript hostหรือไม่ ไม่ใช่resolutionสำเร็จหรือไม่
ดูB15/B16เพื่อเข้าใจUNKNOWNจากqueryรูปแบบที่ยังไม่รองรับ

## 6. ผลเทียบpublic labชุดเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_dns_pack --public
node tests/dns_browser.cjs --public
```

ใช้inputที่เตรียมไว้พร้อมตรวจhash [comparator](../tools/compare_dns_pack.py) ยืนยันว่า10rule snapshotsและผล/labelsเดิมเหมือนกัน

| ตัวชี้วัด | ก่อน10กฎ | หลัง11กฎ |
|---|---:|---:|
| sourceที่มีกฎรองรับ | 2,665 | 2,720 |
| Source coverage | 79.27% | 80.90% |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,662 | 2,717 |
| สัดส่วนประเมินได้ต่อทั้งหมด | 79.18% | 80.81% |
| ยังไม่มีกฎรองรับ | 697 | 642 |
| sourceรองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,794 | 2,849 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 155 | 157 |

เพิ่ม55รายการและประมาณ1.64จุดเปอร์เซ็นต์ จากการคำนวณก่อนปัดเศษ คิดเป็นประมาณ7.89%ของ697รายการที่เหลือก่อนรอบนี้
ทั้ง55ประเมินได้:52มีImageเป็นFirefox,1Defenderและ2PowerShell
สองmatchesคือotrf-empire:1651 query localhost กับotrf-http:83 query WORKSTATION5 จึงเป็นชื่อภายในที่ต้องตรวจบริบท ไม่ใช่หลักฐานexternal C2
53nonmatchesไม่ใช่53TN และ2matchesยังไม่ใช่2TP/FP เพราะpublic labไม่มีindependent labels จึงให้qualityเป็นN/AและFP IDsเป็นnull
3UNKNOWNเดิมยังอยู่จาก4656/4103 ไม่มีUNKNOWNใหม่ในชุดDNSนี้

รายงานอยู่ `output/script-dns-comparison/original-public/before/report.html` และ `after/report.html` พร้อมJSON/comparison.json
[ยังไม่มีกฎรองรับ29กลุ่ม รวม642รายการ](../docs/UNSUPPORTED_LOG_TYPES.md) แยกจาก3UNKNOWNที่sourceรองรับอยู่แล้ว

## 7. ข้อจำกัดและการปรับต่อ

กฎมุ่งvisibilityจากชื่อhostที่กำหนด จึงคาดว่าจะมีnoiseจากautomationปกติ และพลาดrenamed hosts/โปรแกรมอื่นหรือDNSformatที่ยังไม่รองรับได้
ไม่ควรลดFPด้วยการยกเว้นทั้งPowerShellหรือเชื่อชื่อdomainอย่างเดียว ควรใช้approval, script/process identity, parentและnetwork contextที่ตรวจสอบได้
โปรแกรมไม่ได้แก้Sysmon configuration, DNS settingsหรือเรียกnetworkใดจากข้อมูลในLog

อ้างอิง: [Microsoft Sysmon22](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Windows filename/device rules](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)
