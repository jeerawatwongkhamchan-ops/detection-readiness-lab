# บทที่ 19: WFP5156 และ script-host outbound permit

## 1. เลือกจาก642เหตุการณ์ที่เหลือ

5156มี41รายการพร้อมApplication/Direction จึงเลือกเพิ่มมุมnetworkที่ชั้นfirewallอนุญาต ต่อจากDNS queryในบทก่อน
กลุ่มใหญ่กว่าอย่าง4658/223เป็นhandle-close,800/126ไม่มีcommand payload และ4690/112ยังต้องเชื่อมidentity/handleบริบทเพื่อระบุพฤติกรรมชัดเจน
5158/38บอกการอนุญาตbindในเครื่อง ส่วนSysmon11/25เป็นfile activityอีกมุมหนึ่ง รอบนี้เลือก5156ก่อน

WFP permitไม่เท่ากับcompleted handshake, remote acceptance, data transferหรือC2 จึงใช้สัญญาณระดับlowเพื่อสืบสวนต่อ
ปลายทางภายใน/loopbackและUDPก็อยู่ในscope ไม่ตีความว่าoutboundต้องออกInternetหรือเป็นTCPเสมอไป

## 2. กฎสองเงื่อนไข

[wfp_script_outbound.yml](../rules/wfp_script_outbound.yml) ใช้canonical Microsoft-Windows-Security-Auditing กับEventIDจำนวนเต็ม5156

```yaml
logsource:
  product: windows
  category: wfp_script_outbound
  service: security
detection:
  selection_application:
    Application|wfp_script_host: PowerShell/WSH/HTA
  selection_direction:
    Direction|wfp_direction: Outbound
  condition: selection_application and selection_direction
```

ต้องเป็นexact basenameจากรายการpowershell.exe,pwsh.exe,wscript.exe,cscript.exe,mshta.exe และDirectionขาออก
นี่เป็นfixed profile/operatorของDetlab ไม่ใช่Sigmaเต็มรูปแบบ ฟิลด์ที่จำเป็นคือsource/EventID/Application/Direction
Protocol/address/portsเป็นบริบทดิบ ไม่ใช่predicate จึงไม่สรุปว่าถูกต้องหรือมีpayloadตามportนั้น

## 3. Pythonอ่านnative pathโดยไม่เดาdrive

ใน [wfp_events.py](../detlab/wfp_events.py) ฟังก์ชัน `wfp_script_host()` รองรับbare/drive pathผ่านvalidatorเดิม และเพิ่มnative `\device\harddiskvolumeNN\tail` ที่พบจริงในWFP

1. ใช้regex `NATIVE.fullmatch()` ตรวจprefixและvolume numberแบบASCIIตลอดช่วงที่กำหนด
2. ส่งเฉพาะtailให้ `script_host()` เดิมตรวจcomponent/reserved devices/ADS/dot/empty/control charactersและexact basename
3. มีplaceholder driveภายในเพื่อใช้validatorร่วมกันเท่านั้น ไม่ทำvolume lookupและไม่รายงานplaceholderว่าเป็นdriveต้นฉบับ
4. เก็บApplicationต้นฉบับในcheck/contextครบ และเหตุผลระบุ `no drive mapping`

namespaceที่ไม่รองรับหรือvolume tokenเสียเป็นUNKNOWN เช่นHarddiskVolumeX, Device/MupหรือADS-likepath
กฎDNSเดิมยังไม่รองรับnative pathเหมือนเดิม ไม่เปลี่ยนscopeเดิมโดยเงียบ ๆ
แม้basenameตรงก็ยังไม่พิสูจน์binary authenticity, signerหรือการอนุมัติ

## 4. Directionและรายงาน

`wfp_direction()` รองรับresource tokens %%14593=Outbound, %%14592=Inbound หรือข้อความASCIIOutbound/Inboundแบบไม่สนตัวพิมพ์
ในpinned public inputพบ33คู่%%14593/ข้อความRendered Outboundและ8คู่%%14592/Inbound; โปรแกรมไม่ได้parseMessageเพื่อเดาทิศทางขณะประเมิน
unknown tokens, numeric aliases, localized textหรือtrailing whitespaceเป็นUNKNOWN ไม่แปลงให้ตรงอัตโนมัติ

[detection.py](../detlab/detection.py) เพิ่มsource/profileและเรียกสองoperatorในAND loopเดิม โดยใช้FALSE+UNKNOWN policyเดิม
[report.py](../detlab/report.py) เพิ่มApplication/Direction/Protocol/endpoints/filter/layerเป็นบริบทที่ให้มา และใช้ProcessIdหรือProcessIDตามfieldเดิม ไม่เอาExecutionProcessIDของproviderมาเป็นprocessเจ้าของconnection
ข้อมูลendpointหายไม่ได้ลบหลักฐานApplication/Directionที่ครบ แต่รายงานไม่ยืนยันปลายทาง/portหรือprotocolที่ไม่มีข้อมูล

## 5. FP/FNและชุดจำลอง

[ตัวอย่าง30รายการ](../samples/wfp_script/README.md) ส่งเข้ากฎใหม่17รายการ:16sourceตรง+1sourceไม่ชัด ให้คะแนน11รายการเป็น **TP3/TN4/FP3/FN1** อีก6รายการUNKNOWNไม่เข้าmatrix
FP R04PowerShell loopback healthcheck, R05updaterไปinternal serviceและR06developer network testมีการอนุมัติในscenarioอิสระจากผลกฎ
FN R11เป็นPythonoutboundที่scenarioต้องสืบสวนแต่ไม่อยู่ในhost list ไม่ใช่หลักฐานC2หรือtransferสำเร็จ
TNบางรายการเป็นexecutable-name controls ไม่ใช่ข้อมูลวัดproductionaccuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_wfp_pack
.\.venv\Scripts\python.exe -m unittest tests.test_wfp_script tests.test_wfp_pack -v
```

เปิด `output/wfp-script-comparison/synthetic/after/report.html` เลือกกฎใหม่ กรองFPเปิดR04 เพื่อดูApplicationnativepath/Directionและเหตุผลอนุมัติ
R02แสดงUDP permit และR03ยังmatchได้แม้endpoint/protocolไม่ครบ เพราะเป็นcontextไม่ใช่เงื่อนไข
ดูR14เพื่อเข้าใจUNKNOWNจากDirectiontokenที่ไม่มีmapping

## 6. เทียบpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_wfp_pack --public
node tests/wfp_browser.cjs --public
```

ใช้inputที่เตรียมไว้พร้อมตรวจhash [comparator](../tools/compare_wfp_pack.py) ตรวจว่า11rule snapshotsและผล/labelsเดิมไม่เปลี่ยน

| ตัวชี้วัด | ก่อน11กฎ | หลัง12กฎ |
|---|---:|---:|
| sourceที่มีกฎรองรับ | 2,720 | 2,761 |
| Source coverage | 80.90% | 82.12% |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,717 | 2,758 |
| สัดส่วนประเมินได้ต่อทั้งหมด | 80.81% | 82.03% |
| ยังไม่มีกฎรองรับ | 642 | 601 |
| sourceรองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,849 | 2,890 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 157 | 158 |

เพิ่ม41รายการและประมาณ1.22จุดเปอร์เซ็นต์ทั้งsource/evaluated coverage
ทั้ง41ประเมินได้ กฎใหม่match1รายการคือotrf-empire:1410 ที่บันทึกPowerShell native path, Outbound, Protocol6และ10.10.10.5:80
ข้อมูลนี้เป็นpinned attack-emulation labที่ไม่มีindependent labelรายเหตุการณ์ จึงไม่ถือว่า1TPหรือ1C2 และ40nonmatchesไม่ใช่40TNอัตโนมัติ
qualityยังเป็นN/A/FP IDsnull จำนวนeventไม่เท่ากับจำนวนincident และยังไม่ได้correlateDNS/module/connectionอัตโนมัติ
3UNKNOWNเดิมยังอยู่ ไม่มีUNKNOWNใหม่จาก5156ในชุดนี้

รายงานอยู่ `output/wfp-script-comparison/original-public/before/report.html` และ `after/report.html` พร้อมJSON/comparison.json
[Logที่ยังไม่มีกฎ](../docs/UNSUPPORTED_LOG_TYPES.md) เหลือ28กลุ่ม รวม601รายการ แยกจาก3UNKNOWNที่มีsourceรองรับแล้ว

## 7. ข้อจำกัดและการใช้ต่อ

ไม่ได้ตรวจblocked5157, bind5158, ทุกnetwork API/โปรแกรมหรือทุกnamespace และไม่ตรวจbinaryidentityจากชื่อเพียงอย่างเดียว
หากลดFPให้ตรวจapproval/scriptprovenance/process tree/hash/signerและnetwork context พร้อมทดสอบpositivesก่อนยกเว้น ไม่ควรยกเว้นPowerShellหรือinternal IPทั้งหมด
ไม่มีการแก้firewall/DNSsettings, resolvehostname, querydrive mappingหรือเปิดconnectionจากLog

อ้างอิง: [Microsoft5156และApplicationnative path](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5156)
