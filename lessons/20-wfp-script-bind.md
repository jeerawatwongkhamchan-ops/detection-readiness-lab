# บทที่ 20: WFP5158 และ wildcard bind ของ script host

## 1. เลือกจาก601เหตุการณ์ที่เหลือ

5158มี38รายการพร้อมApplication/SourceAddress จึงเลือกเพิ่มหลักฐานการใช้local socketก่อนหรือระหว่างnetwork activity
กลุ่มใหญ่กว่าอย่าง4658/223เป็นhandle-close,800/126ไม่มีcommand payload และ4690/112ต้องเชื่อมobject/identityบริบทเพิ่มเติมจึงจะเลือกพฤติกรรมที่ชัดเจนได้
5158ต่างจาก5156ในบทก่อน: บอกการอนุญาตbindกับlocal port ไม่ได้บอกทิศทางconnectionหรือปลายทางremote
wildcard bindก็ไม่พิสูจน์ว่ามีlistenerหรือเข้าถึงได้จากภายนอก เพราะclientที่เตรียมconnectขาออกก็อาจbindlocal socketเช่นกัน

## 2. กฎสองเงื่อนไข

[wfp_script_bind.yml](../rules/wfp_script_bind.yml) ใช้canonical Microsoft-Windows-Security-Auditing และEventIDจำนวนเต็ม5158

```yaml
logsource:
  product: windows
  category: wfp_script_bind
  service: security
detection:
  selection_application:
    Application|wfp_script_host: PowerShell/WSH/HTA
  selection_address:
    SourceAddress|wildcard_bind: Unspecified
  condition: selection_application and selection_address
```

ต้องเป็นbasenameในรายการpowershell.exe,pwsh.exe,wscript.exe,cscript.exe,mshta.exe และSourceAddressเป็นunspecified IPv4/IPv6
สัญญาณระดับlowสำหรับสืบสวนต่อ ไม่ใช่C2 verdict และเป็นfixed Detlab profile ไม่ใช่Sigmaเต็มรูปแบบ
SourcePort/Protocolเป็นบริบทดิบ ไม่ใช่predicate จึงยังmatchได้เมื่อไม่มีสองฟิลด์นี้ โดยไม่ยืนยันค่าที่ไม่มีข้อมูล

## 3. Pythonอ่านIPโดยไม่lookup

เพิ่ม `wildcard_bind()` ใน [wfp_events.py](../detlab/wfp_events.py) ใช้stdlib `ipaddress.ip_address()`

1. รับเฉพาะstringที่engineตรวจชนิดแล้ว ไม่แปลงinteger/booleanให้เป็นIP
2. ถ้ามีscope IDเช่น::%1 ให้UNKNOWN เพราะขาดinterface mapping
3. parserอ่านIP literalโดยไม่resolvehostnameหรือแก้รูปแบบ เช่นURL, CIDR, brackets, whitespaceและIPv4leadingzero
4. `is_unspecified` ตรวจ0.0.0.0และ::รวมIPv6แบบexpanded
5. แยกIPv4-mapped addressesออกอย่างชัดเจน เพราะความหมายpropertyบางส่วนอาจต่างตามPythonversion; contractนี้ไม่รวม::ffff:0.0.0.0
6. คืน `(ผล, เหตุผล)` โดยเก็บaddressต้นฉบับในรายงาน ไม่แทนด้วยcanonicalized string

| SourceAddress | ผล |
|---|---|
| `0.0.0.0` | TRUE |
| `::` หรือ `0:0:0:0:0:0:0:0` | TRUE |
| `127.0.0.1`, `::1`, concrete interface IP | FALSE: ไม่ใช่wildcardตามscope |
| `::ffff:0.0.0.0` | FALSE: mapped formอยู่นอกcontractนี้ |
| `::%1`, `localhost`, `[::]`, IPที่เสีย | UNKNOWN |

`wfp_script_host()` ใช้validatorเดิมร่วมกัน รองรับnative device-volume pathโดยไม่เดาdriveและไม่ยืนยันbinary identityจากชื่อไฟล์
กฎDNSและ5156เดิมไม่เปลี่ยนscopeหรือข้อความevidence

## 4. Engineและบริบท

[detection.py](../detlab/detection.py) เพิ่มsource/profile/operatorใหม่ ใช้ANDและFALSE+UNKNOWN policyเดิม ดังนั้นappที่ไม่ตรงกับIPที่อ่านไม่ได้ก็ยังUNKNOWN
[report.py](../detlab/report.py) เพิ่มApplication, SourceAddress, local SourcePort, Protocol, process/filter/layer fieldsตามที่ให้มา
ไม่เพิ่มDirectionหรือremote endpointจาก5156โดยเดาเอง และไม่ใช้ExecutionProcessIDของproviderเป็นprocessเจ้าของsocket
รายงานแนะนำให้ตรวจidentity/approval/socket-listener evidenceและ5156เพิ่ม โดยยังไม่correlateให้อัตโนมัติ

## 5. FP/FNและชุดจำลอง

[ตัวอย่าง31รายการ](../samples/wfp_bind/README.md) ส่งเข้ากฎใหม่17รายการ:16sourceตรง+1sourceไม่ชัด ให้คะแนน11รายการเป็น **TP3/TN4/FP3/FN1** อีก6UNKNOWNไม่เข้าmatrix
FP L04client healthcheck, L05updater clientและL06developer testได้รับอนุมัติในscenarioให้ใช้wildcard bind จึงตรงพฤติกรรมแต่ไม่ใช่งานไม่ได้รับอนุญาต
FN L11เป็นPython bindที่scenarioต้องตรวจแต่นอกรายการscript hosts ไม่ใช่หลักฐานว่ารับconnectionหรือเป็นC2แล้ว
TNบางรายการเป็นpath/name controls ไม่ใช่ข้อมูลวัดproductionaccuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_bind_pack
.\.venv\Scripts\python.exe -m unittest tests.test_wfp_bind tests.test_bind_pack -v
```

เปิด `output/wfp-bind-comparison/synthetic/after/report.html` เลือกกฎใหม่ กรองFPเปิดL04 แล้วอ่านเหตุผลอนุมัติกับสองpredicate
L02แสดงIPv6expandedเดิมและUDP ส่วนL03ยังmatchได้แม้local port/protocolไม่มีข้อมูล
ดูL14/L15เพื่อเข้าใจUNKNOWNจากscope IDและhostname

## 6. ผลpublic labเดิม3,362รายการ

```powershell
.\.venv\Scripts\python.exe -m tools.compare_bind_pack --public
node tests/bind_browser.cjs --public
```

ใช้inputเดิมที่เตรียมไว้พร้อมตรวจhash [comparator](../tools/compare_bind_pack.py) ยืนยันว่า12rule snapshotsและผล/labelsเดิมไม่เปลี่ยน

| ตัวชี้วัด | ก่อน12กฎ | หลัง13กฎ |
|---|---:|---:|
| sourceที่มีกฎรองรับ | 2,761 | 2,799 |
| Source coverage | 82.12% | 83.25% |
| เหตุการณ์ไม่ซ้ำที่ประเมินได้ | 2,758 | 2,796 |
| สัดส่วนประเมินได้ต่อทั้งหมด | 82.03% | 83.16% |
| ยังไม่มีกฎรองรับ | 601 | 563 |
| sourceรองรับแต่ยังUNKNOWN | 3 | 3 |
| คู่event–rule | 2,890 | 2,928 |
| เหตุการณ์ไม่ซ้ำที่matchอย่างน้อยหนึ่งกฎ | 158 | 159 |

เพิ่ม38รายการและประมาณ1.13จุดเปอร์เซ็นต์ ทั้ง38ประเมินได้ กฎใหม่match1รายการotrf-empire:1409 ที่บันทึกPowerShell native pathกับ0.0.0.0:50699/Protocol6
portนี้ไม่ได้พิสูจน์ว่าเป็นserver/listener อาจเป็นclientlocal bindก่อนconnectขาออก และไม่ถือเป็นautomatic pairกับ5156แม้ข้อมูลใกล้เคียง
public dataเป็นattack-emulation lab ไม่มีindependent labels จึงไม่จัด1matchเป็นTP/FP และ37nonmatchesไม่เป็นTNโดยอัตโนมัติ qualityเป็นN/AและFP IDsnull
3UNKNOWNเดิมยังอยู่ ไม่มีUNKNOWNใหม่จาก5158ในชุดนี้

รายงานอยู่ `output/wfp-bind-comparison/original-public/before/report.html` และ `after/report.html` พร้อมJSON/comparison.json
[Logที่ยังไม่มีกฎ](../docs/UNSUPPORTED_LOG_TYPES.md) เหลือ27กลุ่ม รวม563รายการ แยกจาก3UNKNOWNที่sourceรองรับแล้ว

## 7. ข้อจำกัดและการปรับต่อ

ไม่ตรวจทุกโปรแกรม, concrete-address/loopback-only bindหรือทุกnamespace และไม่ตรวจ5159blockedbind/5154listenด้วยกฎนี้
หากลดFPต้องดูapproval, script/processidentity, parent, actualsocket/listenerstateและnetworkevidence ไม่ยกเว้นจากชื่อPowerShellหรือหมายเลขportอย่างเดียว
ไม่มีการสร้างsocket/bind, resolveIP/hostname, querydriveหรือเปลี่ยนfirewallจากข้อมูลLog

อ้างอิง: [Microsoft5158และlocal bind](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5158)
