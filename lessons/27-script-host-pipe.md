# บทที่27: Script host เชื่อมต่อnamed pipe

เพิ่มกฎที่20จากSysmon18จำนวน5รายการ กลุ่มใหญ่4658/800/4690ยังต้องเชื่อมบริบทหรือขาดpayload และPowerShell600ไม่มีstructured fieldsที่ต้องการ จึงเลือกสัญญาณIPCที่ตรวจได้จากหลักฐานตรงก่อน

## กฎสามเงื่อนไข

[script_host_pipe.yml](../rules/script_host_pipe.yml) ใช้canonicalSysmonและEventID18แบบinteger:

1. Image basenameตรงpowershell.exe/pwsh.exe/wscript.exe/cscript.exe/mshta.exe ใช้ตัวตรวจเดิม ไม่ยืนยันbinary identityจากชื่อ
2. PipeNameเป็นชื่อที่รองรับ: backslashหนึ่งตัวนำหน้า ตามด้วยASCII letters/digits/underscore/dot/braces/hyphen แยกcomponentได้ แต่ห้ามcomponentว่างหรือจุดล้วน เป็นsubsetที่ประกาศ ไม่ใช่ชื่อpipeWindowsทุกแบบ
3. EventTypeตรงConnectPipe

ทั้งสามเป็นAND หากมีUNKNOWNจะไม่สรุปmatch รวมFALSE+UNKNOWN โปรแกรมไม่เปิดpipeหรือเชื่อมต่อจริง

## Pythonทีละส่วน

[pipe_events.py](../detlab/pipe_events.py) ใช้regex fullmatchตรวจทั้งค่า จากนั้นsplitด้วยbackslashเพื่อตรวจdot components คืน(True,reason)เมื่ออ่านชื่อได้ หรือ(None,reason)เมื่อไม่รองรับ ไม่ใช้substringและไม่HTML-decodeค่า
[detection.py](../detlab/detection.py) เพิ่มsource/selectors/operatorและfixed validation ส่วน[report.py](../detlab/report.py) เก็บImage/PipeName/EventType/ProcessGuidตามต้นฉบับ พร้อมคำแนะนำตรวจpeer/process/approvalต่อ

| ตัวอย่าง | ผล |
|---|---|
| powershell.exe + \example.pipe + ConnectPipe | match |
| wmiprvse.exe + \wkssvc + ConnectPipe | ไม่match: callerนอกscope |
| script host + &lt;Anonymous Pipe&gt; | UNKNOWN: ไม่มีชื่อnamed pipeที่ยืนยันได้ |
| ชื่อUnicode/alias \\.\pipe\example | UNKNOWN: อยู่นอกsubset ไม่เดาหรือแก้ให้ |
| ไม่มีPipeNameแม้callerไม่ตรง | UNKNOWNตามpolicyข้อมูลไม่ครบ |

Event18บอกการเชื่อมต่อpipe ไม่พิสูจน์peer identity, impersonation, transferหรือC2 ตามขอบเขต[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## ผลpublicเดิม3,362รายการ

| ตัวชี้วัด | ก่อน19 | หลัง20 |
|---|---:|---:|
| มีกฎรองรับ | 2,866 (85.25%) | 2,871 (85.40%) |
| ประเมินได้ | 2,863 (85.16%) | 2,867 (85.28%) |
| ไม่มีกฎรองรับ | 496 | 491 |
| รองรับแต่UNKNOWN | 3 | 4 |
| คู่event–rule | 2,995 | 3,000 |
| matched events | 179 | 179 |

เพิ่มsource coverage5 แต่ประเมินเพิ่ม4:4non-script callersมีชื่อwkssvc/srvsvcจึงให้ผลไม่match ส่วนPowerShellotrf-empire:1818เก็บข้อความ`&lt;Anonymous Pipe&gt;`จึงUNKNOWN ไม่เปลี่ยนplaceholderเป็นชื่อจริง
ไม่มีlabelอิสระ จึงไม่เรียก4nonmatchesว่าTN และ0matchไม่แปลว่าFPR0 publicqualityยังN/A ข้อมูลเป็นpublic attack-emulation lab ไม่ใช่incidentจริงขององค์กร

## ชุดจำลองและวิธีใช้

[38ตัวอย่าง](../samples/script_pipe/README.md) กฎใหม่route17:16sourceตรง+1sourceUNKNOWN ประเมิน11 ให้TP3/TN4/FP3/FN1 อีก6UNKNOWNไม่เข้าmatrix
FP I04–I06คือmanagement IPC/developer/diagnosticsที่อนุมัติ FN I11คือPythonIPCที่ไม่ได้อนุมัติแต่นอกhost list บางTNเป็นparsercontrols; fixtureนี้ไม่ใช่production accuracy

```powershell
.\.venv\Scripts\python.exe -m tools.compare_pipe_pack --public
.\.venv\Scripts\python.exe -m unittest tests.test_script_pipe tests.test_pipe_pack -v
```

เปิดoutput/script-pipe-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPเปิดI04–I06 ดูlabelกับสามpredicate แล้วดูI14สำหรับanonymousUNKNOWN
publicafterเลือกกฎใหม่และกรองInsufficient dataเพื่อดูPowerShellplaceholderต้นฉบับ HTMLอ่านหลักฐานและJSONเก็บraw/checks/context/labels/hashให้โปรแกรมอื่นใช้ต่อ
ดู[ชนิดที่เหลือ491รายการ](../docs/UNSUPPORTED_LOG_TYPES.md) ก่อนทำexceptionให้ตรวจprocess/peer/approval ไม่ตัดสินภัยจากชื่อpipeหรือscript hostลำพัง
