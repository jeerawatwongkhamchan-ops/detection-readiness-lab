# บทที่35: Script host สิ้นสุดการทำงาน — Sysmon5

เลือก2เหตุการณ์ที่Imageครบจาก18รายการ เติมปลายtimelineของprocess ใช้เป็นlifecyclecontextระดับlow ไม่ใช่standaloneattackalert

## กฎและPython
script_termination.ymlรับcanonicalMicrosoft-Windows-Sysmon integer5 ตรวจImage|script_host=PowerShell/WSH/HTAเพียงหนึ่งเงื่อนไข ใช้script_hostเดิมสำหรับชื่อเต็ม5ชื่อ powershell.exe/pwsh.exe/wscript.exe/cscript.exe/mshta.exe ไม่จับsubstring และไม่ยืนยันbinaryauthenticity

detection.pyเพิ่มsourcecontract5และTERMINATION_SELECTORSแบบfixed กฎไม่ใช้Security4689แทนกัน ข้อมูลImageผิด/หายเป็นUNKNOWN ชื่ออื่นเป็นFALSE นอกscopeไม่ใช่benignverdict

report.pyเก็บImage/ProcessGuid/ProcessId/RuleNameตามต้นฉบับ PIDขาดไม่ใช้providerPIDแทน Optionalcontextขาดไม่ทำให้Imageที่ครบประเมินไม่ได้ Event5ไม่ระบุkiller/forcedtermination/exitstatus/tasksuccess/auth จึงต้องcorrelatecreationด้วยProcessGuid+host/timeอย่างอิสระ ไม่มีdurationcalculation/automaticcorrelation/deduplication/processlookup/terminationoperations

## ผลก่อนหลัง
public3362 covered3344→3346 (99.46%→99.52%),evaluated3312→3314 (98.51%→98.57%),remaining18→16,UNKNOWN32ไม่เปลี่ยน เพิ่ม2/3362=0.05949จุดเปอร์เซ็นต์ WScript1match/Whoami1nonmatch ทั้งคู่ไม่มีindependentlabelsจึงpublicqualityN/A ไม่เรียก1TP/1TN ผล27กฎเดิมไม่เปลี่ยน Sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedmanagement/developer/diagnosticcompletion FNคือPythonoutsidehostsubset เป็นQAไม่ใช่productionaccuracy Ordinaryterminationเข้ากฎได้มาก จึงต้องดูindependentapprovalก่อนแจ้งเตือน

รัน `python -m tools.compare_termination_pack` เพื่อชุดจำลอง หรือเพิ่ม `--public` เมื่อเตรียมpinnedinputsแล้ว เปิดoutput/termination-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูT04–06,FNดูT08,UNKNOWNดูT09–10 JSONมีหลักฐานรายเงื่อนไข/context/raw/labelsสำหรับโปรแกรมอื่น

Tests `python -m unittest tests.test_script_termination -v`;schema/32capเดิมไม่เปลี่ยน

อ้างอิง https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon Event5ProcessTerminated
