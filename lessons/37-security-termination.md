# บทที่37: Security4689 script host สิ้นสุดการทำงาน

เลือก2เหตุการณ์ที่ข้อมูลProcessNameครบจาก14ที่เหลือ รองรับSecurityAuditโดยไม่ต้องมีSysmon5 ใช้เป็นlifecyclecontextlowไม่ใช่standaloneattackalert ข้อมูลต่างproviderอาจกล่าวถึงprocessเดียวกัน ไม่เพิ่มincidentcountอัตโนมัติ

## กฎและPython
security_script_termination.ymlรับcanonicalMicrosoft-Windows-Security-Auditing integer4689 Channel=Security AND ProcessName|script_host=PowerShell/WSH/HTA ใช้ตัวตรวจชื่อเต็ม5ชื่อเดิม ไม่จับsubstring ไม่ยืนยันbinaryidentity ProcessNameหาย/เสียUNKNOWNไม่ใช้Imagefallback รวมถึงFALSE+UNKNOWNไม่ตัดสินnegative

detection.pyเพิ่มsourcecontractและfixedselectorpair โดยแยกจากSysmon5และSecurity4688 report.pyเก็บProcessName/ProcessId/Status/SubjectSID/name/domain/logonID/channel/timeตามต้นฉบับ ProcessIdหายไม่ใช้ExecutionProcessIDแทน Statusเป็นexitcodeที่ความหมายขึ้นกับapplication ไม่สรุปtasksuccessหรือauthorizationจาก0x0 ไม่ระบุkiller/forcedterminationหรือทำprocessoperations

## ผลpublic3362
covered3348→3350 (99.58%→99.64%),evaluated3316→3318 (98.63%→98.69%),remaining14→12,UNKNOWN32คงเดิม เพิ่ม2/3362=0.05949จุดเปอร์เซ็นต์ WScript1match/Whoami1nonmatch ทั้งสองStatus0x0 ไม่มีindependentlabelsจึงqualityN/A ไม่ใช่1TP/1TN และไม่ยืนยัน2incidentใหม่ ผล29กฎเดิมไม่เปลี่ยน sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedadmin/developer/diagnosticexits FNคือPythonoutsidehostsubset ทุกscenarioมีStatus0x0โดยไม่ได้ใช้เป็นคำตอบauthorization เป็นQAไม่ใช่productionaccuracy

รัน `python -m tools.compare_security_termination_pack` เพื่อชุดจำลอง หรือเพิ่ม `--public` ด้วยpinnedinputsที่เตรียมไว้ เปิดoutput/security-termination-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูX04–06,FNดูX08,UNKNOWNดูX09–10 มีJSONหลักฐานรายเงื่อนไข/context/raw/labels

Tests `python -m unittest tests.test_security_termination -v`;schema/32capเดิมไม่เปลี่ยน ไม่มีautomaticcorrelation/dedup/durationcalculation/processlookup/termination

อ้างอิง https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4689
