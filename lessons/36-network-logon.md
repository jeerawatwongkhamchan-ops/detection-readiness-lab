# บทที่36: Successful Network logon type3 — Security4624

เลือก2เหตุการณ์จาก16ที่เหลือ เติมsessioncontextเชื่อม4672ได้โดยTargetLogonId+host/timeอย่างอิสระ ทั้งสองpublicIP=::1/SYSTEMSIDจึงไม่อนุมานremoteorigin/lateralmovement กฎlowสำหรับinvestigationvisibilityไม่ใช่standaloneattackalert

## กฎและPython
network_logon.ymlรับcanonicalMicrosoft-Windows-Security-Auditing integer4624 Channel=Security AND LogonType|network_logon=Network3

logon_events.network_logon()รับactualintuint32หรือcanonicalASCIIdecimalstring ตรวจboolก่อนเพราะPythonboolเป็นsubclassของint ใช้type(value)is intและregexfullmatchห้ามwhitespace/leadingzero/float/negative/overflow แล้วตรวจค่าเท่ากับ3 ชนิดอื่นที่เป็นuint32เป็นFALSE(outofscopeไม่ใช่benignverdict) ค่าเสีย/หายUNKNOWNแม้ChannelFALSE ไม่ใช้Messagefallback

report.pyเก็บTargetUserName/SID/Domain/TargetLogonIdแยกSubjectUserName/SubjectLogonId พร้อมIP/port/authpackage/ElevatedToken/workstationตามต้นฉบับ ไม่decode%%1842หรือค้นIP ไม่แทนProcessIdที่หายด้วยproviderPID Missingoptionalendpoint/accountcontextไม่ทำให้LogonTypeที่ครบตัดสินไม่ได้ แต่ต้องตามหลักฐานเพิ่มก่อนสรุปidentity/auth

## ผลpublic3362
covered3346→3348 (99.52%→99.58%),evaluated3314→3316 (98.57%→98.63%),remaining16→14,UNKNOWN32คงเดิม เพิ่ม2/3362=0.05949จุดเปอร์เซ็นต์ ทั้ง2matchเป็นtype3/IP::1/SIDS-1-5-18 ไม่มีindependentlabelsจึงqualityN/Aไม่เรียก2TPหรือ2FP Ordinaryservice/loopbackเข้ากฎได้มาก ไม่ใช้SYSTEM/IPเป็นexemption ผล28กฎเดิมไม่เปลี่ยน Sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedloopback/service/adminlogons FNคือRemoteInteractive10นอกNetwork3scope เป็นQAไม่ใช่productionaccuracy Successfulsessionไม่ยืนยันapplicationaccess/authorization/lateralmovement

รัน `python -m tools.compare_network_logon_pack` เพื่อชุดจำลอง หรือเพิ่ม `--public` เมื่อเตรียมpinnedinputsแล้ว เปิดoutput/network-logon-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูA04–06,FNดูA08,UNKNOWNดูA09–10 มีJSONเก็บchecks/context/raw/labelsสำหรับโปรแกรมอื่น

Tests `python -m unittest tests.test_network_logon -v`;schema/32capเดิมไม่เปลี่ยน ไม่มีการauthenticate/networkoperationsหรือautomaticcorrelation/deduplication

อ้างอิง https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
