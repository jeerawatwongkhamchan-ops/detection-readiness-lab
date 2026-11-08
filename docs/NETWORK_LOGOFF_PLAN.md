# บทที่38: Network logon session สิ้นสุด — Security4634

เลือก2รายการจาก12ที่เหลือ เติมปลายsessiontimelineของ4624/4672 ใช้investigationcontextlow ไม่ใช่standaloneattackalert

กฎnetwork_logoff.ymlรับcanonicalMicrosoft-Windows-Security-Auditing integer4634 Channel=Security AND LogonType|network_logon=Network3 ใช้ตัวตรวจuint32/canonicalASCIIdecimalเดิมของ4624 int3/string3TRUE ชนิดอื่นที่ถูกต้องFALSE ข้อมูลผิดชนิด/leadingzero/whitespace/bool/float/negative/overflowUNKNOWN รวมถึงFALSE+UNKNOWNไม่ตัดสินnegative ไม่ใช้Messagefallback

detection.pyแยกsourcecontract/categoryจาก4624แต่ใช้selectorsและfixedvalidationเดิม ไม่เปลี่ยนผลกฎเก่า report.pyเก็บTargetUserName/SID/Domain/TargetLogonId/timeตามต้นฉบับ process_idnullไม่เอาproviderPIDมาเป็นactor ไม่ใช้IP/identityจากeventอื่นมาเติม

4634บอกsessionสิ้นสุด ไม่ใช่4647userinitiatedlogoff ไม่ยืนยันว่าทุกsessionของบัญชีปิดแล้ว/tasksuccess/auth ต้องcorrelate4624โดยhost+bootinterval+logonIDอย่างอิสระเพราะIDอาจใช้ซ้ำหลังreboot ไม่มีdurationcalculation/correlation/dedup/sessionterminationoperation

ผลpublic3362 covered3350→3352 (99.64%→99.70%),evaluated3318→3320 (98.69%→98.75%),remaining12→10,UNKNOWN32คงเดิม เพิ่ม2/3362=0.05949จุดเปอร์เซ็นต์ ทั้ง2matchtype3/SYSTEMSID แต่ไม่มีindependentlabelsจึงqualityN/A ไม่เรียก2TP/2FP ผล30กฎเดิมไม่เปลี่ยน sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedservice/adminsessionends FNคือRemoteInteractive10นอกscope เป็นQAไม่ใช่productionaccuracy

รัน `python -m tools.compare_logoff_pack` เพื่อชุดจำลอง หรือเพิ่ม `--public` เมื่อเตรียมpinnedinputsแล้ว เปิดoutput/network-logoff-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูA04–06,FNดูA08,UNKNOWNดูA09–10 มีJSONพร้อมchecks/context/raw/labels

Tests `python -m unittest tests.test_network_logoff -v`;schema/32capเดิมไม่เปลี่ยน

อ้างอิง https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634
