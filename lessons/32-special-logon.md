# บทที่32: สิทธิพิเศษของ logon session ใหม่ — Security4672

เลือก2เหตุการณ์จาก28รายการ ใช้สืบสวนบัญชีสิทธิสูง กฎนี้ไม่ตรวจtokenenablementแบบ4703 และไม่ใช่หลักฐานpolicychange/actualuse/elevation/unauthorizedaccess

## กฎและPython
special_logon.ymlรับcanonicalMicrosoft-Windows-Security-Auditing integer4672; Channelต้องSecurity AND PrivilegeListมีอย่างน้อยหนึ่งชื่อในชุด13สิทธิพิเศษตามเอกสารMicrosoft ชุดคือMONITOREDเดิม10ชื่อบวกSeSecurityPrivilege/SeAuditPrivilege/SeEnableDelegationPrivilege ไม่เปลี่ยน4703เดิม

token_privileges.privilege_assigned()เรียกprivilege_tokens(value,'PrivilegeList')เพื่อตรวจทุกtokenก่อน แล้วแปลงเป็นsetlowercaseและเทียบชื่อเต็ม ไม่มีsubstringmatch ข้อมูลผิดชนิด/ว่าง/malformedเป็นUNKNOWN standalonehyphenเป็นFALSEและชื่อสิทธิที่ไม่อยู่ในชุดเป็นFALSE ไม่ใช้EnabledPrivilegeList/Messageแทน ไม่ยกเว้นSYSTEMอัตโนมัติ

report.pyเก็บsubjectSID/name/domain/logonID,PrivilegeList,channel/audit/timeตามต้นฉบับ process_idเป็นnullเพราะeventนี้เป็นlogoncontextไม่ใช่actorprocess ไม่ใช้ExecutionProcessIDแทน เชื่อม4624/4703ด้วยhost/time/logonIDอย่างอิสระ โปรแกรมไม่correlateให้อัตโนมัติหรือแก้ไขบัญชี/token

## ผลก่อนและหลัง
public3362: covered3334→3336 (99.17%→99.23%), evaluated3303→3305 (98.25%→98.30%),remaining28→26,UNKNOWN31คงเดิม เพิ่ม2/3362=0.05949จุดเปอร์เซ็นต์ ทั้ง2เข้าเงื่อนไขแต่ไม่มีindependentlabelsจึงqualityN/A ไม่ใช่2TPหรือ2FP ผล24กฎเดิมไม่เปลี่ยน sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10:TP3/TN1/FP3/FN1 อีก2UNKNOWNไม่ให้คะแนน FPคือapprovedSYSTEM/backup/adminlogons;FNคือindependenttargetที่สิทธิอยู่นอกmonitoredsubset ไม่ใช้ชุดจำลองนี้อ้างproductionaccuracy

## ใช้และอ่านรายงาน
รัน `python -m tools.compare_logon_pack` จากcheckoutเพื่อชุดจำลอง หรือเพิ่ม `--public` เมื่อเตรียมpinnedpublicinputsแล้ว เปิดoutput/special-logon-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPดูL04–06,FNดูL08,UNKNOWNดูL09–10 รายงานpublicมี2matchesและJSONสำหรับโปรแกรมอื่น

Tests: `python -m unittest tests.test_special_logon -v` และfullsuite เพดาน32กฎ/JSONschemaเดิมไม่เปลี่ยน

อ้างอิง https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672
