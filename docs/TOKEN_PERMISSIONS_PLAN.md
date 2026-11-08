# บทที่40: เพดาน64กฎ และ Token object permissions changed

ขยายdetlab.pack.MAX_RULESจาก32เป็น64 ทดสอบ33/64ผ่าน,0/65ปฏิเสธ,duplicateIDยังปฏิเสธ,64childHTML/JSON/linkครบ และper-rulelabelsยังแยกกัน กฎจำลอง64ตรวจeventเดียวต้องcovered1/evaluated1/pairs64 ไม่ใช่coverage64 รักษารายงานcapacity32เดิมและเพิ่มcapacity64

เลือกSecurity4670จาก8รายการที่เหลือชนิดละ1รายการ ตรวจChannel=Security AND ObjectType=Token โดยcanonicalSecurityAuditing integer4670 ใช้equalsเดิมและfixedprofileใหม่ ข้อมูลผิด/หายUNKNOWN File/Keyนอกscope ไม่จับprocessชื่อsvchostเป็นexemption

report.pyเก็บProcessName/ProcessId/HandleId/SubjectLogonId/ObjectName/OldSd/NewSdตามต้นฉบับ ProcessIdหายไม่ใช้providerPIDแทน Descriptorเป็นoptionalrawcontext ไม่parse/validate/diffSDDLหรือคำนวณeffectiveaccess Event4670บอกpermissionchangeของobject ไม่ใช่4703tokenprivilegeenablement ไม่ยืนยันescalation/tokentheft/auth ObjectName'-'ไม่ใช่resolvedowner ไม่มีACL/tokenoperations/SIDlookup/correlation

public3362 covered3354→3355 (99.76%→99.79%),evaluated3322→3323 (98.81%→98.84%),remaining8→7,UNKNOWN32คงเดิม เพิ่ม1/3362=0.02974จุดเปอร์เซ็นต์ 1matchProcessName=svchost.exe/ObjectTypeToken/OldSdNewSdต่างข้อความ แต่ไม่มีindependentlabelจึงqualityN/Aไม่เรียกTP/FP ผล32กฎเดิมไม่เปลี่ยน และcapexpansionอย่างเดียวไม่เพิ่มcoverage Sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedservice/admin/diagnostics FNคือKeypermissionchangeนอกTokenscope เป็นQAไม่ใช่productionaccuracy

รัน `python -m tools.compare_permissions_pack` หรือเพิ่ม `--public` เมื่อเตรียมpinnedinputs เปิดoutput/token-permissions-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูD04–06,FNดูD08,UNKNOWNดูD09–10 อ่านOldSd/NewSdดิบ มีJSONให้โปรแกรมอื่นใช้ต่อ

รันทดสอบ `python -m unittest tests.test_pack_capacity tests.test_token_permissions -v`;ตัวอย่าง64กฎ `python -m tests.make_capacity_fixtures` เปิดoutput/capacity64/report.html ข้อมูลนี้ใช้ทดสอบcapacity ไม่ใช่64พฤติกรรมตรวจจับที่แตกต่าง

อ้างอิง https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4670
