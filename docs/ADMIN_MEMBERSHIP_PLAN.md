# บทที่39: Administrators SID ใน logon group context — Security4627

เลือก2จาก10เหตุการณ์ที่เหลือ เติมบริบทกลุ่มสิทธิสูงต่อ4624/4672 เป็นinvestigationcontextlow ไม่ใช่หลักฐานเพิ่มสมาชิกกลุ่มหรือใช้สิทธิจริง

กฎadmin_membership.ymlรับcanonicalSecurityAuditing integer4627 Channel=Security AND GroupMembership|admin_membership=S-1-5-32-544 ใช้group_membership.admin_membership() ตรวจรายการASCIIwrappedSID %{S-1-...} ทั้งหมดด้วยregexfullmatchก่อน แล้วเทียบtokenเต็ม ไม่จับ5440แทน544 ข้อมูลเสีย/หาย/รูปแบบนอกscopeUNKNOWNแม้ChannelFALSE ไม่ทำSIDlookupหรือdirectoryvalidation รูปแบบSIDเป็นrestrictedlexicalsyntaxไม่ยืนยันaccount/groupจริง

report.pyเก็บTargetUserName/SID/Domain/TargetLogonId,GroupMembership,EventIdx/EventCountTotal,LogonType/timeตามต้นฉบับ process_idnullไม่ใช้providerPIDแทน Countersเก็บraw ไม่ตรวจความครบ/reassemble fragments ผลFALSEเฉพาะsegmentไม่ใช่absenceทั้งsession กลุ่มอาจอยู่ในrecordถัดไป ต้องcorrelate4624/4672โดยhost/bootinterval/logonIDอย่างอิสระ ไม่มีgroupoperations/automaticcorrelation/dedup

public3362 covered3352→3354 (99.70%→99.76%),evaluated3320→3322 (98.75%→98.81%),remaining10→8,UNKNOWN32คงเดิม เพิ่ม2/3362=0.05949จุดเปอร์เซ็นต์ ทั้ง2matchและTargetSIDเป็นSYSTEM ไม่มีindependentlabelsจึงqualityN/Aไม่เรียก2TP/2FP ผล31กฎเดิมไม่เปลี่ยน sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedadmin/SYSTEMcontext FNคือdomain-relative512นอกexactBuiltinAdministratorsscope ไม่ตีความdomainidentityจากSIDเอง เป็นQAไม่ใช่productionaccuracy ไม่ใช้tokenlistเป็นหลักฐานeffectiveaccess/elevation/auth

รัน `python -m tools.compare_membership_pack` เพื่อชุดจำลอง หรือเพิ่ม `--public` เมื่อเตรียมpinnedinputsแล้ว เปิดoutput/admin-membership-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูG04–06,FNดูG08,UNKNOWNดูG09–10 มีJSONพร้อมchecks/context/raw/labels

Tests `python -m unittest tests.test_admin_membership -v`;schema/32capเดิมไม่เปลี่ยน ปัจจุบันใช้ครบ32กฎแล้ว ก่อนเพิ่ม33ต้องขยายcapพร้อมทดสอบต่างหาก

อ้างอิง https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4627
