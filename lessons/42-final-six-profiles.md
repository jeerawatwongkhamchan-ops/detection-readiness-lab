# บทที่42: ปิดช่องว่าง6ชนิดสุดท้ายอย่างมีข้อจำกัด

เพิ่ม6fixedprofiles (กฎ35–40): engine_ready_encoded400ตรวจEnglishNone→Available+uniqueHostApplicationที่มีencodedstartup, console_start40961ตรวจOperational+exactEnglishstart, console_ready40962ตรวจOperational+exactEnglishready (ไม่ใช่exit), powershell_ipc53504ตรวจOperational+IPCthreadliteral, wmi_provider_start5857ตรวจWMIOperational+provider-startliteral (ไม่ใช่persistence), tcp_wildcard_listen5154ตรวจSecurity+wildcardIP+typedTCP6+nonzeroUInt16port

final_profiles.pyเก็บsourcecontractและfixedselectorแต่ละชนิด detection.pyใช้contractเฉพาะรายการนี้และปฏิเสธการเปลี่ยนpredicate บางกฎใช้literalEnglishรวมuntrustedtextจึงมีFPและไม่รองรับทุกlocale Engine400ปฏิเสธduplicate/bareCR/NUL/headerstateinconsistent ไม่decode/execute HostApplication สามารถอ้างถึงhostเดียวกับ600/800ได้ ไม่ใช่incidentใหม่

report.pyเก็บrawmessage/activity/param1/param2/providerPIDแยกจากactorPID ไม่อนุมานidentity WFPApplicationSystem/PID4ไม่mapเป็นPowerShellหรือHTTPserver port8000ไม่ยืนยันHTTP Wildcardlistenpermissionไม่ยืนยันexternalreachability/clientconnection/transfer WMIresultcode/ProviderPathไม่ถูกdecodeหรือtrust ไม่มีOS/network/pipe/scriptoperationsหรือautomaticcorrelation/dedup

ผลpublic3362: covered3356→3362 (99.82%→100%),evaluated3324→3330 (98.87%→99.05%),unsupported6→0,UNKNOWN32คงเดิม เพิ่ม6/3362=0.17846จุดเปอร์เซ็นต์ ทั้ง6unscoredmatchesไม่มีindependentlabelsจึงpublicTP/FP=N/A sourcecoverage100%ไม่ใช่threatdetection100%และยังมี32recordsประเมินไม่ครบ ผล34กฎเดิมไม่เปลี่ยน

ชุดจำลองแต่ละprofile5events:TP1/TN1/FP1/FN1/UNKNOWN1 กำหนดauthorization/investigationtargetอย่างอิสระ ไม่ใช่productionbenchmark Englishconsole/IPC/WMIปกติและapprovedlistenerเป็นFPได้ Engineplainstartupแทนencodedและพฤติกรรมนอกfixedscopeเป็นFN ก่อนexceptionต้องมีหลักฐานอิสระ

รัน `python -m tools.compare_final_pack` หรือเพิ่ม `--public` เมื่อเตรียมpinnedinputs เปิดoutput/final-profiles-comparison/synthetic/after/report.html เลือก6กฎท้ายแล้วกรองFP/FN/UNKNOWN มีJSONคู่กัน Comparatormulti-addตรวจsnapshot/events/hash/ผลsharedrulesและlabelsคงเดิม

Tests `python -m unittest tests.test_final_profiles -v`;เพดาน64/schemaเดิมไม่เปลี่ยน ชุดสาธารณะเป็นlab/emulationไม่ใช่incidentproduction

แหล่งอ้างอิง Microsoft: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_eventlogs?view=powershell-5.1 และ https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/troubleshoot-wmi-high-cpu-issues และ https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-filtering-platform-connection
