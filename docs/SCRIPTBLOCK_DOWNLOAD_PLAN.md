# บทที่41: WebClient + DownloadData markers ใน ScriptBlock4104

เลือก1จาก7ที่เหลือชนิดละ1 เพิ่มมุมเนื้อหาสคริปต์ ไม่ใช่หลักฐานdownloadsuccessหรือmaliciousintent

scriptblock_download.ymlรับcanonicalMicrosoft-Windows-PowerShell integer4104 ScriptBlockTextcontainsSystem.Net.WebClient AND containsDownloadData ใช้containsเดิมcase-insensitive ไม่มีAST/token/invocationvalidation จึงcomments/quotedtext/substringก็matchได้ ไม่ถอดobfuscation/Base64/HTMLและไม่รันข้อความ

detection.pyเพิ่มfixedprofileสองpredicateที่อ่านfieldเดียว requiredfieldsdeduplicateScriptBlockText ข้อมูลหาย/ผิดชนิด/emptyUNKNOWN ไม่ใช้Messagefallback report.pyเก็บrawScriptBlockText,ScriptBlockId,Path,MessageNumber/Total,process_idnullไม่ใช้providerPIDแทน Countersเป็นrawcontextไม่ยืนยันcompleteness/reassemble ผลnonmatchเฉพาะfragmentไม่ใช่absenceทั้งสคริปต์

public3362 covered3355→3356 (99.79%→99.82%),evaluated3323→3324 (98.84%→98.87%),remaining7→6,UNKNOWN32คงเดิม เพิ่ม1/3362=0.02974จุดเปอร์เซ็นต์ 1matchotrf-empire918 แม้caseobfuscationแต่สองliteralยังอยู่ ไม่สรุปการรัน/ดาวน์โหลดสำเร็จ ไม่มีindependentlabelsจึงqualityN/A ผล33กฎเดิมไม่เปลี่ยน sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedupdater/diagnostic/documentation ส่วนFNคือชื่อmethodแบ่งเป็นDownload+Data เป็นQAไม่ใช่productionaccuracy Positiveของliteralไม่ได้ยืนยันAPIinvocationและการเปลี่ยนเป็นregex/ASTในอนาคตต้องมีregressionsเพิ่มเติม

รัน `python -m tools.compare_scriptblock_pack` หรือเพิ่ม `--public` ด้วยpinnedinputsที่เตรียมไว้ เปิดoutput/scriptblock-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูB04–06,FNดูB08,UNKNOWNดูB09–10 JSONมีchecks/raw/context/labelsให้ใช้ต่อ

Tests `python -m unittest tests.test_scriptblock_download -v`;schema/64capเดิมไม่เปลี่ยน ไม่มีURLretrieval/execute/networkoperations/automaticcorrelation/dedup

Microsoftscriptblocklogging: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
