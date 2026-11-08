# บทที่31: ตรวจการลบไฟล์สคริปต์ด้วย Sysmon23

เลือก2เหตุการณ์ที่มีTargetFilenameครบจาก30รายการ กลุ่ม600มี6แต่ต้องพัฒนาตัวอ่านMessageแยก ไม่เพิ่มกฎรับทุกเหตุการณ์เพียงเพื่อคะแนนcoverage

กฎ file_delete_script รับเฉพาะcanonical Microsoft-Windows-Sysmon และinteger23 ส่วน26ยังไม่รองรับ ตรวจสองเงื่อนไข AND: candidate_script_location=UserTemp และ script_extension=PowerShell/WSH/HTA/Batch ใช้ฟังก์ชัน lexical เดิม ไม่อ่าน/ลบไฟล์จริง ไม่เปลี่ยนกฎEvent11

candidate_script_location แยกWindows pathเป็นส่วน ตรวจUsers/<user>/AppData,Downloads,Desktop หรือWindows/Temp หรือTemp; ไม่ยืนยันACL ส่วนscript_extensionดูsuffixสุดท้ายในรายการ.ps1/.psm1/.vbs/.vbe/.js/.jse/.hta/.bat/.cmd จึงไม่รับa.ps1.txt Pathไม่ครบ/ผิดรูปแบบUNKNOWN; pathหรือsuffixนอกscopeเป็นFALSE

report.pyเก็บImage/ProcessGuid/TargetFilename และArchived/Hashesตามต้นฉบับ ไม่ยืนยันarchiveมีอยู่/กู้คืนได้ และไม่สรุปการรันสคริปต์/เจตนาลบร่องรอยจากการลบไฟล์

ผลpublic3362: covered3332→3334 (99.11%→99.17%), evaluated3301→3303 (98.19%→98.25%), remaining30→28, UNKNOWN31ไม่เปลี่ยน เพิ่ม2/3362=0.05949จุดเปอร์เซ็นต์ ทั้ง2match เป็น__PSScriptPolicyTest_*.ps1/.psm1 จึงเสี่ยงroutinepolicycleanup FP แต่ไม่มีlabelอิสระยืนยันจึงpublicqualityN/A ไม่เรียก2TPหรือ2FP และไม่ยกเว้นด้วยชื่อไฟล์อัตโนมัติ ผล23กฎเดิมไม่เปลี่ยน Sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10เหตุการณ์ให้คะแนน8: TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedcleanup3กรณี FNคือunauthorizedscriptdeletionในSystem32นอกpathscope จำนวนนี้เป็นscenarioสำหรับQAไม่ใช่productionaccuracy

รัน `.\.venv\Scripts\python.exe -m tools.compare_delete_pack --public` ด้วยข้อมูลpublicที่เตรียมไว้ หรือไม่ใส่--publicเพื่อใช้ชุดจำลองจากcheckout เปรียบเทียบก่อน23/หลัง24กฎและรักษาsnapshot/ผลกฎเดิม เปิดoutput/file-delete-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPดูD04–06 กรองFNดูD08 และUNKNOWNดูD09–10 มีJSONคู่กันสำหรับโปรแกรมอื่น

ทดสอบ `python -m unittest tests.test_file_delete -v` และfullsuiteก่อนส่งมอบ รองรับ32กฎเช่นเดิม

อ้างอิง: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon (Event23 FileDelete archived)
