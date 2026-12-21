# เปิด Detection Readiness Lab บน Windows

ดาวน์โหลด `DetectionReadinessLab-Windows-x64.exe` จาก [GitHub Releases](https://github.com/jeerawatwongkhamchan-ops/detection-readiness-lab/releases/latest) แล้วดับเบิลคลิก ไฟล์เดียวมี Python, กฎ, ข้อมูลตัวอย่าง และหน้าเว็บพร้อมใช้บน Windows x64 เก็บหน้าต่างโปรแกรมไว้ระหว่างใช้งาน และปิดด้วย Ctrl+C เมื่อเสร็จ เบราว์เซอร์จะเปิดเว็บในเครื่องที่ `127.0.0.1` บนพอร์ตที่ว่าง

ทุกครั้งที่เปิด EXE โปรแกรมตรวจ GitHub Releases ว่ามีรุ่น stable ใหม่หรือไม่ แล้วตรวจขนาดและ SHA-256 จาก GitHub ก่อนเปิดไฟล์ใหม่เพื่อทดสอบการเริ่มทำงาน รุ่นที่ผ่านจะถูกเก็บใต้ `%LOCALAPPDATA%\DetectionReadinessLab\updates` ผู้ใช้ยังดับเบิลคลิกไฟล์เดิมได้ตามปกติ เมื่อออฟไลน์หรืออัปเดตไม่สำเร็จ โปรแกรมจะเปิดรุ่นที่มีอยู่ ข้อมูล log ที่วางในเว็บใช้สำหรับประเมินในเครื่อง ส่วนการตรวจอัปเดตติดต่อ GitHub เพื่ออ่านข้อมูล release และดาวน์โหลด EXE เท่านั้น

หากต้องการเปิดโดยข้ามการตรวจอัปเดต ให้รัน `DetectionReadinessLab-Windows-x64.exe --no-update` จากโฟลเดอร์ที่ดาวน์โหลด ตัวไฟล์ยังไม่มีลายเซ็น Authenticode ดังนั้น Windows SmartScreen อาจแสดงคำเตือนผู้เผยแพร่ ให้ตรวจว่าดาวน์โหลดจากหน้า Releases ทางการและเปรียบเทียบ SHA-256 กับไฟล์ checksum ใน release

ผู้ดูแลโปรเจกต์สร้างไฟล์บน Windows x64 ด้วย `python -m pip install -r requirements-windows-build.txt` และ `python -m tools.build_windows_exe` จากนั้นรัน `python -m tools.smoke_windows_exe` เพื่อตรวจการเปิดเว็บและประเมิน Demo จากโฟลเดอร์ชั่วคราว GitHub Actions สร้างและทดสอบ EXE ให้ทุกครั้งที่ workflow ทำงาน เมื่อต้องการเผยแพร่ ให้ใช้ tag `vMAJOR.MINOR.PATCH` ตรงกับเวอร์ชันในโปรแกรมและเก็บชื่อ asset เดิม เพื่อให้ตัวอัปเดตพบไฟล์ [GitHub Releases API](https://docs.github.com/en/rest/releases/releases#get-the-latest-release)
