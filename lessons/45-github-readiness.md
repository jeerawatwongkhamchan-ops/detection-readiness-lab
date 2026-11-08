# บทที่45: เตรียมให้คนcloneแล้วใช้งานได้

READMEใหม่เริ่มจากติดตั้งและ `python -m tools.run_demo` โดยไม่ใช้Logภายนอก ประวัติเดิมย้ายdocs/DEVELOPMENT_HISTORY.mdและแก้relative links Demo16เหตุการณ์2กฎมีFP/FN/UNKNOWNให้เรียนรู้ HTMLofflineไม่ต้องwebserver Nodeใช้เฉพาะทดสอบbrowser

Benchmarkแยก `python -m tools.run_benchmark --fetch` ดาวน์โหลดจากmanifestที่ตรึงcommit ตรวจจำนวนbytes/SHA256ก่อนบันทึกแล้วตรวจcacheซ้ำ ไม่รันเนื้อหาLog สร้างnormalizedinput/รายงานใหม่เองไม่พึ่งbaselineที่ถูกgitignore ส่วนhistoricalauditต้องเก็บbaselineเดิมแยกตามเอกสาร

เพิ่ม45เหตุการณ์ปกติจำลองที่มีticket/purpose/provenanceแยกจากผลกฎ All40rulesมีscorednegativeอย่างน้อย1 กฎกว้างยังmatchได้จำนวนมาก แสดงFPตามจริง ไม่แก้กฎเพื่อแต่งคะแนน ไม่ใช่productionFPR รัน `python -m tools.benign_benchmark` อ่านsummary.jsonดูFP/TN/denominatorรายกฎและHTMLเพื่อดูapproval

CIเพิ่มdemo/benign/packagegates ทดสอบโฟลเดอร์สะอาด/ต่างPythonและbrowser พร้อมactionlintและdependencyaudits Chromiumที่downloadเปิดไม่ได้บนWindowsนี้จึงทวนด้วยChromeและบันทึกตามจริง ยังไม่มีGitHubremoteจึงไม่อ้างhostedCIpassed ดูdocs/RELEASE_VALIDATION.md

เผยแพร่contentsของfolderที่มีREADME/pyproject/.githubเป็นrepositoryroot จะไม่เอาparentworkspaceหรือrawprivateLogsติดไป ไม่push/commitให้โดยอัตโนมัติในงานเตรียมนี้
