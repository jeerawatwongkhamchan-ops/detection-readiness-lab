# บทที่44: หาแหล่งข้อมูลที่ครบกว่าและยืนยันว่าเป็นเหตุการณ์เดียวกัน

รอบนี้หาเพิ่มแล้วแต่กู้ไม่ได้0รายการ ไม่ใช่การแก้parser:ตรวจOTRFmetadata/completeGit tree/ประวัติไฟล์3เส้นทางและสำเนาGFTที่ตรึงcommit พบpayloadเหมือนเดิมทุกไบต์ ไม่มีEVTXของcaptureเดียวกันในแหล่งที่ตรวจ ไม่สรุปว่าไม่มีที่อื่นหรือในเครื่องผู้เผยแพร่

เครื่องมือ tools/source_recovery_audit.py แยกงานดังนี้:

1. ตรวจhashไฟล์และZIPmemberก่อนอ่าน ไม่extractไฟล์หรือรันLog
2. identity()อ่านprovider/typedEventID/host/typedRecordNumber/เวลาเดิม ไม่มีเดาtimezoneหรือใช้PIDอย่างเดียว
3. unique_match()ต้องได้ตรงเพียงหนึ่งrecordและข้อมูลที่มีร่วมกันต้องไม่ขัดแย้ง กรณีซ้ำ/host/timeต่าง/identityขาดปฏิเสธ
4. ตรวจว่าฟิลด์ที่ต้องการมีค่าที่ใช้ได้จริง Messageที่ไม่มีและanonymousplaceholderยังไม่ใช่หลักฐานเพิ่ม
5. ประเมิน40กฎบนinputเดิม เทียบsummaryและผลรายเหตุการณ์ทั้งหมด ต้องตรงก่อนหลังหากไม่มีenrichmentที่ยืนยันแล้ว

ก่อนหลังยังevaluated3334/3362(99.17%),UNKNOWN28,matched503 ไม่อ้างว่าTP/FPดีขึ้น ไม่มีการเปลี่ยนrawlog/rules/labels

ทดสอบ identityตรง/ผิดhost-time-record/typedID/duplicate/conflict/missingidentity เพื่อพิสูจน์ว่าไม่มีเติมข้อมูลจากเพื่อนบ้าน

รันจากrootโปรเจกต์ `python -m tools.source_recovery_audit --fetch` เมื่อมีbaselineรอบก่อนและpinnedinputsแล้ว ดูoutput/source-recovery/search-report.md,comparison.json,after/report.html ทุกแหล่งมีURL/commit/hashตรวจย้อนกลับ [รายละเอียดแหล่งข้อมูล](../docs/SOURCE_RECOVERY_SEARCH.md)

การลดUNKNOWNต่อจำเป็นต้องได้EVTXหรือexportต้นทางของrunเดิมที่ครบกว่า ถ้าได้logจากrunใหม่ให้ทดสอบเป็นdatasetแยก จะไม่นำมาซ่อมเหตุการณ์เก่า
