# บทที่ 11 — ตรวจการล้าง Security Audit Log

รอบนี้เพิ่มกฎที่สี่โดยใช้ระบบ pack เดิม คำสั่งเดิมและผลสามกฎก่อนหน้ายังอยู่ครบ ไม่ได้รันคำสั่งล้าง Log หรือแก้ Windows Event Log ของเครื่องเรา

## 1. รันและเปิดรายงาน

จากโฟลเดอร์โปรเจกต์:

```powershell
.\.venv\Scripts\python.exe -m tools.compare_audit_pack
```

คำสั่งนี้ไม่ต้องดาวน์โหลดข้อมูลภายนอก สร้าง before/after ใต้ output/audit-comparison/synthetic พร้อม comparison.json เปิด after/report.html เลือกกฎ Windows Security Audit Log Cleared แล้วกรอง FP ค้นหา A04 ขยายหลักฐาน จะเห็น Administrator ที่สถานการณ์อนุญาตให้บำรุงรักษาไว้

หากต้องการรัน CLI โดยตรง:

```powershell
.\.venv\Scripts\python.exe -m detlab evaluate-pack --rules rules/powershell_encoded_v2.yml rules/lsass_access.yml rules/registry_run.yml rules/audit_log_clear.yml --events samples/audit/events.jsonl --labels samples/audit/labels.json --output output/audit-demo --overwrite
```

เพิ่มชื่อไฟล์หลัง --rules ได้เพราะ argparse ใช้ nargs="+" แต่ pack ยังจำกัด 1–16 กฎและไม่รับ ID ซ้ำ --labels ใช้แบบ keyed by rule ID เหมือนบทก่อน ไม่รับ flat legacy labels มาเดาว่าควรใช้กับกฎไหน

## 2. ทำไมเลือก Event1102 และ provider นี้

[เอกสาร Microsoft ของ Event1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) แสดง raw XML provider เป็น Microsoft-Windows-Eventlog, EventID1102 และ Channel Security สำหรับการล้าง Security Audit Log

กฎนี้จึงไม่ใช้แค่เลข1102โดยละเลย provider และไม่เปลี่ยน Microsoft-Windows-Security-Auditing ให้เป็น Eventlog อัตโนมัติ หาก connector เก็บชื่อแตกต่าง ต้องมีการ mapping ที่ประกาศและพิสูจน์ก่อน ไม่แก้หลักฐานต้นทางเพื่อให้กฎ match

Event104, 1100, 1104, 1105 และ4719 ยังอยู่นอกกฎนี้ ไม่เอาการล้าง log รูปแบบอื่น บริการหยุด log เต็ม backup หรือ policy change มารวมเป็น Security1102 เพื่อทำให้ coverage ดูสูงขึ้น

## 3. YAML และการเลือกกฎ

rules/audit_log_clear.yml ระบุ local logsource profile `{product: windows, category: audit_log_clear, service: security}` จากนั้นใช้:

```yaml
detection:
  selection_event:
    EventID|equals: 1102
  selection_channel:
    Channel|equals: Security
  condition: selection_event and selection_channel
```

source_contract ใน detlab/detection.py ใช้ provider กับ integer1102 เลือกเหตุการณ์ที่เหมาะกับกฎก่อน ส่วน YAML ระบุ EventID และ Channel เป็นเงื่อนไขให้เห็นชัดอีกครั้ง การตรวจ EventID สองชั้นแยกหน้าที่ระหว่าง source routing กับ logic ของกฎ ไม่ใช่การเพิ่มเหตุการณ์ในคะแนนสองครั้ง

required_fields ใช้ dict.fromkeys เพื่อตัดชื่อฟิลด์ซ้ำโดยคงลำดับ จึงแสดง source, EventID, Channel เพียงครั้งเดียว ทั้งสอง predicates ต้อง TRUE จึง MATCH

เลข1102ใน YAML ต้องเป็น int ไม่ใช่ string, float หรือ bool แม้ Python จะเปรียบเทียบ 1102.0 == 1102 ได้ก็ตาม จึงตรวจ type(value) is int ในตัวตรวจรูปแบบกฎ และไม่แปลงชนิดข้อมูลของ Log ให้เอง

profile นี้คงรูป: ไม่รับเปลี่ยนเป็น104หรือChannel System โดยเงียบ ๆ เป็นความสามารถเฉพาะ Detlab ที่ประกาศไว้ ไม่ใช่ full Sigma engine

## 4. ข้อมูลอะไรจำเป็น อะไรเป็นบริบท

หาก source/EventID ใช้ไม่ได้จะไม่เดาว่าเป็นเหตุการณ์ที่ตรงกฎ หาก source ตรงแต่ Channel ขาดหรือไม่ใช่ string ที่ใช้ได้ ผลจะเป็น UNKNOWN/insufficient_data ส่วน string ของ Channel ที่ต่างจาก Security ให้ FALSE ตามเงื่อนไข การเก็บ Channel ผิดย่อมต้องทบทวน mapping ไม่ได้พิสูจน์ว่าเครื่องปลอดภัย

SubjectUserName, SubjectDomainName, SubjectUserSid และ SubjectLogonId เป็นข้อมูลประกอบใน detlab/report.py ไม่ใช่เงื่อนไขว่า clear เกิดหรือไม่ จึงไม่ปิด alert เพียงเพราะชื่อผู้กระทำขาด กรณี A03 ยัง match ได้จาก source/channel ที่ยืนยันแล้ว

timestamp ใช้ TimeCreated หรือ EventTime ที่ให้มาโดยไม่แต่ง timezone ขึ้นใหม่ ข้อมูล actor ที่ไม่มีแสดง Not supplied และไม่ใช้ regex ดึงชื่อจาก Message แล้วประกาศว่าเป็น actor ที่ยืนยันแล้ว raw evidence ยังอ่านได้เพื่อสืบสวนต่อ

ไม่มี whitelist สำหรับ Administrator, SYSTEM หรือชื่อ service เพราะผู้โจมตีก็ใช้บัญชีสิทธิ์สูงได้ กรณี A02 กับ A04 ใช้ชื่อ Administrator เหมือนกันแต่คำตอบอ้างอิงต่างกันตามหลักฐานอนุญาตของสถานการณ์ ซึ่งกฎนี้ไม่มีข้อมูลนั้น

## 5. ผลชุดจำลองและ FP

18 records มี coverage 3 → 13 แต่ evaluated 3 → 11 กฎ Audit มี11รายการ routed: 10 ยืนยัน provider/EventID ได้ อีก1 EventIDเป็น string จึง unresolved ให้คะแนนได้8รายการ:

| ผล | จำนวน |
|---|---:|
| TP | 3 |
| TN | 2 |
| FP | 3 |
| FN | 0 |

FP คือ A04 บำรุงรักษาที่อนุมัติหลังเก็บหลักฐาน, A05 การซ้อม incident response ในแล็บ และ A18 รีเซ็ตเครื่องฝึกอบรม ทั้งสามเป็น negative ตามนโยบายการสืบสวนของ fixture แม้ว่ามี clear behavior ในสถานการณ์ ถ้านโยบายจริงกำหนดให้สืบสวนทุก1102 กรณีเหล่านี้ควรเป็น behavior-positive ตามนโยบายใหม่ที่ประกาศชัด ไม่ใช่ปรับ labels เพื่อทำคะแนนให้ดี

TNสองรายการ A06/A07 เป็น **ข้อมูลที่จงใจใส่ Channel ไม่ตรงสำหรับ negative control** ไม่ใช่ตัวอย่าง Windows1102 ปกติ และไม่ใช้แทนประชากรกิจกรรมปกติใน production A08/A09/A14 อีก3รายการถูกแยกออกจากคะแนนเพราะข้อมูลขาด/ผิดชนิด FN0จึงไม่ได้รับประกันว่าไม่พลาดเหตุโจมตี

ก่อนเพิ่มกฎยังไม่มี Audit score ไม่ใช่ FP/TNเท่ากับศูนย์ ไม่มี confusion matrix รวมทุกกฎ เพราะแต่ละกฎมีคำถามและ labels ต่างกัน

## 6. ผลกับ Log ภายนอกเดิม

| ผลบน3,362 records | สามกฎเดิม | สี่กฎ |
|---|---:|---:|
| Covered/evaluated | 1,604 | 1,605 |
| No applicable rule | 1,758 | 1,757 |
| Coverage | 47.71% | 47.74% |

เพิ่มเพียง1รายการ หรือประมาณ0.03 percentage points เพราะชุดนี้มี canonical Security1102 อยู่รายการเดียว คือ normalized ID otrf-http:1 จากแล็บ OTRFเดิม ไฟล์มี Channel Security แต่ไม่ได้แยก actor ออกเป็น structured fields จึงไม่อ้างว่าทราบผู้กระทำอย่างยืนยันจากฟิลด์ที่ไม่มี

กฎ Audit match1รายการ แต่ยังบอก TP/FP ไม่ได้เพราะไม่มี independent per-event labels คะแนนคุณภาพเป็น N/A และ false_positive_event_ids ใน comparison.json เป็น null ไม่ใช่ลิสต์ว่างที่สื่อว่าไม่มี FP สามกฎเดิมมี input snapshots, rule hashes, ผลและคะแนนเหมือนเดิม

coverage นี้วัดว่ามีกฎที่ใช้กับชนิดข้อมูลและประเมินหลักฐานได้ ไม่ใช่อัตราตรวจพบการโจมตี การเพิ่มได้น้อยในชุดนี้ไม่ได้แปลว่าพฤติกรรมนี้ไม่มีประโยชน์ต่อการสืบสวน

การไม่พบ1102ไม่ได้พิสูจน์ว่าไม่เคยมีการล้างหรือทำลาย Log: เหตุการณ์อาจไม่ได้ถูกเก็บ ส่งต่อไม่ครบ หรือถูกทำลายด้วยวิธีที่อยู่นอกขอบเขตนี้ ต้องตรวจความครบของ collection และหลักฐานอื่นประกอบ

## 7. การเทียบและรันซ้ำ

tools/compare_audit_pack.py ใช้ comparator เดิมใน tools/compare_registry_pack.py โดยส่งรายการสามกฎ/สี่กฎ และ finding_name="audit" จึงไม่คัดลอก algorithm ตรวจ hash/labels/ผลกฎเดิมอีกชุด ส่วน Registry tool ที่เรียกแบบเดิมยังคืน registry_summary/registry_matches เหมือนเดิม

labels ของ before เป็น subset ของคำตอบที่ให้ไว้สำหรับสามกฎเดิม ไม่ได้สร้างจาก matched หรือ classification ก่อนส่งออกรายงานต้องตรวจว่า Log เป็น bytes ชุดเดียวกัน กฎร่วมกันมี snapshot เดียวกัน และผล/คะแนนของกฎร่วมกันไม่เปลี่ยน

หลังเตรียม pinned datasets และ original benchmark ตามเอกสารเดิม:

```powershell
.\.venv\Scripts\python.exe -m tools.compare_audit_pack --public
node tests/audit_browser.cjs --public
```

ผลอยู่ใต้ output/audit-comparison/original-public/before และ after ส่วน comparison.json รวมตัวหาร, hashes, coverage delta และรายละเอียด match เครื่องมือเขียนทับเฉพาะโฟลเดอร์ผลของตัวเองตาม workflow เดิม ไม่ล้าง Windows logs และไม่ execute ข้อความใน Log

## 8. แบบฝึกหัด

ลองลบ SubjectUserName จาก A04 แล้วทำนายว่าจำนวน matches จะเปลี่ยนไหม; เปลี่ยน EventID เป็น string แล้วอธิบายว่าทำไมชื่อบัญชีที่ครบไม่ช่วยให้ source typing ถูกต้อง; เทียบ A02 กับ A04 ว่าต้องมีหลักฐานอะไรนอก Log นี้เพื่อรู้เรื่องการอนุญาต; และอธิบายว่าทำไม coverage เพิ่ม1ไม่ใช่ Recallเพิ่ม1
