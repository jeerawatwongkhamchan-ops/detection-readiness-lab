# บทที่33: PowerShell600 provider เริ่มทำงานพร้อม encoded host context

เลือกกลุ่มใหญ่ที่สุด6จาก26เหตุการณ์ที่เหลือ ช่วยเติมข้อมูลhoststartupจากclassicPowerShell provider lifecycle ใช้เป็นหลักฐานประกอบไม่ใช่6การโจมตี/6processใหม่

## ขั้นตอนของโค้ด
provider_start_encoded.yml รับcanonicalPowerShell integer600 ใช้Messageสองเงื่อนไข AND คือprovider_context=StartedEnglishContext และprovider_encoded=EncodedCommand

provider_start.pyแปลงCRLFเป็นLFและปฏิเสธbareCR/NUL ตรวจprefixภาษาอังกฤษ Provider "ชื่อ" is Started/Stopped. และDetailsที่ไม่ซ้ำ อ่านmetadataด้วยregexfullmatch tab+key=valueเท่านั้น จำกัดชื่อkeyและห้ามซ้ำ ตรวจProviderName/NewProviderStateตรงheader และSequenceNumberเป็นจำนวนบวก ข้อมูลสำคัญหาย/localized/ambiguousเป็นUNKNOWN ไม่fallbackไปstructuredHostApplicationหรือค้นคำทั่วMessage

contextpredicateให้TRUEเฉพาะStarted ส่วนencodedpredicateใช้encoded_switchตัวเดิมกับHostApplicationที่ดึงได้ ตรวจ-enc/-EncodedCommandในstartup ไม่ถอดBase64หรือรันคำสั่ง เก็บhost_application_lineแบบ1-basedอ้างอิงMessageเดิม รวมHostId/ProviderName/SequenceNumberเป็นบริบท ไม่ยืนยันtextauthenticity/processidentity/newlaunch/payloadsuccess

report.py process_idเป็นnull ไม่แทนด้วยExecutionProcessID เก็บextracted_provider_contextและrawMessageเพื่อย้อนตรวจ ไม่ทำautomaticcorrelation/deduplication

## ผล
public3362 covered3336→3342 (99.23%→99.41%),evaluated3305→3311 (98.30%→98.48%),remaining26→20,UNKNOWN31คงเดิม เพิ่ม6/3362=0.17846จุดเปอร์เซ็นต์ ทั้ง6matchและแชร์HostIdเดียวกัน จึงไม่ใช่6incident/processlaunch Publicไม่มีindependentlabelsจึงTP/FP=N/A ไม่อ้างproductionaccuracy ผล25กฎเดิมไม่เปลี่ยน และsourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10เหตุการณ์:TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedencodedautomation;FNคือstopped-providerที่scenarioต้องสืบสวนแต่นอกStartedscope ชุดนี้เป็นQAไม่ใช่productionbenchmark

รัน `python -m tools.compare_provider_pack` เพื่อใช้ชุดจำลองจากcheckout หรือเพิ่ม `--public` หลังเตรียมpinnedinputs เปิดoutput/provider-start-comparison/synthetic/after/report.html เลือกกฎใหม่ กรองFPดูP04–06,FNดูP08,UNKNOWNดูP09–10 ดูpredicateและเลขบรรทัดที่ดึงHostApplication มีJSONคู่กันสำหรับโปรแกรมอื่น

Tests `python -m unittest tests.test_provider_start -v`;เพดาน32กฎ/schemaเดิมไม่เปลี่ยน

Microsoftอธิบายproviderlifecycle loggingและข้อจำกัดด้านความปลอดภัยของclassiclog: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_eventlogs?view=powershell-5.1 รูปแบบ600ที่รองรับจำกัดตามpinnedfixture ไม่ใช่parserทุกlocale/version
