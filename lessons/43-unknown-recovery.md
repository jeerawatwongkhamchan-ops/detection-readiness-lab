# บทที่43: วิเคราะห์และลดUNKNOWNโดยไม่เดาข้อมูล

baseline40rules/public3362 มี32UNKNOWN:800Messageขาด26,800bareCR1,module4103multipleinvocations2,4656Filepath1,anonymouspipes17/18อย่างละ1

tools.unknown_readiness_auditตรวจSHA256inputเดิมและZIPpayloadต้นฉบับ พบ26recordsไม่มีMessageจริง (22flagERROR_EVT_UNRESOLVEDtrue,4ไม่มีflag) จึงไม่ใช้HostId/ข้อความของเพื่อนบ้านหรือBase64จากrecordอื่นมาเติม Anonymous2มีเพียงescapedplaceholderไม่ใช่ชื่อpipeจริง จึงคงUNKNOWN

แก้4records:otrf252 ObjectTypeFile+validdrivepathรู้ว่าไม่ใช่Registry จึงFALSEโดยไม่ข้ามinvalidAccessMaskหรือmissingfield;otrf1505/1802 strictlexerconsumePayloadครบทุกCommandInvocation/ParameterBindingรวมquotedmultiline แล้วไม่พบNew-ObjectจึงFALSEทั้งสองpredicate หากมีNew-Objectในpipelineหลายคำสั่งยังUNKNOWN ไม่เดาการจับคู่binding;otrf1793 bareCRอยู่หลังDetailsเท่านั้น ยอมให้เป็นbodyที่ไม่ใช้ตัดสินhost ไม่normalizeข้อความเดิม metadata/boundariesยังห้ามbareCRและduplicatekey/prefixยังตรวจเหมือนเดิม จึงencodedhostmatch

rawlog/labelsไม่เปลี่ยน ผลที่เคยconclusiveไม่เปลี่ยน การย้ายFilecaseในregressionจากUNKNOWNเป็นFALSEเป็นการเปลี่ยนcontractที่มีstructuredtype+validatedpathรองรับ พร้อมคงtestsFile+missingAccessMaskเป็นUNKNOWN

ผลก่อนหลัง3362:มีกฎรองรับ3362(100%)เท่าเดิม ประเมิน3330→3334 (99.05%→99.17%) UNKNOWN32→28 matched502→503 ไม่ใช่TPเพิ่มหนึ่งเพราะpublicไม่มีindependentlabels UNKNOWNเหลือ26Messageขาดจริง+2anonymouspipes ไม่มีการเปลี่ยนfalse+unknownpolicyทั่วระบบหรือinfernegativeจากข้อมูลหาย

HTMLใหม่output/unknown-recovery/after/report.html;JSONauditcomparison.jsonมีchecksก่อนหลังและรายการ32event พร้อมoriginal-line/hashverification ไม่อ้างว่าข้อมูลทั้งชุดตรวจภัย100% หากต้องแก้28ที่เหลือจำเป็นต้องมีEVTX/collectorข้อมูลเดิมที่ครบกว่า เก็บrawsource/adapterprovenanceแล้วตรวจidentityก่อนrerun ไม่สามารถกู้จากเพื่อนบ้านได้อย่างน่าเชื่อถือ

รัน `python -m tools.unknown_readiness_audit --before output/final-profiles-comparison/original-public/after/report.json` ต้องเก็บbaselineก่อนแก้ไว้ ไม่รันcompare_final_packทับbaselineก่อนเปรียบเทียบ Tests `python -m unittest tests.test_unknown_recovery tests.test_sensitive_handle tests.test_legacy_host -v` ไม่มีnetwork/Registry/pipe/scriptoperations
