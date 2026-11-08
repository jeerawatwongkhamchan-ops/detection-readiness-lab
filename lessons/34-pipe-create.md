# บทที่34: Script host สร้าง named pipe — Sysmon17

เลือก2รายการจาก20ที่เหลือ เสริมEvent18connectionด้วยEvent17creation ไม่อนุมานclient/peeridentity/impersonation/transfer/C2หรือauthorizationจากการสร้างpipe

## กฎและPython
script_pipe_create.ymlรับcanonicalMicrosoft-Windows-Sysmon integer17 ใช้ANDสามข้อ: Image|script_host=PowerShell/WSH/HTA, PipeName|named_pipe=LocalASCII, EventType|equals=CreatePipe

ใช้script_hostและnamed_pipeตัวเดิมเพื่อคงการตรวจชื่อเต็ม/Windows pathแบบจำกัด และlocalASCIIpipeรูปแบบที่รองรับ ไม่HTMLdecodeหรือแก้namespace Anonymousplaceholder/missing/malformedเป็นUNKNOWN แม้Imageเป็นFALSE ไม่ยกเว้นชื่อPSHostอัตโนมัติ

detection.pyเพิ่มsourcecontract17/categoryscript_pipe_create ใช้PIPE_SELECTORSเดิมแต่บังคับCreatePipeเฉพาะcategoryใหม่ ConnectPipeยังบังคับกฎ18เดิม report.pyเก็บImage/ProcessGuid/PipeName/EventTypeตามต้นฉบับและคำแนะนำเฉพาะcreation ไม่มีการเปิดหรือสร้างpipeจริงและไม่correlateให้อัตโนมัติ

## ผลpublic3362
covered3342→3344 (99.41%→99.46%),evaluated3311→3312 (98.48%→98.51%),remaining20→18,UNKNOWN31→32 เพิ่มsourcecoverage2/3362=0.05949จุดเปอร์เซ็นต์ แต่evaluatedcoverage1/3362=0.02974จุดเปอร์เซ็นต์

หนึ่งrecordPSHostnamedpipeเข้าเงื่อนไข อีกrecordเป็นraw &lt;Anonymous Pipe&gt; คงUNKNOWNไม่ตีความเป็นnonmatch ทั้งสองไม่มีindependentlabelsจึงqualityN/A ไม่ใช่TP/FPที่ยืนยันแล้ว รูปแบบPSHostอาจเป็นordinaryIPC ไม่ใช้filename/nameเป็นexemption ผล26กฎเดิมไม่เปลี่ยน sourcecoverageไม่ใช่threatdetectionrate

ชุดจำลอง10 TP3/TN1/FP3/FN1 อีก2UNKNOWN FPคือapprovedmanagement/developer/diagnosticIPC;FNคือPythoncallerนอกscript-hostsubset ตัวเลขนี้เป็นQAไม่ใช่productionaccuracy

รัน `python -m tools.compare_pipe_create_pack` เพื่อชุดจำลอง หรือเพิ่ม `--public` ด้วยpinnedinputsที่เตรียมไว้ เปิดoutput/pipe-create-comparison/synthetic/after/report.html เลือกกฎใหม่ FPดูN04–06,FNดูN08,UNKNOWNดูN09–10 JSONมีraw/checks/context/labelsให้โปรแกรมอื่นใช้ต่อ

Tests `python -m unittest tests.test_pipe_create -v`;schema/32capเดิมไม่เปลี่ยน

อ้างอิง https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon Event17PipeCreated/Event18PipeConnected
