# บทที่ 1 — รู้จักโปรแกรม CLI ของเรา

> บทนี้บันทึก checkpoint แรกและจำนวน tests ณ ตอนนั้น โปรแกรมปัจจุบันมีความสามารถเพิ่มแล้ว ดู README และบทที่ 6–8 สำหรับเวอร์ชันสมบูรณ์

## เป้าหมาย

เรียกโปรแกรมผ่าน PowerShell ได้ อธิบายความหมายของคำสั่งและโค้ดเริ่มต้นได้ และเปลี่ยนข้อความใน help ด้วยตัวเอง

CLI ย่อจาก Command-Line Interface คือการสั่งโปรแกรมด้วยข้อความใน Terminal ส่วน PowerShell คือ shell ที่อ่านคำสั่งนั้นและเรียกโปรแกรมให้เรา

## 1. ทดลองรัน

เปิด PowerShell แล้วรันทีละบรรทัด:

```powershell
cd C:\Myproject\detection-readiness-lab
.\.venv\Scripts\python.exe -m detlab --help
```

แยกความหมาย:

| ส่วน | ความหมาย |
|---|---|
| `cd ...` | เปลี่ยนโฟลเดอร์ปัจจุบัน ให้ Python หาโค้ดในโปรเจกต์เจอ |
| `.\` | เริ่มนับตำแหน่งจากโฟลเดอร์ปัจจุบัน |
| `.venv\Scripts\python.exe` | ตัวแปลภาษา Python ใน environment ที่แยกไว้สำหรับโปรเจกต์ |
| `-m detlab` | ให้ Python รันแพ็กเกจ detlab ผ่านไฟล์ `detlab/__main__.py` |
| `--help` | option ที่ส่งต่อให้โปรแกรมของเรา เพื่อเปิดคู่มือ |

Virtual environment แยกชุดแพ็กเกจของโปรเจกต์ออกจากชุดอื่น ไม่ใช่เครื่องเสมือนหรือขอบเขตความปลอดภัย

ลองดูเวอร์ชัน:

```powershell
.\.venv\Scripts\python.exe -m detlab --version
```

ผลที่ควรได้:

```text
detlab 0.1.0
```

## 2. อ่านโค้ดทีละส่วน

เปิด `detlab/__main__.py`:

```python
import argparse

from detlab import __version__
```

`import` นำเครื่องมือจากอีกโมดูลมาใช้ `argparse` เป็นไลบรารีที่มากับ Python ช่วยอ่าน option และสร้าง help ส่วน `__version__` เป็นตัวแปรข้อความที่เรากำหนดเองใน `detlab/__init__.py` ชื่อนี้เป็นธรรมเนียมที่นิยมใช้ Python ไม่ได้สร้างหมายเลขให้เอง

```python
def main(argv: list[str] | None = None) -> int:
```

- `def` สร้างฟังก์ชัน ซึ่งเป็นกลุ่มคำสั่งที่เรียกใช้ได้
- `main` เป็นชื่อฟังก์ชันที่เราเลือกใช้เป็นจุดเริ่มงาน
- `argv` รับรายการ argument เช่น `["--help"]` เมื่อต้องการส่งจาก Python โดยตรง
- `list[str] | None` เป็น type hint ว่ารับรายการข้อความ หรือ None หมายถึงไม่ได้ส่งรายการเข้ามา
- `= None` กำหนดค่าเริ่มต้น เมื่อไม่ส่ง argv, argparse จะอ่าน argument ของคำสั่งจริง
- `-> int` ระบุชนิดค่าที่ตั้งใจส่งกลับว่าเป็นจำนวนเต็ม Type hint ไม่ได้ตรวจชนิดข้อมูลให้อัตโนมัติ
- บรรทัดที่เยื้องเข้าไปข้างใต้เป็นคำสั่งในฟังก์ชัน

```python
parser = argparse.ArgumentParser(
    prog="detlab",
    description="Detection Readiness Lab: learn to test and explain detection rules.",
    epilog="Lesson 1: CLI help and version. Detection evaluation comes in later lessons.",
)
```

สร้างตัวอ่านคำสั่งแล้วเก็บไว้ในตัวแปร `parser` โดย `prog` เป็นชื่อที่แสดงในคู่มือ `description` เป็นคำอธิบาย และ `epilog` เป็นข้อความท้ายคู่มือ สิ่งที่อยู่ในเครื่องหมายคำพูดคือ string หรือข้อความ

```python
parser.add_argument(
    "--version",
    action="version",
    version=f"%(prog)s {__version__}",
)
```

ประกาศว่าโปรแกรมรับ `--version` โดยเมื่อพบให้แสดงเวอร์ชันแล้วจบการทำงาน `f"...{__version__}"` คือ f-string ที่แทรกค่าตัวแปรลงในข้อความ ส่วน `%(prog)s` เป็นรูปแบบแทนชื่อโปรแกรมของ argparse

เราไม่ต้องประกาศ `--help` เอง เพราะ ArgumentParser เพิ่มไว้ให้โดยปริยาย

```python
parser.parse_args(argv)
parser.print_help()
return 0
```

`parse_args` ตรวจ argument หากพบ `--help` หรือ `--version` จะพิมพ์ข้อความและออกด้วยรหัส 0 ตั้งแต่ตรงนี้ หากเป็น argument ที่ไม่รู้จักจะออกด้วยรหัส 2 ส่วนการรันโดยไม่ส่ง option จะไปถึง `print_help()` แล้ว `return 0`

Exit code เป็นรหัสที่บอก shell ว่าโปรแกรมจบอย่างไร 0 หมายถึงสำเร็จ ส่วน 2 ของ argparse หมายถึงใช้ argument ไม่ถูกต้อง

```python
if __name__ == "__main__":
    raise SystemExit(main())
```

`if` ตรวจเงื่อนไข `__name__` เป็นตัวแปรพิเศษของ Python เมื่อไฟล์นี้เป็นจุดเริ่มการรัน ค่าจะเป็น `"__main__"` จึงเรียก `main()` แล้วส่งค่าที่คืนกลับเป็น exit code ด้วย `SystemExit` ถ้านำเข้าโมดูลจากไฟล์อื่น บล็อกนี้จะไม่ทำงาน

## 3. ทดลองคำสั่งผิด

```powershell
.\.venv\Scripts\python.exe -m detlab unknown-command
$LASTEXITCODE
```

ควรเห็นข้อความว่าไม่รู้จัก argument และรหัส `2` ส่วน `$LASTEXITCODE` เป็นตัวแปรของ PowerShell ไม่ใช่ Python ให้ดูทันทีหลังรันโปรแกรมที่ต้องการตรวจ

## 4. Tests ช่วยอะไร

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

`unittest` เป็นเครื่องมือทดสอบที่มากับ Python, `discover` ค้นหาไฟล์ทดสอบ, `-s tests` ระบุโฟลเดอร์ และ `-v` แสดงชื่อการทดสอบ

ไฟล์ `tests/test_cli.py` รัน CLI จริงเป็น process ลูกด้วย `subprocess.run` ใช้ `sys.executable` เพื่อเลือก Python ตัวเดียวกับที่กำลังรันทดสอบ เก็บ stdout (ข้อความผลปกติ), stderr (ข้อความผิดพลาด) และ returncode มาเปรียบเทียบกับสิ่งที่คาดหวัง การตั้ง cwd ทำให้ทดสอบจากโฟลเดอร์โปรเจกต์เสมอ

มี 3 ข้อ: help จบด้วย 0 และมีข้อความสำคัญ, version แสดง 0.1.0, unknown-command จบด้วย 2 โดยไม่ส่งผลสำเร็จออก stdout

เราเห็นทั้ง 3 ข้อล้มเหลวก่อนสร้าง detlab แล้วจึงเขียนโปรแกรมให้ผ่าน จึงรู้ว่าการทดสอบตรวจจับกรณีโปรแกรมยังทำงานไม่ได้จริง

## 5. แบบฝึกหัดของคุณ

1. รัน help และ version ด้วยตัวเอง
2. แก้เฉพาะข้อความ `description` ใน `detlab/__main__.py` โดยคงคำว่า `Detection Readiness Lab` ไว้และเพิ่มข้อความแนะนำที่คุณต้องการ
3. รัน help อีกครั้ง แล้วสังเกตว่าส่วนไหนเปลี่ยน
4. รัน tests ควรยังผ่าน เพราะเราไม่ได้เปลี่ยนพฤติกรรม CLI หรือข้อความหลักที่ทดสอบ
5. ลองอธิบายว่า `-m detlab` กับ `--help` ส่งให้ใครทำงาน และทำไม `unknown-command` ได้ exit code 2

ทำแบบฝึกหัดแล้วบอกผลหรือข้อความผิดพลาดเพื่อเรียนต่อบทอ่านไฟล์ ไม่จำเป็นต้องจำ syntax ทั้งหมดก่อนเดินต่อ
