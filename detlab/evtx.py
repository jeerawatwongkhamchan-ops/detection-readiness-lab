"""Import offline Sysmon Process Create and Process Access records on Windows."""

import hashlib
import json
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from detlab.inputs import MAX_EVENTS, MAX_INPUT_BYTES

MAX_EVTX_BYTES = 64 * 1024 * 1024
MAX_XML_BYTES = 32 * 1024 * 1024
PROVIDER = "Microsoft-Windows-Sysmon"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
RULE_FIELDS_BY_EVENT_ID = {1: ("Image", "CommandLine"), 10: ("TargetImage", "GrantedAccess")}


def read_windows_xml(snapshot: Path) -> str:
    if os.name != "nt":
        raise ValueError("EVTX import requires Windows. Copy the resulting JSONL to any supported OS for evaluation.")
    reader = Path(os.environ["SystemRoot"]) / "System32/wevtutil.exe"
    command = [str(reader), "qe", str(snapshot), "/lf:true", "/f:xml", "/e:Events",
               "/rd:false", f"/c:{MAX_EVENTS + 1}", "/uni:true"]
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        try:
            result = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=60, check=False)
        except subprocess.TimeoutExpired as error:
            raise ValueError("Windows EVTX reader timed out. Export a smaller archive.") from error
        if result.returncode:
            stderr.seek(0)
            error_bytes = stderr.read(4096)
            encoding = "utf-16-le" if error_bytes.startswith(b"\xff\xfe") or b"\x00" in error_bytes else "utf-8"
            detail = error_bytes.decode(encoding, errors="replace").strip("\ufeff\x00\r\n ")
            raise ValueError(f"Windows EVTX reader failed ({result.returncode}): {detail}")
        stdout.seek(0)
        raw = stdout.read(MAX_XML_BYTES + 1)
    if len(raw) > MAX_XML_BYTES:
        raise ValueError("Rendered EVTX exceeds the 32 MiB XML limit. Export a smaller archive.")
    try:
        return raw.decode("utf-16-le").lstrip("\ufeff")
    except UnicodeError as error:
        raise ValueError("Windows EVTX reader returned invalid UTF-16 XML") from error


def normalize_sysmon_xml(xml: str, digest: str, *, event_id: int = 1) -> tuple[list[dict], dict]:
    if type(event_id) is not int or event_id not in RULE_FIELDS_BY_EVENT_ID:
        raise ValueError("Supported Sysmon Event IDs are 1 and 10")
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("DTD and entity declarations are forbidden in event XML")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as error:
        raise ValueError(f"Invalid Windows event XML: {error}") from error
    if root.tag != "Events" or any(event.tag != NS + "Event" for event in root):
        raise ValueError("Expected Windows event XML inside an Events element")
    if len(root) > MAX_EVENTS:
        raise ValueError(f"EVTX exceeds the {MAX_EVENTS} scanned record limit. Export a smaller archive.")

    rows = []
    seen = set()
    missing = dict.fromkeys(RULE_FIELDS_BY_EVENT_ID[event_id], 0)
    for index, event in enumerate(root, 1):
        system = event.find(NS + "System")
        provider = event.find(f"{NS}System/{NS}Provider")
        if system is None or provider is None or not provider.get("Name"):
            raise ValueError(f"Record {index}: missing Windows System/Provider metadata")
        raw_event_id = system.findtext(NS + "EventID", "")
        if not raw_event_id.isascii() or not raw_event_id.isdecimal():
            raise ValueError(f"Record {index}: missing or invalid EventID")
        if provider.get("Name") != PROVIDER or raw_event_id != str(event_id):
            continue
        record = system.findtext(NS + "EventRecordID", "")
        if not record.isascii() or not record.isdecimal() or len(record) > 20:
            raise ValueError(f"Record {index}: missing or invalid EventRecordID")
        record_id = int(record)
        if record_id in seen:
            raise ValueError(f"Record {index}: duplicate Sysmon EventRecordID {record_id}")
        seen.add(record_id)
        time = system.find(NS + "TimeCreated")
        row = {
            "event_id": f"sysmon-evtx:{digest}:{record_id}",
            "source": PROVIDER,
            "EventID": event_id,
            "Computer": system.findtext(NS + "Computer"),
            "timestamp": time.get("SystemTime") if time is not None else None,
            "external_provenance": {
                "source_sha256": digest,
                "record_id": record_id,
                "record_index": index,
                "channel": system.findtext(NS + "Channel"),
            },
        }
        for data in event.findall(f"{NS}EventData/{NS}Data"):
            name = data.get("Name")
            if not name or name in row or len(data):
                raise ValueError(f"Record {record_id}: invalid, duplicate, or reserved EventData field {name!r}")
            row[name] = data.text or ""
        for field in missing:
            missing[field] += not row.get(field, "").strip()
        rows.append(row)
    return rows, {"scanned": len(root), "imported": len(rows), "skipped": len(root) - len(rows),
                  "missing_fields": missing, "source_sha256": digest}


def import_sysmon_evtx(source: Path, output: Path, *, event_id: int = 1) -> dict:
    if source.suffix.lower() != ".evtx" or output.suffix.lower() != ".jsonl":
        raise ValueError("Use an .evtx input and a .jsonl output")
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}. Choose a new .jsonl path.")
    with source.open("rb") as stream:
        raw = stream.read(MAX_EVTX_BYTES + 1)
    if len(raw) > MAX_EVTX_BYTES:
        raise ValueError("EVTX exceeds the 64 MiB archive limit. Export a smaller archive.")
    if not raw.startswith(b"ElfFile\x00"):
        raise ValueError("Input does not have a Windows EVTX file signature")
    digest = hashlib.sha256(raw).hexdigest()
    with tempfile.TemporaryDirectory(prefix="detlab-evtx-") as folder:
        snapshot = Path(folder) / "archive.evtx"
        snapshot.write_bytes(raw)
        rows, summary = normalize_sysmon_xml(read_windows_xml(snapshot), digest, event_id=event_id)
    payload = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode("utf-8")
    if len(payload) > MAX_INPUT_BYTES:
        raise ValueError("Normalized JSONL exceeds the 10 MiB Detlab input limit. Export a smaller archive.")
    output.parent.mkdir(parents=True, exist_ok=True)
    stream = output.open("xb")
    try:
        with stream:
            stream.write(payload)
    except OSError:
        output.unlink(missing_ok=True)
        raise
    return summary
