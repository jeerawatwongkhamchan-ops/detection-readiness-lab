"""Lexical interpretation of recorded raw-read metadata; no device or file access."""
import re
from detlab.dns_queries import windows_path_parts

DISK = re.compile(r'\\Device\\(?:HarddiskVolume[0-9]+|Harddisk[0-9]+\\DR[0-9]+)', re.I | re.ASCII)
CDROM = re.compile(r'\\Device\\CdRom[0-9]+', re.I | re.ASCII)


def recorded_executable(value: str) -> tuple[bool | None, str]:
    parts, reason = windows_path_parts(value)
    if parts is None:
        return None, reason
    suffix = parts[-1][-4:]
    return suffix.isascii() and suffix.lower() == '.exe', 'Recorded final .exe suffix only; System pseudoimage/other suffixes outside scope, not trusted; binary authenticity and authorization unverified'


def raw_disk_device(value: str) -> tuple[bool | None, str]:
    if DISK.fullmatch(value):
        return True, 'Recorded native disk root syntax only; actual device identity, drive mapping, recovered content and maliciousness unverified'
    if CDROM.fullmatch(value):
        return False, 'Recorded native CD-ROM root is outside the fixed harddisk/volume subset, not a safety verdict'
    return None, 'Unsupported Device syntax/namespace or file suffix; expected exact native disk root, no alias expansion or drive mapping'
