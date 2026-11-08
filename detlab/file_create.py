"""Conservative lexical Event11 file checks. No filesystem access or script execution."""
import re
from detlab.dns_queries import windows_path_parts

EXTENSIONS = {'.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.bat', '.cmd'}


def candidate_script_location(value: str) -> tuple[bool | None, str]:
    parts, reason = windows_path_parts(value)
    if parts is None:
        return None, reason.replace('Image', 'TargetFilename').replace('image path', 'file path')
    if not re.match(r'^[A-Za-z]:[\\/]', value):
        return None, 'TargetFilename requires a drive-rooted path; no namespace or environment mapping attempted'
    p = [part.lower() for part in parts]
    candidate = ((len(p) >= 4 and p[0] == 'users' and p[2] in {'appdata', 'downloads', 'desktop'})
                 or (len(p) >= 3 and p[:2] == ['windows', 'temp'])
                 or (len(p) >= 2 and p[0] == 'temp'))
    return candidate, 'Declared user/Temp folder components only; actual ACL, ownership and authorization unverified'


def script_extension(value: str) -> tuple[bool | None, str]:
    parts, reason = windows_path_parts(value)
    if parts is None:
        return None, reason.replace('Image', 'TargetFilename').replace('image path', 'file path')
    name = parts[-1]
    dot = name.rfind('.')
    suffix = name[dot:] if dot >= 0 else ''
    return suffix.isascii() and suffix.lower() in EXTENSIONS, 'Recorded final filename suffix only; script contents, execution and maliciousness unverified'
