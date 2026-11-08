"""Validate recorded names only; no DNS lookup, executable or network operation."""
import re

HOSTS={'powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe'}
LABEL=re.compile(r'[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?',re.ASCII)
DEVICES={'CON','PRN','AUX','NUL','CONIN$','CONOUT$'} | {prefix+n for prefix in ['COM','LPT'] for n in '123456789¹²³'}


def windows_path_parts(value: str) -> tuple[list[str] | None,str]:
    """Validate the existing lexical drive-path/basename model without resolving a path.

    Retain historic Image diagnostics for DNS/WFP consumers. Callers requiring an
    absolute filename must additionally check the drive prefix; bare names pass here.
    """
    if any(ord(c)<32 or 127<=ord(c)<=159 or c in '"<>|*?' for c in value):
        return None,'Image has unsupported controls/Windows path characters'
    path=value.replace('/','\\')
    if '\\' in path:
        if not re.match(r'^[A-Za-z]:\\',path):
            return None,'Expected a drive-rooted image path or bare filename; namespace mapping required'
        parts=path[3:].split('\\')
    else:
        parts=[path]
    if any(not p or p in {'.','..'} or ':' in p or p.endswith((' ','.')) for p in parts):
        return None,'Image contains empty/dot/ADS/ambiguous path components'
    if any(p.split('.',1)[0].rstrip(' ').upper() in DEVICES for p in parts):
        return None,'Image has reserved DOS-device path components; binary identity needs mapping evidence'
    return parts,''


def script_host(value: str) -> tuple[bool | None,str]:
    parts,reason=windows_path_parts(value)
    if parts is None:
        return None,reason
    name=parts[-1]
    return name.isascii() and name.lower() in HOSTS,'Recorded exact script-host basename only; binary identity and authorization unverified'


def dns_name(value: str) -> tuple[bool | None,str]:
    if not value.isascii() or any(ord(c)<=32 or ord(c)==127 for c in value):
        return None,'QueryName must be conventional ASCII DNS text without whitespace or controls'
    name=value[:-1] if value.endswith('.') else value
    if not name or len(name)>253 or any(not LABEL.fullmatch(p) for p in name.split('.')):
        return None,'Unsupported DNS query-name syntax/label length; no lookup or repair attempted'
    return True,'Recorded DNS query name including local/single-label/service names; no externality, resolution, connection or C2 inferred'
