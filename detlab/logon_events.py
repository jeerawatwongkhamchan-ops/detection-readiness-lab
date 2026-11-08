"""Validate supplied LogonType only; no authentication or network operations."""
import re

def network_logon(value) -> tuple[bool | None,str]:
    if type(value) is int and 0 <= value <= 0xffffffff:
        parsed=value
    elif isinstance(value,str) and re.fullmatch(r'0|[1-9][0-9]{0,9}',value) and int(value)<=0xffffffff:
        parsed=int(value)
    else:
        return None,'LogonType requires uint32 integer or canonical ASCII decimal string; no bool/float/whitespace coercion'
    return parsed==3,'Recorded Network logon type3 only; not remote origin, lateral movement, application access or authorization proof'
