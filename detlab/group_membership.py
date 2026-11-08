"""Restricted wrapped SID list syntax, not directory lookup or token access validation."""
import re

def admin_membership(value: str) -> tuple[bool | None,str]:
    if not isinstance(value,str) or not value.isascii() or any(ord(c)<32 and c not in ' \t\r\n' or ord(c)==127 for c in value):
        return None,'GroupMembership requires ASCII wrapped SID tokens separated by whitespace'
    tokens=value.split()
    if not tokens or any(not re.fullmatch(r'%\{S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}\}',t) for t in tokens):
        return None,'Unsupported SID list: require complete %{S-1-...} tokens; no mixed text or lookup'
    return '%{S-1-5-32-544}' in tokens,'Exact Administrators SID in this recorded group-list segment; not membership change, effective access, elevation, authorization or complete session membership proof'
