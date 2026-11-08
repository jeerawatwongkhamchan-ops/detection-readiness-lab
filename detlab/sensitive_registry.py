"""Match recorded Registry key locations; never open Registry keys or query secrets."""
import re

from detlab.registry import ALIASES


def sensitive_registry_tree(value: str) -> tuple[bool | None, str]:
    if any(ord(c)<32 for c in value):
        return None, 'ObjectName has controls outside the supported Registry key model'
    parts=value.casefold().split('\\')
    if parts[:2]==['','registry'] and len(parts)>=3:
        root={'machine':'machine','user':'users'}.get(parts[2])
        parts=parts[3:]
    else:
        root=ALIASES.get(parts[0])
        if parts[0] in {'hkcr','hkey_classes_root','hkcc','hkey_current_config'}:
            root='other'
        parts=parts[1:]
    if root is None:
        return None, 'Unknown Registry hive spelling; do not infer machine key identity'
    if any(not p for p in parts):
        return None, 'ObjectName has missing or empty Registry components'
    if root!='machine':
        return False, 'Known non-machine hive is outside the declared sensitive trees'
    if not parts:
        return None, 'ObjectName has missing or empty Registry components'
    if parts[0] in {'sam','security'}:
        return True, 'Recorded SAM/SECURITY tree; queried values and secret recovery are not shown'
    if (len(parts)>=4 and parts[0]=='system' and parts[2:4]==['control','lsa']
            and (parts[1]=='currentcontrolset' or re.fullmatch(r'controlset[0-9]{3}',parts[1]))):
        return True, 'Recorded LSA tree in a monitored control set; active-set identity and secret recovery unverified'
    return False, 'Recorded Registry key is outside the declared SAM/SECURITY/LSA trees'
