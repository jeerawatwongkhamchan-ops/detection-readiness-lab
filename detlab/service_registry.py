"""Interpret recorded service-key paths/actions; never access the Registry or SCM."""
import re

from detlab.registry import ALIASES


def service_root_key(value: str) -> tuple[bool | None, str]:
    if any(ord(c) < 32 for c in value):
        return None, 'TargetObject has controls outside the supported Registry path model'
    parts = value.casefold().split('\\')
    if parts[:2] == ['', 'registry'] and len(parts) >= 3:
        root = {'machine': 'machine', 'user': 'users'}.get(parts[2])
        parts = parts[3:]
    else:
        root = ALIASES.get(parts[0])
        if parts[0] in {'hkcr', 'hkey_classes_root', 'hkcc', 'hkey_current_config'}:
            root = 'other'
        parts = parts[1:]
    if root is None:
        return None, 'Unknown Registry hive spelling; source mapping evidence is required'
    if root != 'machine':
        return False, 'Known non-machine hive is outside the service/driver configuration tree'
    if not parts or any(not p for p in parts):
        return None, 'Registry path contains missing or empty components'
    if len(parts) >= 2 and parts[0] == 'system' and re.fullmatch(r'controlset\d+', parts[1]):
        return None, 'Numbered ControlSet needs active-control-set mapping; CurrentControlSet is not inferred'
    if parts[:3] != ['system', 'currentcontrolset', 'services']:
        return False, 'Outside the declared SYSTEM/CurrentControlSet/Services tree'
    if len(parts) != 4:
        return False, 'Target is the Services container or a nested key, not one direct service/driver key'
    return True, 'Direct service/driver configuration key; installation, execution and intent unconfirmed'


def registry_key_action(value: str) -> tuple[bool | None, str]:
    if value in {'CreateKey', 'DeleteKey'}:
        return True, f'Recorded {value} action only; no service installation/removal verified'
    if value in {'CreateValue', 'DeleteValue', 'SetValue', 'RenameKey', 'RenameValue'}:
        return False, 'Known Registry action is outside this key-create/delete rule'
    return None, 'Unrecognized EventType; expected an exact documented Registry action token'


def service_binary_value(value: str) -> tuple[bool | None, str]:
    location, reason = service_root_key(value)
    if location is None:
        return None, reason
    if location is True:
        return None, 'TargetObject identifies a service/driver key without the required value suffix'
    parts = value.split('\\')
    folded = [p.casefold() for p in parts]
    if folded[-1:] == ['imagepath']:
        owner = parts[:-1]
        target = 'ImagePath'
    elif folded[-2:] == ['parameters', 'servicedll']:
        owner = parts[:-2]
        target = 'Parameters/ServiceDll'
    else:
        return False, 'Recorded target is outside the canonical ImagePath or Parameters/ServiceDll shapes'
    matched, reason = service_root_key('\\'.join(owner))
    if matched is True:
        return True, (f'Canonical flattened {target} target; conventional key/value boundary assumed, '
                      'not independently verified. SetValue does not establish a different prior value or execution.')
    return matched, reason
