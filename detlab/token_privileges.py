"""Parse recorded privilege names for4703/4673; no token or process operations."""
import re

MONITORED = {
    'SeDebugPrivilege', 'SeImpersonatePrivilege', 'SeTcbPrivilege', 'SeCreateTokenPrivilege',
    'SeAssignPrimaryTokenPrivilege', 'SeLoadDriverPrivilege', 'SeBackupPrivilege',
    'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeSystemEnvironmentPrivilege',
}
NAME = re.compile(r'Se[A-Za-z]+Privilege', re.IGNORECASE | re.ASCII)
WHITESPACE = ' \t\r\n'


def privilege_tokens(value: str, field_name: str = 'EnabledPrivilegeList') -> tuple[list[str] | None, str]:
    """Shared syntax parser; default diagnostics retain the original4703 contract."""
    if not value.isascii() or any(ord(c) < 32 and c not in WHITESPACE or ord(c) == 127 for c in value):
        return None, f'{field_name} requires ASCII names separated by spaces, tabs, CR or LF'
    text = value.strip(WHITESPACE)
    if text == '-':
        return [], ''
    tokens = text.split()
    if not tokens or any(not NAME.fullmatch(token) for token in tokens):
        return None, 'Expected complete Se...Privilege tokens or standalone hyphen; mixed or malformed lists are unsupported'
    return tokens, ''


def privilege_any(value: str) -> tuple[bool | None, str]:
    tokens, reason = privilege_tokens(value)
    if tokens is None:
        return None, reason
    if not tokens:
        return False, 'Standalone hyphen records no enabled privilege names; disabled privileges are not substituted'
    names = {token.lower() for token in tokens}
    matched = sorted(name for name in MONITORED if name.lower() in names)
    return bool(matched), ('Matched monitored enabled privilege names: ' + (', '.join(matched) or 'none')
        + '; recorded token enablement only, not new user-right assignment, actual use, elevation or authorization proof')


def privilege_named(value: str) -> tuple[bool | None, str]:
    tokens, reason = privilege_tokens(value, 'PrivilegeList')
    if tokens is None:
        return None, reason
    if not tokens:
        return False, 'Standalone hyphen records no named privileges in service-call attempt; no enablement inference'
    return True, ('Recorded complete privilege names in service-call attempt: ' + ', '.join(tokens)
        + '; name syntax only, not sensitivity classification; token enablement, call success, actual use, authorization and elevation unverified')


def privilege_assigned(value: str) -> tuple[bool | None, str]:
    tokens, reason = privilege_tokens(value, 'PrivilegeList')
    if tokens is None:
        return None, reason
    monitored = MONITORED | {'SeSecurityPrivilege', 'SeAuditPrivilege', 'SeEnableDelegationPrivilege'}
    names = {token.lower() for token in tokens}
    matched = sorted(name for name in monitored if name.lower() in names)
    return bool(matched), ('Monitored privileges assigned to recorded new logon: ' + (', '.join(matched) or 'none')
        + '; not token enablement, privilege use, new account-right policy change, elevation or authorization proof')
