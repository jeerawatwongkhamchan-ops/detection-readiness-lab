"""Interpret recorded WFP metadata only; no drive lookup or network operation."""
import re
import ipaddress
from detlab.dns_queries import script_host

NATIVE=re.compile(r'\\device\\harddiskvolume[0-9]+\\(.+)',re.I|re.ASCII)


def wfp_script_host(value: str) -> tuple[bool | None,str]:
    path=value.replace('/','\\')
    native=NATIVE.fullmatch(path)
    if native:
        # A placeholder validates tail syntax only; it is never a resolved or reported drive.
        result,reason=script_host('X:\\'+native[1])
        return result,'Recorded NT volume tail only, no drive mapping or binary identity verification. '+reason
    return script_host(value)


def wfp_direction(value: str) -> tuple[bool | None,str]:
    if value=='%%14593' or (value.isascii() and value.lower()=='outbound'):
        return True,'Recorded outbound WFP permit direction; no remote acceptance or data transfer inferred'
    if value=='%%14592' or (value.isascii() and value.lower()=='inbound'):
        return False,'Recorded inbound direction is outside the outbound rule'
    return None,'Unsupported Direction token; no localized text, numeric alias or Message inference'


def wildcard_bind(value: str) -> tuple[bool | None,str]:
    if '%' in value:
        return None,'Scoped IP literal needs interface mapping; no wildcard assumption'
    try:
        address=ipaddress.ip_address(value)
    except ValueError:
        return None,'SourceAddress must be one unscoped IPv4/IPv6 literal; no resolution or repair attempted'
    # Keep mapped IPv4 addresses outside this exact IPv4/IPv6 wildcard contract across Python versions.
    unspecified=address.is_unspecified and (address.version==4 or address.ipv4_mapped is None)
    return unspecified,'Recorded unspecified-address bind permission only; not proof of listening, inbound reachability or connection'
