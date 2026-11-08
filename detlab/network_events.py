"""Read recorded Sysmon network flags only; no network or executable operations."""


def sysmon_initiated(value) -> tuple[bool | None, str]:
    if type(value) is bool:
        result = value
    elif isinstance(value, str) and value.isascii() and value.lower() in {'true', 'false'}:
        result = value.lower() == 'true'
    else:
        return None, 'Initiated must be a boolean or exact ASCII true/false string; numeric aliases and whitespace unsupported'
    return result, 'Recorded local-initiation flag of a Sysmon network event; application success, transfer, externality, authorization and C2 unverified'
