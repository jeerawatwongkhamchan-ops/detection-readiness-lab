"""Validate supplied local pipe-name text; never open or connect to a pipe."""
import re
LOCAL=re.compile(r'\\[A-Za-z0-9_.{}-]+(?:\\[A-Za-z0-9_.{}-]+)*',re.ASCII)


def named_pipe(value: str) -> tuple[bool | None,str]:
    if not LOCAL.fullmatch(value) or any(p in {'.','..'} for p in value.split('\\')[1:]):
        return None,'Unsupported or anonymous PipeName; require recorded local ASCII name, no HTML decoding or namespace repair'
    return True,'Recorded local pipe-name syntax only; peer identity, impersonation, payload transfer, authorization and C2 unverified'
