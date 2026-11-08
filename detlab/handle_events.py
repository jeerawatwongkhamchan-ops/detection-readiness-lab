"""Recorded PID syntax only; no process lookup or handle operations."""
import re


def handle_nonzero(value) -> tuple[bool | None,str]:
    if type(value) is int and 0<=value<=0xffffffffffffffff:
        parsed=value
    elif isinstance(value,str) and re.fullmatch(r'0[xX][0-9a-fA-F]{1,16}',value):
        parsed=int(value,16)
    else:
        return None,'HandleId must be uint64 integer or 0x-prefixed hex string; no coercion or handle lookup'
    return parsed!=0,'Recorded nonzero handle syntax only; no object identity, prior access, deletion or authorization proof'


def recorded_pid(value) -> int:
    if type(value) is int and 0<=value<=0xffffffff:
        return value
    if isinstance(value,str) and re.fullmatch(r'0[xX][0-9a-fA-F]{1,8}',value):
        return int(value,16)
    raise ValueError('PID must be uint32 integer or 0x-prefixed hex string; no boolean/float/decimal-string coercion')
