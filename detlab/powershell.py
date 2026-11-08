"""A conservative startup-argument model, not a PowerShell interpreter."""
from detlab.dns_queries import windows_path_parts


def powershell_image(value: str) -> tuple[bool | None, str]:
    """Strict lexical4688 image check; legacy Sysmon basename behavior is unchanged."""
    parts, reason = windows_path_parts(value)
    if parts is None:
        return None, reason.replace('Image', 'NewProcessName').replace('image path', 'process path')
    name = parts[-1]
    return name.isascii() and name.lower() == 'powershell.exe', 'Recorded exact Windows PowerShell basename only; binary identity and authorization unverified'


def win_basename(value: str) -> str:
    return value.replace("/", "\\").rsplit("\\", 1)[-1].casefold()


def split_windows_commandline(text: str) -> list[str]:
    # Deliberately reject incomplete evidence rather than emulate permissive EOF quoting.
    if "\x00" in text or "\r" in text or "\n" in text:
        raise ValueError("NUL/newline in command line is outside the supported model")
    args, index, size = [], 0, len(text)
    while index < size:
        while index < size and text[index] in " \t":
            index += 1
        if index == size:
            break
        token, quoted = [], False
        while index < size and (quoted or text[index] not in " \t"):
            if text[index] == "\\":
                start = index
                while index < size and text[index] == "\\":
                    index += 1
                count = index - start
                if index < size and text[index] == '"':
                    token.extend("\\" * (count // 2))
                    if count % 2:
                        token.append('"')
                        index += 1
                    else:
                        # Leave the quote for the common quote branch.
                        continue
                else:
                    token.extend("\\" * count)
            elif text[index] == '"':
                if quoted and index + 1 < size and text[index + 1] == '"':
                    token.append('"')
                    index += 2
                else:
                    quoted = not quoted
                    index += 1
            else:
                token.append(text[index])
                index += 1
        if quoted:
            raise ValueError("Unclosed double quote; startup arguments cannot be determined")
        args.append("".join(token))
    return args


# Only explicit spellings needed by this version; unknown syntax stays UNKNOWN.
FLAGS = {"-nologo", "-nol", "-noexit", "-noe", "-sta", "-mta", "-noprofile", "-nop",
         "-noninteractive", "-noni"}
VALUES = {"-executionpolicy", "-exec", "-ep", "-inputformat", "-inp", "-outputformat", "-out",
          "-windowstyle", "-w", "-configurationname", "-config", "-psconsolefile", "-version", "-v",
          "-encodedarguments"}
BODY = {"-command", "-c", "-file", "-f"}


def encoded_switch(text: str) -> tuple[bool | None, str]:
    try:
        args = split_windows_commandline(text)
    except ValueError as error:
        return None, str(error)
    if not args or not args[0]:
        return None, "Missing executable token"
    if win_basename(args[0]) not in {"powershell", "powershell.exe"}:
        return False, "Command executable token is not powershell[.exe]"
    index = 1
    while index < len(args):
        switch = args[index].casefold()
        if switch in BODY or switch in VALUES or switch in {"-enc", "-encodedcommand"}:
            if index + 1 == len(args) or not args[index + 1].strip():
                return None, f"Missing or ambiguous value after startup argument {args[index]}"
            if switch in BODY:
                return False, f"{args[index]} starts a script/command body; body text is not a host switch"
            if args[index + 1].startswith("-"):
                return None, f"Missing or ambiguous value after startup argument {args[index]}"
            if switch in {"-enc", "-encodedcommand"}:
                return True, f"Startup argument {args[index]} at token {index} has a nonempty value (not decoded or executed)"
            index += 2
        elif switch in FLAGS:
            index += 1
        elif not switch.startswith("-"):
            return False, "Implicit script/command body reached before an encoded startup switch"
        else:
            return None, f"Unsupported startup argument {args[index]}; no confident decision"
    return False, "No supported encoded startup switch before the command/script body"
