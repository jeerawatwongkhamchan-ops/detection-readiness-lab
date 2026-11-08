"""Recorded-path/signature heuristics only: no DLL loads, filesystem or ACL queries."""
import re


def recorded_boolean(value) -> bool:
    if type(value) is bool:
        return value
    if isinstance(value, str) and value.casefold() in {"true", "false"}:
        return value.casefold() == "true"
    raise ValueError("Signed must be a boolean or true/false string; absent/error/unknown is not unsigned")


def candidate_dll_location(value: str) -> tuple[bool | None, str]:
    if any(ord(c) < 32 or c in '\"<>|' for c in value):
        return None, "ImageLoaded has forbidden controls/name characters outside the supported path model"
    path = value.replace("/", "\\").casefold()
    if path.startswith("\\\\?\\"):
        path = path[4:]
        if not re.match(r"^[a-z]:\\", path):
            return None, "Only extended local drive paths are supported"
    if path.startswith("\\\\"):
        parts = path[2:].split("\\")
        if len(parts) < 3 or any(not p or p in {".", ".."} or p.endswith((" ", "."))
                                 or any(c in p for c in ":*?") for p in parts):
            return None, "Malformed or unresolved UNC path"
        return False, "UNC is outside this local-location heuristic; not a safety verdict"
    if not re.match(r"^[a-z]:\\", path):
        return None, "Expected a drive-rooted path; relative/device/environment paths need mapping evidence"
    parts = path.split("\\")
    if any(not p or p in {".", ".."} or p.endswith((" ", ".")) for p in parts[1:]):
        return None, "Empty/dot/ambiguous Windows path components"
    if any(":" in p or "*" in p or "?" in p for p in parts[1:]):
        return None, "ADS/wildcard syntax is outside the supported image path model"
    if not parts[-1].endswith(".dll"):
        return False, "Recorded module filename does not have the .dll suffix"
    directories = parts[1:-1]
    user_location = (len(directories) >= 3 and directories[0] == "users"
                     and directories[2] in {"appdata", "downloads", "desktop"})
    temp_location = directories[:1] == ["temp"] or directories[:2] == ["windows", "temp"]
    if user_location or temp_location:
        return True, "DLL in a declared user/Temp candidate path; actual ACLs and maliciousness are unverified"
    return False, "Recorded path is outside the declared user/Temp directories; not proof of benignness"
