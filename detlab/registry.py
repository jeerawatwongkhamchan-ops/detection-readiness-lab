"""Parse recorded Registry paths only; never read or write the Windows Registry."""
import re

ALIASES = {"hklm": "machine", "hkey_local_machine": "machine", "hkcu": "current_user",
           "hkey_current_user": "current_user", "hku": "users", "hkey_users": "users"}
PREFIX = ["software", "microsoft", "windows", "currentversion"]


def run_value_path(value: str) -> tuple[bool | None, str]:
    if any(c in value for c in "\x00\r\n"):
        return None, "TargetObject contains control characters outside the supported path model"
    parts = value.casefold().split("\\")
    if parts[:2] == ["", "registry"] and len(parts) >= 3:
        root = {"machine": "machine", "user": "users"}.get(parts[2])
        parts = parts[3:]
    else:
        root = ALIASES.get(parts[0])
        if parts[0] in {"hkcr", "hkey_classes_root", "hkcc", "hkey_current_config"}:
            return False, "Known hive is outside the supported machine/user Run keys"
        parts = parts[1:]
    if root is None:
        return None, "Unknown registry hive spelling; no confident path interpretation"
    if not parts or any(part == "" for part in parts):
        return None, "Registry path contains missing or empty components"
    if root == "users":
        user_hive, parts = parts[0], parts[1:]
        if user_hive.endswith("_classes"):
            return False, "User classes hive is not the supported user Run-key view"
        if user_hive != ".default" and not re.fullmatch(r"s-\d+-\d+(?:-\d+)*", user_hive):
            return None, "Unsupported user-hive identity; expected a SID-shaped hive"
    if parts[:2] == ["software", "wow6432node"]:
        parts = [parts[0]] + parts[2:]
    if parts[:4] != PREFIX:
        return False, "Registry path is outside the declared CurrentVersion Run-key location"
    if len(parts) < 5 or parts[4] not in {"run", "runonce"}:
        return False, "Key component is neither Run nor RunOnce"
    if len(parts) == 5:
        return None, "TargetObject identifies a key but no value component"
    if len(parts) != 6:
        return None, "Ambiguous flattened target: nested subkey or a value name containing backslashes"
    return True, f"Direct value under {parts[4]} in the supported {root} hive/view; execution and authorization unconfirmed"
