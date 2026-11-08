from detlab.final_profiles import PROFILES as FINAL_PROFILES, specs as final_specs, check as final_check
SCRIPTBLOCK_SELECTORS=(("selection_client","ScriptBlockText","contains"),("selection_method","ScriptBlockText","contains"))
TOKEN_PERMISSION_SELECTORS=(("selection_channel","Channel","equals"),("selection_object","ObjectType","equals"))
from detlab.group_membership import admin_membership
MEMBERSHIP_SELECTORS=(("selection_channel","Channel","equals"),("selection_group","GroupMembership","admin_membership"))
SECURITY_TERMINATION_SELECTORS=(("selection_channel","Channel","equals"),("selection_process","ProcessName","script_host"))
from detlab.logon_events import network_logon
NETWORK_LOGON_SELECTORS=(("selection_channel","Channel","equals"),("selection_type","LogonType","network_logon"))
TERMINATION_SELECTORS=(("selection_image","Image","script_host"),)
from detlab.provider_start import provider_check
PROVIDER_SELECTORS=(("selection_context","Message","provider_context"),("selection_encoded","Message","provider_encoded"))
LOGON_SELECTORS=(("selection_channel","Channel","equals"),("selection_privilege","PrivilegeList","privilege_assigned"))
import re
from detlab.legacy_host import legacy_check

LEGACY_SELECTORS=(("selection_context","Message","legacy_context"),("selection_encoded","Message","legacy_host_encoded"))
from detlab.handle_events import recorded_pid, handle_nonzero

CLOSE_SELECTORS=(("selection_channel","Channel","equals"),("selection_process","ProcessName","script_host"),("selection_handle","HandleId","handle_nonzero"))

DUP_SELECTORS=(("selection_channel","Channel","equals"),("selection_source","SourceProcessId","pid_different"),("selection_target","TargetProcessId","pid_valid"))
from detlab.pipe_events import named_pipe

PIPE_SELECTORS = (("selection_image", "Image", "script_host"), ("selection_pipe", "PipeName", "named_pipe"), ("selection_action", "EventType", "equals"))

from detlab.powershell import encoded_switch, win_basename, powershell_image
from detlab.registry import run_value_path
from detlab.image_load import candidate_dll_location, recorded_boolean
from detlab.service_registry import service_root_key, registry_key_action, service_binary_value
from detlab.sensitive_registry import sensitive_registry_tree
from detlab.module_logging import module_check
from detlab.dns_queries import script_host, dns_name
from detlab.wfp_events import wfp_script_host, wfp_direction, wildcard_bind
from detlab.file_create import candidate_script_location, script_extension
from detlab.token_privileges import privilege_any, privilege_named, privilege_assigned
from detlab.network_events import sysmon_initiated
from detlab.raw_access import recorded_executable, raw_disk_device


SELECTORS = (
    ("selection_image", "Image", "endswith"),
    ("selection_commandline", "CommandLine", "contains"),
)
V2_SELECTORS = (
    ("selection_image", "Image", "win_basename"),
    ("selection_commandline", "CommandLine", "powershell_encoded_switch"),
)
ACCESS_SELECTORS = (
    ("selection_target", "TargetImage", "win_basename"),
    ("selection_access", "GrantedAccess", "bitmask_any"),
)
REGISTRY_SELECTORS = (
    ("selection_path", "TargetObject", "registry_run_value"),
    ("selection_action", "EventType", "equals"),
)
AUDIT_SELECTORS = (
    ("selection_event", "EventID", "equals"),
    ("selection_channel", "Channel", "equals"),
)
IMAGE_SELECTORS = (
    ("selection_path", "ImageLoaded", "candidate_dll_location"),
    ("selection_unsigned", "Signed", "boolean_equals"),
)
SERVICE_SELECTORS = (
    ("selection_path", "TargetObject", "service_root_key"),
    ("selection_action", "EventType", "registry_key_action"),
)
SERVICE_VALUE_SELECTORS = (
    ("selection_path", "TargetObject", "service_binary_value"),
    ("selection_action", "EventType", "equals"),
)
SENSITIVE_READ_SELECTORS = (
    ("selection_type", "ObjectType", "equals"),
    ("selection_path", "ObjectName", "sensitive_registry_tree"),
    ("selection_access", "AccessMask", "bitmask_any"),
)
MODULE_SELECTORS = (
    ("selection_command", "Payload", "module_command"),
    ("selection_type", "Payload", "module_typename"),
)
DNS_SELECTORS = (
    ("selection_image", "Image", "script_host"),
    ("selection_query", "QueryName", "dns_name"),
)
WFP_SELECTORS = (
    ("selection_application", "Application", "wfp_script_host"),
    ("selection_direction", "Direction", "wfp_direction"),
)
BIND_SELECTORS = (
    ("selection_application", "Application", "wfp_script_host"),
    ("selection_address", "SourceAddress", "wildcard_bind"),
)
FILE_SELECTORS = (
    ("selection_path", "TargetFilename", "candidate_script_location"),
    ("selection_extension", "TargetFilename", "script_extension"),
)
PRIVILEGE_SELECTORS = (
    ("selection_channel", "Channel", "equals"),
    ("selection_privilege", "EnabledPrivilegeList", "privilege_any"),
)
NETWORK_SELECTORS = (
    ("selection_image", "Image", "script_host"),
    ("selection_initiated", "Initiated", "sysmon_initiated"),
)
RAW_SELECTORS = (
    ("selection_image", "Image", "recorded_executable"),
    ("selection_device", "Device", "raw_disk_device"),
)
CALL_SELECTORS = (
    ("selection_process", "ProcessName", "script_host"),
    ("selection_privilege", "PrivilegeList", "privilege_named"),
)
SECURITY_PS_SELECTORS = (
    ("selection_image", "NewProcessName", "powershell_image"),
    ("selection_commandline", "CommandLine", "powershell_encoded_switch"),
)


def source_contract(rule: dict) -> dict:
    category=rule["logsource"].get("category")
    if category in FINAL_PROFILES:
        source,event_id,_=FINAL_PROFILES[category]
        return {"source":source,"EventID":event_id}
    if rule["logsource"].get("category") == "scriptblock_download":
        return {"source":"Microsoft-Windows-PowerShell","EventID":4104}
    if rule["logsource"].get("category") == "token_permissions":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4670}
    if rule["logsource"].get("category") == "admin_membership":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4627}
    if rule["logsource"].get("category") == "network_logoff":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4634}
    if rule["logsource"].get("category") == "security_script_termination":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4689}
    if rule["logsource"].get("category") == "network_logon":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4624}
    if rule["logsource"].get("category") == "script_termination":
        return {"source":"Microsoft-Windows-Sysmon","EventID":5}
    if rule["logsource"].get("category") == "script_pipe_create":
        return {"source":"Microsoft-Windows-Sysmon","EventID":17}
    if rule["logsource"].get("category") == "provider_start_encoded":
        return {"source":"PowerShell","EventID":600}
    if rule["logsource"].get("category") == "special_logon":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4672}
    if rule["logsource"].get("category") == "script_handle_close":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4658}
    if rule["logsource"].get("category") == "legacy_host_encoded":
        return {"source":"PowerShell","EventID":800}
    if rule["logsource"].get("category") == "cross_process_handle":
        return {"source":"Microsoft-Windows-Security-Auditing","EventID":4690}
    if rule["logsource"].get("category") == "script_pipe_connect":
        return {"source": "Microsoft-Windows-Sysmon", "EventID": 18}
    if rule["logsource"].get("category") == "security_powershell_encoded":
        return {"source": "Microsoft-Windows-Security-Auditing", "EventID": 4688}
    if rule["logsource"].get("category") == "script_privileged_call":
        return {"source": "Microsoft-Windows-Security-Auditing", "EventID": 4673}
    if rule["logsource"].get("category") == "token_privilege_enable":
        return {"source": "Microsoft-Windows-Security-Auditing", "EventID": 4703}
    if rule["logsource"].get("category") == "wfp_script_bind":
        return {"source": "Microsoft-Windows-Security-Auditing", "EventID": 5158}
    if rule["logsource"].get("category") == "wfp_script_outbound":
        return {"source": "Microsoft-Windows-Security-Auditing", "EventID": 5156}
    if rule["logsource"].get("category") == "powershell_module_webclient":
        return {"source": "Microsoft-Windows-PowerShell", "EventID": 4103}
    if rule["logsource"].get("category") == "registry_sensitive_handle":
        return {"source": "Microsoft-Windows-Security-Auditing", "EventID": 4656}
    if rule["logsource"].get("category") == "registry_sensitive_read":
        return {"source": "Microsoft-Windows-Security-Auditing", "EventID": 4663}
    if rule["logsource"].get("category") == "audit_log_clear":
        return {"source": "Microsoft-Windows-Eventlog", "EventID": 1102}
    event_id = {"process_access": 10, "registry_set": 13, "image_load": 7, "registry_service_key": 12,
                "registry_service_value": 13, "dns_query_script": 22, "file_create_script": 11, "file_delete_script": 23,
                "network_script_initiated": 3, "raw_disk_executable": 9}.get(rule["logsource"].get("category"), 1)
    return {"source": "Microsoft-Windows-Sysmon", "EventID": event_id}


def required_fields(rule: dict) -> list[str]:
    return list(dict.fromkeys(["source", "EventID"] + [field for _, field, _ in selector_specs(rule)]))


def access_mask(value) -> int:
    if type(value) is int and 0 <= value <= 0xFFFFFFFF:
        return value
    if isinstance(value, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", value):
        return int(value, 16)
    raise ValueError("access mask must be an unsigned 32-bit integer or 0x-prefixed hex string")


def selector_specs(rule: dict) -> tuple:
    detection = rule["detection"]
    if rule["logsource"].get("category") in FINAL_PROFILES:
        return final_specs(rule["logsource"]["category"])
    if rule["logsource"].get("category") == "scriptblock_download":
        return SCRIPTBLOCK_SELECTORS
    if rule["logsource"].get("category") == "token_permissions":
        return TOKEN_PERMISSION_SELECTORS
    if rule["logsource"].get("category") == "admin_membership":
        return MEMBERSHIP_SELECTORS
    if rule["logsource"].get("category") == "security_script_termination":
        return SECURITY_TERMINATION_SELECTORS
    if rule["logsource"].get("category") in {"network_logon","network_logoff"}:
        return NETWORK_LOGON_SELECTORS
    if rule["logsource"].get("category") == "script_termination":
        return TERMINATION_SELECTORS
    if rule["logsource"].get("category") == "provider_start_encoded":
        return PROVIDER_SELECTORS
    if rule["logsource"].get("category") == "special_logon":
        return LOGON_SELECTORS
    if rule["logsource"].get("category") == "script_handle_close":
        return CLOSE_SELECTORS
    if rule["logsource"].get("category") == "legacy_host_encoded":
        return LEGACY_SELECTORS
    if rule["logsource"].get("category") == "cross_process_handle":
        return DUP_SELECTORS
    if rule["logsource"].get("category") in {"script_pipe_connect","script_pipe_create"}:
        return PIPE_SELECTORS
    if rule["logsource"].get("category") == "security_powershell_encoded":
        return SECURITY_PS_SELECTORS
    if rule["logsource"].get("category") == "script_privileged_call":
        return CALL_SELECTORS
    if rule["logsource"].get("category") == "raw_disk_executable":
        return RAW_SELECTORS
    if rule["logsource"].get("category") == "network_script_initiated":
        return NETWORK_SELECTORS
    if rule["logsource"].get("category") == "token_privilege_enable":
        return PRIVILEGE_SELECTORS
    if rule["logsource"].get("category") in {"file_create_script", "file_delete_script"}:
        return FILE_SELECTORS
    if rule["logsource"].get("category") == "wfp_script_bind":
        return BIND_SELECTORS
    if rule["logsource"].get("category") == "wfp_script_outbound":
        return WFP_SELECTORS
    if rule["logsource"].get("category") == "dns_query_script":
        return DNS_SELECTORS
    if rule["logsource"].get("category") == "powershell_module_webclient":
        return MODULE_SELECTORS
    if rule["logsource"].get("category") in {"registry_sensitive_read", "registry_sensitive_handle"}:
        return SENSITIVE_READ_SELECTORS
    if rule["logsource"].get("category") == "registry_service_value":
        return SERVICE_VALUE_SELECTORS
    if rule["logsource"].get("category") == "registry_service_key":
        return SERVICE_SELECTORS
    if rule["logsource"].get("category") == "image_load":
        return IMAGE_SELECTORS
    if rule["logsource"].get("category") == "audit_log_clear":
        return AUDIT_SELECTORS
    if rule["logsource"].get("category") == "registry_set":
        return REGISTRY_SELECTORS
    if rule["logsource"].get("category") == "process_access":
        return ACCESS_SELECTORS
    if (detection.get("selection_image") == {"Image|win_basename": "powershell.exe"}
            and detection.get("selection_commandline") == {"CommandLine|powershell_encoded_switch": "EncodedCommand"}):
        return V2_SELECTORS
    return SELECTORS


def comparison_policy(rule: dict) -> str:
    if rule["logsource"].get("category") in FINAL_PROFILES:
        return "Fixed lifecycle/listener visibility; literal English message markers include normal activity and untrusted text. No attack, identity, success, external reachability or authorization inference."
    if rule["logsource"].get("category") == "scriptblock_download":
        return "Detlab4104: case-insensitive literal System.Net.WebClient and DownloadData co-occurrence in supplied script-block text; includes comments/strings, no AST, invocation, transfer, execution success or authorization proof"
    if rule["logsource"].get("category") == "token_permissions":
        return "Detlab4670: fixed Security channel/Token object permission-change audit; not token privilege enablement, effective access, elevation or authorization proof; descriptors raw"
    if rule["logsource"].get("category") == "admin_membership":
        return "Detlab4627: Security and exact Administrators SID in recorded segment; not membership change, effective access, elevation, authorization or complete session group-list proof"
    if rule["logsource"].get("category") == "network_logoff":
        return "Detlab4634: fixed Security channel and typed Network3 session end; not user-initiated logoff, all-user-session closure, duration, task success or authorization proof"
    if rule["logsource"].get("category") == "security_script_termination":
        return "Detlab4689: fixed Security channel/script-host exit context; not killer identity, forced termination, task success or authorization proof; status raw"
    if rule["logsource"].get("category") == "network_logon":
        return "Detlab4624: fixed Security channel and typed Network logon3; not remote origin, lateral movement, application access or authorization proof"
    if rule["logsource"].get("category") == "script_termination":
        return "Detlab5: recorded script-host process termination; not killer identity, exit status, task success, maliciousness or authorization proof"
    if rule["logsource"].get("category") == "script_pipe_create":
        return "Detlab17: recorded script-host named pipe creation; not client connection, impersonation, transfer, authorization or C2 proof"
    if rule["logsource"].get("category") == "provider_start_encoded":
        return "Detlab600 restricted English provider-start and encoded host context; not new process/attack count, payload execution, success or authenticity proof"
    if rule["logsource"].get("category") == "special_logon":
        return "Detlab4672: monitored privileges assigned to new logon; not token enablement, actual use, policy change or authorization proof; SYSTEM not exempt"
    if selector_specs(rule) == CLOSE_SELECTORS:
        return "Detlab local4658: recorded script host and nonzero handle closure; investigation context only, no object identity, prior access, deletion, authorization or suspicious intent inference"
    if selector_specs(rule) == LEGACY_SELECTORS:
        return "Detlab local800: restricted English Message host-context extraction and encoded startup shape; not pipeline body, new launch, authenticity, success or authorization proof; no reassembly/decoding/execution"
    if selector_specs(rule) == DUP_SELECTORS:
        return "Detlab local4690: different recorded uint32 process IDs on handle-duplication attempts; no process/object identity, authorization, access-right or credential-theft inference"
    if selector_specs(rule) == PIPE_SELECTORS:
        return "Detlab local18: exact script host, local ASCII pipe name and ConnectPipe; no peer identity, impersonation, transfer, authorization or C2 inference"
    if selector_specs(rule) == SECURITY_PS_SELECTORS:
        return "Detlab local4688 profile: strict recorded NewProcessName Windows PowerShell basename and conservative encoded startup argument parser; missing command line UNKNOWN; no payload decoding, script success, authorization or cross-provider incident inference"
    if selector_specs(rule) == CALL_SELECTORS:
        return "Detlab local4673 profile: exact recorded script-host ProcessName and named privileges in system service-call attempt; both audit outcomes in scope, no automatic sensitivity classification, token enablement, successful use, elevation or authorization inference"
    if selector_specs(rule) == RAW_SELECTORS:
        return "Detlab local9 profile: recorded EXE suffix and exact native disk root on raw-read events; System pseudoimage outside scope, not trusted; no binary authenticity, content recovery, authorization or credential-theft inference"
    if selector_specs(rule) == NETWORK_SELECTORS:
        return "Detlab local3 profile: exact recorded script-host basename and local-initiation flag on Sysmon network activity; internal/loopback included; no application success, transfer, authorization, externality or C2 inference"
    if selector_specs(rule) == PRIVILEGE_SELECTORS:
        return "Detlab local4703 profile: Security channel and complete enabled names in a fixed monitored token-right subset; not new right assignment, actual use, elevation, theft or authorization proof; SYSTEM/svchost not exempt"
    if rule["logsource"].get("category") == "file_delete_script":
        return "Detlab local23 profile: recorded deletion of script filename in declared user/Temp folders; no execution, malicious intent, authorization or archive recoverability proof"
    if selector_specs(rule) == FILE_SELECTORS:
        return "Detlab local11 profile: created or overwritten script filename in declared user/Temp folders; no ACL, contents, execution or authorization proof; policy-test filenames are not exempt"
    if selector_specs(rule) == BIND_SELECTORS:
        return "Detlab local5158 profile: recorded script-host basename and unspecified local IP bind permission; not listening, inbound reachability, connection, transfer or C2 proof; no drive mapping"
    if selector_specs(rule) == WFP_SELECTORS:
        return "Detlab local5156 profile: recorded script-host basename and outbound WFP permit; no drive mapping, completed handshake, data transfer, externality, authorization or C2 inference"
    if selector_specs(rule) == DNS_SELECTORS:
        return "Detlab local22 profile: exact recorded script-host basename and supported ASCII DNS name; includes local/cached/failed queries; no resolution, connection, binary identity, authorization or C2 inference"
    if selector_specs(rule) == MODULE_SELECTORS:
        return "Detlab local4103 profile: one recorded New-Object invocation and literal System.Net.WebClient TypeName binding; no download, execution success or authorization inference"
    if rule["logsource"].get("category") == "registry_sensitive_handle":
        return "Detlab local4656 profile: Registry Key in SAM/SECURITY/LSA with requested query-value bit0x1; grant, use, recovered values and authorization are not inferred; both success/failure requests in scope"
    if selector_specs(rule) == SENSITIVE_READ_SELECTORS:
        return "Detlab local4663 profile: Registry Key in SAM/SECURITY/LSA with used KEY_QUERY_VALUE bit0x1; no queried-value, credential recovery, authorization or active-control-set inference"
    if selector_specs(rule) == SERVICE_VALUE_SELECTORS:
        return "Detlab local service-value profile: canonical flattened ImagePath/Parameters ServiceDll target and SetValue; key/value boundary assumed; no prior-value, execution or authorization inference"
    if selector_specs(rule) == SERVICE_SELECTORS:
        return "Detlab local service-key profile: direct CurrentControlSet service/driver key with CreateKey/DeleteKey; installation, removal, execution and authorization unverified"
    if selector_specs(rule) == IMAGE_SELECTORS:
        return "Detlab local image-load profile: reported unsigned DLL in declared user/Temp paths; no ACL, cryptographic or side-loading verification"
    if selector_specs(rule) == AUDIT_SELECTORS:
        return "Detlab local audit-clear profile: canonical Eventlog provider, integer1102 and exact Security channel; authorization and intent require independent evidence"
    if selector_specs(rule) == REGISTRY_SELECTORS:
        return "Detlab local Registry profile: exact Run/RunOnce value path components and EventType SetValue; a value change does not prove execution or maliciousness"
    if selector_specs(rule) == ACCESS_SELECTORS:
        return "Detlab local process-access profile: exact Windows basename and unsigned 32-bit bitmask_any; granted access does not prove a memory read or credential theft"
    if selector_specs(rule) == V2_SELECTORS:
        return "Detlab v2 local operators: exact case-insensitive Windows basename and conservative PowerShell startup -enc/-EncodedCommand parsing"
    return "case-insensitive literal endswith/contains"


def validate_supported_rule(rule: dict) -> None:
    category=rule["logsource"].get("category")
    if category in FINAL_PROFILES:
        selections=FINAL_PROFILES[category][2]
        expected={**selections,"condition":" and ".join(selections)}
        if rule["logsource"]!={"product":"windows","category":category,"service":"detlab_final"} or rule.get("detection")!=expected:
            raise ValueError("Unsupported rule: final lifecycle profile requires its fixed source and predicates")
        return
    expected_source = {"product": "windows", "category": "process_creation", "service": "sysmon"}
    access_source = {**expected_source, "category": "process_access"}
    registry_source = {**expected_source, "category": "registry_set"}
    audit_source = {"product": "windows", "category": "audit_log_clear", "service": "security"}
    image_source = {**expected_source, "category": "image_load"}
    service_source = {**expected_source, "category": "registry_service_key"}
    service_value_source = {**expected_source, "category": "registry_service_value"}
    sensitive_source = {"product": "windows", "category": "registry_sensitive_read", "service": "security"}
    sensitive_handle_source = {**sensitive_source, "category": "registry_sensitive_handle"}
    module_source = {"product": "windows", "category": "powershell_module_webclient", "service": "powershell"}
    dns_source = {**expected_source, "category": "dns_query_script"}
    wfp_source = {"product": "windows", "category": "wfp_script_outbound", "service": "security"}
    bind_source = {**wfp_source, "category": "wfp_script_bind"}
    delete_source = {**expected_source, "category": "file_delete_script"}
    file_source = {**expected_source, "category": "file_create_script"}
    privilege_source = {"product": "windows", "category": "token_privilege_enable", "service": "security"}
    network_source = {**expected_source, "category": "network_script_initiated"}
    raw_source = {**expected_source, "category": "raw_disk_executable"}
    call_source = {"product": "windows", "category": "script_privileged_call", "service": "security"}
    security_ps_source = {**call_source, "category": "security_powershell_encoded"}
    scriptblock_source = {"product":"windows","category":"scriptblock_download","service":"powershell"}
    token_permission_source = {"product":"windows","category":"token_permissions","service":"security"}
    membership_source = {"product":"windows","category":"admin_membership","service":"security"}
    logoff_source = {"product":"windows","category":"network_logoff","service":"security"}
    network_logon_source = {"product":"windows","category":"network_logon","service":"security"}
    security_termination_source = {"product":"windows","category":"security_script_termination","service":"security"}
    termination_source = {**expected_source,"category":"script_termination"}
    create_pipe_source = {**expected_source, "category":"script_pipe_create"}
    pipe_source = {**expected_source, "category": "script_pipe_connect"}
    dup_source={"product":"windows","category":"cross_process_handle","service":"security"}
    legacy_source={"product":"windows","category":"legacy_host_encoded","service":"powershell"}
    provider_source={"product":"windows","category":"provider_start_encoded","service":"powershell"}
    logon_source={"product":"windows","category":"special_logon","service":"security"}
    close_source={"product":"windows","category":"script_handle_close","service":"security"}
    if rule.get("logsource") not in (expected_source, access_source, registry_source, audit_source, image_source, service_source, service_value_source, sensitive_source, sensitive_handle_source, module_source, dns_source, wfp_source, bind_source, file_source, privilege_source, network_source, raw_source, call_source, security_ps_source, pipe_source, dup_source, legacy_source, close_source, delete_source, logon_source, provider_source, create_pipe_source, termination_source, network_logon_source, security_termination_source, logoff_source, membership_source, token_permission_source, scriptblock_source):
        raise ValueError("Unsupported rule: logsource must be a documented Sysmon profile or Security audit_log_clear profile")

    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("Unsupported rule: detection must be a mapping")
    specs = selector_specs(rule)
    if specs == SCRIPTBLOCK_SELECTORS and detection != {
        "selection_client":{"ScriptBlockText|contains":"System.Net.WebClient"},
        "selection_method":{"ScriptBlockText|contains":"DownloadData"},
        "condition":"selection_client and selection_method"}:
        raise ValueError("Unsupported rule: fixed WebClient and DownloadData literal markers required")
    if specs == TOKEN_PERMISSION_SELECTORS and detection != {
        "selection_channel":{"Channel|equals":"Security"},
        "selection_object":{"ObjectType|equals":"Token"},
        "condition":"selection_channel and selection_object"}:
        raise ValueError("Unsupported rule: token_permissions requires fixed Security and Token")
    if specs == MEMBERSHIP_SELECTORS and detection != {
        "selection_channel":{"Channel|equals":"Security"},
        "selection_group":{"GroupMembership|admin_membership":"S-1-5-32-544"},
        "condition":"selection_channel and selection_group"}:
        raise ValueError("Unsupported rule: admin_membership requires fixed Security and Administrators SID")
    if specs == SECURITY_TERMINATION_SELECTORS and detection != {
        "selection_channel":{"Channel|equals":"Security"},
        "selection_process":{"ProcessName|script_host":"PowerShell/WSH/HTA"},
        "condition":"selection_channel and selection_process"}:
        raise ValueError("Unsupported rule: security_script_termination requires fixed Security and script-host subset")
    if specs == NETWORK_LOGON_SELECTORS and detection != {
        "selection_channel":{"Channel|equals":"Security"},
        "selection_type":{"LogonType|network_logon":"Network3"},
        "condition":"selection_channel and selection_type"}:
        raise ValueError("Unsupported rule: network_logon requires fixed Security and Network3")
    if specs == TERMINATION_SELECTORS and detection != {
        "selection_image":{"Image|script_host":"PowerShell/WSH/HTA"},"condition":"selection_image"}:
        raise ValueError("Unsupported rule: script_termination requires fixed script-host subset")
    if specs == PROVIDER_SELECTORS and detection != {
        "selection_context":{"Message|provider_context":"StartedEnglishContext"},
        "selection_encoded":{"Message|provider_encoded":"EncodedCommand"},
        "condition":"selection_context and selection_encoded"}:
        raise ValueError("Unsupported rule: fixed StartedEnglishContext and EncodedCommand required")
    if specs == LOGON_SELECTORS and detection != {
        "selection_channel":{"Channel|equals":"Security"},
        "selection_privilege":{"PrivilegeList|privilege_assigned":"SensitiveLogonRights"},
        "condition":"selection_channel and selection_privilege"}:
        raise ValueError("Unsupported rule: special_logon requires fixed Security and SensitiveLogonRights")
    if specs == CLOSE_SELECTORS and detection != {
        "selection_channel":{"Channel|equals":"Security"},
        "selection_process":{"ProcessName|script_host":"PowerShell/WSH/HTA"},
        "selection_handle":{"HandleId|handle_nonzero":"UInt64Nonzero"},
        "condition":"selection_channel and selection_process and selection_handle"}:
        raise ValueError("Unsupported rule: script_handle_close requires fixed Security, script-host and UInt64Nonzero selectors")
    if specs == LEGACY_SELECTORS and detection != {
        "selection_context":{"Message|legacy_context":"EnglishHostContext"},
        "selection_encoded":{"Message|legacy_host_encoded":"EncodedCommand"},
        "condition":"selection_context and selection_encoded"}:
        raise ValueError("Unsupported rule: legacy_host_encoded requires fixed English context and encoded host selectors")
    if specs == DUP_SELECTORS and detection != {
        "selection_channel":{"Channel|equals":"Security"},
        "selection_source":{"SourceProcessId|pid_different":"TargetProcessId"},
        "selection_target":{"TargetProcessId|pid_valid":"UInt32"},
        "condition":"selection_channel and selection_source and selection_target"}:
        raise ValueError("Unsupported rule: cross_process_handle requires fixed channel and PID comparison selectors")
    if specs == PIPE_SELECTORS and detection != {
        "selection_image": {"Image|script_host": "PowerShell/WSH/HTA"},
        "selection_pipe": {"PipeName|named_pipe": "LocalASCII"},
        "selection_action": {"EventType|equals": "CreatePipe" if rule["logsource"].get("category") == "script_pipe_create" else "ConnectPipe"},
        "condition": "selection_image and selection_pipe and selection_action"}:
        raise ValueError("Unsupported rule: script_pipe_connect requires fixed host, local-name and ConnectPipe selectors")
    expected_keys = {name for name, _, _ in specs} | {"condition"}
    if not isinstance(detection, dict) or set(detection) != expected_keys:
        raise ValueError(f"Unsupported rule: detection must contain only {sorted(expected_keys)}")
    if specs == SECURITY_PS_SELECTORS and (
        detection["selection_image"] != {"NewProcessName|powershell_image": "powershell.exe"}
        or detection["selection_commandline"] != {"CommandLine|powershell_encoded_switch": "EncodedCommand"}
    ):
        raise ValueError("Unsupported rule: security_powershell_encoded requires fixed powershell.exe and EncodedCommand selectors")
    if specs == CALL_SELECTORS and (
        detection["selection_process"] != {"ProcessName|script_host": "PowerShell/WSH/HTA"}
        or detection["selection_privilege"] != {"PrivilegeList|privilege_named": "Present"}
    ):
        raise ValueError("Unsupported rule: script_privileged_call requires fixed script-host list and Present named privileges")
    if specs == RAW_SELECTORS and (
        detection["selection_image"] != {"Image|recorded_executable": "EXE"}
        or detection["selection_device"] != {"Device|raw_disk_device": "NativeDisk"}
    ):
        raise ValueError("Unsupported rule: raw_disk_executable requires fixed EXE and NativeDisk selectors")
    if specs == NETWORK_SELECTORS and (
        detection["selection_image"] != {"Image|script_host": "PowerShell/WSH/HTA"}
        or detection["selection_initiated"] != {"Initiated|sysmon_initiated": "Local"}
    ):
        raise ValueError("Unsupported rule: network_script_initiated requires fixed script-host list and Local initiation selector")
    if specs == PRIVILEGE_SELECTORS and (
        detection["selection_channel"] != {"Channel|equals": "Security"}
        or detection["selection_privilege"] != {"EnabledPrivilegeList|privilege_any": "SensitiveTokenRights"}
    ):
        raise ValueError("Unsupported rule: token_privilege_enable requires fixed Security channel and SensitiveTokenRights selectors")
    if specs == FILE_SELECTORS and (
        detection["selection_path"] != {"TargetFilename|candidate_script_location": "UserTemp"}
        or detection["selection_extension"] != {"TargetFilename|script_extension": "PowerShell/WSH/HTA/Batch"}
    ):
        raise ValueError("Unsupported rule: file_create_script requires fixed UserTemp locations and PowerShell/WSH/HTA/Batch suffixes")
    if specs == BIND_SELECTORS and (
        detection["selection_application"] != {"Application|wfp_script_host": "PowerShell/WSH/HTA"}
        or detection["selection_address"] != {"SourceAddress|wildcard_bind": "Unspecified"}
    ):
        raise ValueError("Unsupported rule: wfp_script_bind requires fixed script-host list and Unspecified IP selector")
    if specs == WFP_SELECTORS and (
        detection["selection_application"] != {"Application|wfp_script_host": "PowerShell/WSH/HTA"}
        or detection["selection_direction"] != {"Direction|wfp_direction": "Outbound"}
    ):
        raise ValueError("Unsupported rule: wfp_script_outbound requires fixed script-host list and Outbound direction")
    if specs == DNS_SELECTORS and (
        detection["selection_image"] != {"Image|script_host": "PowerShell/WSH/HTA"}
        or detection["selection_query"] != {"QueryName|dns_name": "ASCII"}
    ):
        raise ValueError("Unsupported rule: dns_query_script requires fixed script-host list and ASCII DNS-name selector")
    if specs == MODULE_SELECTORS and (
        detection["selection_command"] != {"Payload|module_command": "New-Object"}
        or detection["selection_type"] != {"Payload|module_typename": "System.Net.WebClient"}
    ):
        raise ValueError("Unsupported rule: powershell_module_webclient requires fixed New-Object and System.Net.WebClient selectors")
    if specs == SENSITIVE_READ_SELECTORS and (
        detection["selection_type"] != {"ObjectType|equals": "Key"}
        or detection["selection_path"] != {"ObjectName|sensitive_registry_tree": "SAM/SECURITY/LSA"}
        or detection["selection_access"] != {"AccessMask|bitmask_any": "0x1"}
    ):
        raise ValueError("Unsupported rule: registry_sensitive_read requires fixed Key, SAM/SECURITY/LSA and query-value mask0x1")
    if specs == SERVICE_VALUE_SELECTORS and (
        detection["selection_path"] != {"TargetObject|service_binary_value": "ImagePath/ServiceDll"}
        or detection["selection_action"] != {"EventType|equals": "SetValue"}
    ):
        raise ValueError("Unsupported rule: registry_service_value requires fixed ImagePath/ServiceDll and SetValue selectors")
    if specs == SERVICE_SELECTORS and (
        detection["selection_path"] != {"TargetObject|service_root_key": "CurrentControlSet"}
        or detection["selection_action"] != {"EventType|registry_key_action": "CreateKey/DeleteKey"}
    ):
        raise ValueError("Unsupported rule: registry_service_key requires fixed CurrentControlSet and CreateKey/DeleteKey selectors")
    if specs == REGISTRY_SELECTORS and (
        detection["selection_path"] != {"TargetObject|registry_run_value": "Run/RunOnce"}
        or detection["selection_action"] != {"EventType|equals": "SetValue"}
    ):
        raise ValueError("Unsupported rule: registry_set requires the fixed Run/RunOnce and SetValue selectors")
    if specs == AUDIT_SELECTORS and (
        detection["selection_event"] != {"EventID|equals": 1102}
        or type(detection["selection_event"].get("EventID|equals")) is not int
        or detection["selection_channel"] != {"Channel|equals": "Security"}
    ):
        raise ValueError("Unsupported rule: audit_log_clear requires integer1102 and Security channel")
    if specs == IMAGE_SELECTORS and (
        detection["selection_path"] != {"ImageLoaded|candidate_dll_location": "UserTemp"}
        or detection["selection_unsigned"] != {"Signed|boolean_equals": False}
        or type(detection["selection_unsigned"].get("Signed|boolean_equals")) is not bool
    ):
        raise ValueError("Unsupported rule: image_load requires fixed UserTemp locations and boolean false")

    condition = detection["condition"]
    expected_condition = " and ".join(name for name, _, _ in specs)
    if not isinstance(condition, str) or " ".join(condition.split()) != expected_condition:
        raise ValueError(f"Unsupported rule: condition must be {expected_condition}")

    for selection, field, operator in selector_specs(rule):
        key = f"{field}|{operator}"
        values = detection[selection]
        if not isinstance(values, dict) or set(values) != {key}:
            raise ValueError(f"Unsupported rule: {selection} must contain only {key}")
        expected = values[key]
        if specs == AUDIT_SELECTORS and field == "EventID":
            continue  # Fixed typed value was validated above.
        if specs == IMAGE_SELECTORS and field == "Signed":
            continue
        if operator == "bitmask_any":
            try:
                if access_mask(expected) == 0:
                    raise ValueError("rule bitmask must be nonzero")
            except ValueError as error:
                raise ValueError(f"Unsupported rule: {key}: {error}") from error
            continue
        if not isinstance(expected, str) or not expected.strip():
            raise ValueError(f"Unsupported rule: {key} must have one non-empty string value")
        if "*" in expected or "?" in expected:
            raise ValueError(f"Unsupported rule: wildcards are not supported in {key}; use literal text")


def _check(event: dict, selection: str, field: str, operator: str, expected: str | int) -> dict:
    actual = event.get(field)
    check = {
        "selection": selection, "field": field, "operator": operator,
        "expected": expected, "actual": actual, "result": None, "reason": "",
    }
    if field not in event:
        check["reason"] = "field is missing"
        return check
    if operator in {"engine_encoded","listen_wildcard","tcp_protocol","listen_port"}:
        check["result"],check["reason"]=final_check(operator,actual)
        return check
    if operator == "network_logon":
        check["result"],check["reason"]=network_logon(actual)
        return check
    if operator == "handle_nonzero":
        check["result"],check["reason"]=handle_nonzero(actual)
        return check
    if operator in {"pid_valid","pid_different"}:
        try:
            source_pid=recorded_pid(actual)
        except ValueError as error:
            check["reason"]=str(error)
            return check
        if operator=="pid_valid":
            check["result"]=True
            check["reason"]="Recorded uint32 PID syntax only; no process identity verified"
            return check
        target=event.get("TargetProcessId")
        check["actual"]={"SourceProcessId":actual,"TargetProcessId":target}
        if "TargetProcessId" not in event:
            check["error_field"]="TargetProcessId"
            check["reason"]="field is missing"
            return check
        try:
            target_pid=recorded_pid(target)
        except ValueError as error:
            check["error_field"]="TargetProcessId"
            check["reason"]=str(error)
            return check
        check["result"]=source_pid!=target_pid
        check["reason"]=f"Recorded PID comparison {source_pid} != {target_pid}; no process identity, object identity, outcome or authorization proof"
        return check
    if operator == "sysmon_initiated":
        check["result"], check["reason"] = sysmon_initiated(actual)
        return check
    if operator == "boolean_equals":
        try:
            check["result"] = recorded_boolean(actual) is expected
        except ValueError as error:
            check["reason"] = str(error)
            return check
        check["reason"] = "Recorded signature flag comparison only; no independent cryptographic verification"
        return check
    if operator == "bitmask_any":
        try:
            actual_mask, expected_mask = access_mask(actual), access_mask(expected)
        except ValueError as error:
            check["reason"] = str(error)
            return check
        check["result"] = bool(actual_mask & expected_mask)
        check["reason"] = f"{actual_mask:#x} & {expected_mask:#x} != 0; access right only, no memory read confirmed"
        if field == "AccessMask":
            check["reason"] = f"{actual_mask:#x} & {expected_mask:#x} != 0; interpret Registry query-value bit with ObjectType and4663 context; queried values are not shown"
            if type(event.get("EventID")) is int and event["EventID"] == 4656:
                check["reason"] = f"{actual_mask:#x} & {expected_mask:#x} != 0; requested Registry query-value right; grant, use and recovered values are not inferred"
        return check
    if isinstance(expected, str) and (not isinstance(actual, str) or not actual.strip()):
        check["reason"] = "expected a non-empty string"
        return check
    if isinstance(expected, int) and type(actual) is not int:
        check["reason"] = "expected an integer (not boolean, float or string)"
        return check

    if operator == "equals":
        check["result"] = actual == expected
    elif operator == "endswith":
        check["result"] = actual.casefold().endswith(expected.casefold())
    elif operator == "contains":
        check["result"] = expected.casefold() in actual.casefold()
    elif operator == "win_basename":
        if any(char in actual for char in '\x00\r\n"'):
            check["reason"] = "Image contains control characters or quotes outside the supported path model"
            return check
        check["result"] = win_basename(actual) == expected.casefold()
    elif operator in {"provider_context","provider_encoded"}:
        check["result"],check["reason"]=provider_check(actual,operator)
    elif operator in {"legacy_context","legacy_host_encoded"}:
        check["result"],check["reason"]=legacy_check(actual,operator)
        return check
    elif operator == "named_pipe":
        check["result"], check["reason"] = named_pipe(actual)
        return check
    elif operator == "powershell_image":
        check["result"], check["reason"] = powershell_image(actual)
        return check
    elif operator == "powershell_encoded_switch":
        check["result"], check["reason"] = encoded_switch(actual)
        return check
    elif operator == "registry_run_value":
        check["result"], check["reason"] = run_value_path(actual)
        return check
    elif operator == "service_root_key":
        check["result"], check["reason"] = service_root_key(actual)
        return check
    elif operator == "service_binary_value":
        check["result"], check["reason"] = service_binary_value(actual)
        return check
    elif operator == "sensitive_registry_tree":
        from detlab.dns_queries import windows_path_parts
        parts,_=windows_path_parts(actual)
        if event.get("ObjectType","") == "File" and re.match(r'^[A-Za-z]:[\\/]',actual) and parts is not None:
            check["result"],check["reason"]=False,'Supplied ObjectType=File and valid drive-rooted filename are outside Registry scope; no hive identity inferred'
        else:
            check["result"], check["reason"] = sensitive_registry_tree(actual)
        return check
    elif operator in {"module_command", "module_typename"}:
        check["result"], check["reason"] = module_check(actual,operator,expected)
        return check
    elif operator == "admin_membership":
        check["result"],check["reason"]=admin_membership(actual)
    elif operator == "script_host":
        check["result"], check["reason"] = script_host(actual)
        if field == "ProcessName":
            check["reason"] = check["reason"].replace("Image", "ProcessName").replace("image path", "process path")
        return check
    elif operator == "dns_name":
        check["result"], check["reason"] = dns_name(actual)
        return check
    elif operator == "wfp_script_host":
        check["result"], check["reason"] = wfp_script_host(actual)
        return check
    elif operator == "wfp_direction":
        check["result"], check["reason"] = wfp_direction(actual)
        return check
    elif operator == "recorded_executable":
        check["result"], check["reason"] = recorded_executable(actual)
        return check
    elif operator == "raw_disk_device":
        check["result"], check["reason"] = raw_disk_device(actual)
        return check
    elif operator == "privilege_named":
        check["result"], check["reason"] = privilege_named(actual)
        return check
    elif operator == "privilege_assigned":
        check["result"], check["reason"] = privilege_assigned(actual)
    elif operator == "privilege_any":
        check["result"], check["reason"] = privilege_any(actual)
        return check
    elif operator == "candidate_script_location":
        check["result"], check["reason"] = candidate_script_location(actual)
        return check
    elif operator == "script_extension":
        check["result"], check["reason"] = script_extension(actual)
        return check
    elif operator == "wildcard_bind":
        check["result"], check["reason"] = wildcard_bind(actual)
        return check
    elif operator == "registry_key_action":
        check["result"], check["reason"] = registry_key_action(actual)
        return check
    elif operator == "candidate_dll_location":
        check["result"], check["reason"] = candidate_dll_location(actual)
        return check
    else:
        raise ValueError(f"Unsupported comparison operator: {operator}")
    check["reason"] = "comparison completed"
    return check


def check_source(rule: dict, event: dict) -> list[dict]:
    contract = source_contract(rule)
    return [
        _check(event, "logsource", "source", "equals", contract["source"]),
        _check(event, "logsource", "EventID", "equals", contract["EventID"]),
    ]


def evaluate_event(rule: dict, event: dict) -> dict:
    validate_supported_rule(rule)
    source_checks = check_source(rule, event)
    result = {
        "event_id": event.get("event_id"), "status": "insufficient_data", "matched": None,
        "source_checks": source_checks, "checks": [], "missing_fields": [], "invalid_fields": [],
        "reason": "Source context is incomplete or invalid; detection checks were not run.",
    }

    if any(check["result"] is False for check in source_checks):
        result["status"] = "not_applicable"
        result["reason"] = "Known provider or event type differs from this rule; detection checks were not run."
    elif all(check["result"] is True for check in source_checks):
        for selection, field, operator in selector_specs(rule):
            expected = rule["detection"][selection][f"{field}|{operator}"]
            result["checks"].append(_check(event, selection, field, operator, expected))

        if any(check["result"] is None for check in result["checks"]):
            result["reason"] = "Required detection data is incomplete or invalid; readiness policy blocks a final match decision."
        else:
            result["status"] = "evaluated"
            result["matched"] = all(check["result"] is True for check in result["checks"])
            result["reason"] = (("Both conditions matched." if len(result["checks"]) == 2 else "All conditions matched.")
                                if result["matched"] else "At least one condition did not match.")

    for check in source_checks + result["checks"]:
        if check["result"] is None:
            problem = "missing_fields" if check["reason"] == "field is missing" else "invalid_fields"
            error_field=check.get("error_field",check["field"])
            if error_field not in result[problem]:
                result[problem].append(error_field)
    return result
