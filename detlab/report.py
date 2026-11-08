from detlab.provider_start import provider_context
import hashlib
import io
import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from detlab import __version__
from detlab.legacy_host import host_context
from detlab.detection import comparison_policy, evaluate_event, required_fields, source_contract, validate_supported_rule
from detlab.inputs import parse_events, parse_labels, parse_rule, read_input
from detlab.rendering import render_html
from detlab.scoring import classify, summarize


def _snapshot(path: Path) -> tuple[str, dict]:
    raw = read_input(path)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as error:
        raise ValueError(f"{path}: input must be UTF-8 text") from error
    return text, {"path": str(path.resolve()), "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}


def _next_steps(result: dict) -> list[str]:
    if result["status"] == "not_applicable":
        return ["Use a rule for this provider and event type; confirm the source mapping."]
    if result["status"] == "insufficient_data":
        return ["Review collection and field mapping for the listed missing or invalid fields.",
                "Recover the original telemetry where possible, then rerun; do not infer a negative from missing data."]
    steps = ["Corroborate the process tree, user, parent process and authorization using independent evidence."]
    if result["classification"] == "FP":
        steps.append("Test any proposed exception against positive fixtures before narrowing the rule.")
    elif result["classification"] == "FN":
        steps.append("Review the failed predicates and add representative regression fixtures before expanding detection.")
    if result["label"] is None:
        steps.append("Establish independent ground truth before using this event in quality metrics.")
    return steps


def build_report(rule_path: Path, events_path: Path, labels_path: Path | None = None) -> dict:
    rule_text, rule_input = _snapshot(rule_path)
    rule = parse_rule(rule_text, rule_path)
    validate_supported_rule(rule)
    events_text, events_input = _snapshot(events_path)
    events = parse_events(events_text, events_path)
    labels_input = None
    labels = {}
    if labels_path is not None:
        labels_text, labels_input = _snapshot(labels_path)
        labels = parse_labels(labels_text, labels_path, {e["data"]["event_id"] for e in events})

    return assemble_report(rule_text, rule_input, events_text, events_input, events, labels, labels_input)


def assemble_report(rule_text: str, rule_input: dict, events_text: str, events_input: dict,
                    events: list[dict], labels: dict, labels_input: dict | None) -> dict:
    """Build evidence from the caller's immutable snapshots; no file reads here."""
    rule = parse_rule(rule_text, Path(rule_input["path"]))
    validate_supported_rule(rule)
    raw_lines = list(io.StringIO(events_text, newline=None))
    results = []
    for event in events:
        result = evaluate_event(rule, event["data"])
        result["source_line"] = event["source_line"]
        result["raw_event"] = event["data"]
        data = event["data"]
        result["context"] = {
            "timestamp_as_supplied": data.get("UtcTime", data.get("timestamp")),
            "host": data.get("Computer", data.get("host")),
            "user": data.get("User", data.get("user")),
            "process_id": data.get("ProcessId", data.get("SourceProcessId")),
            "parent_image": data.get("ParentImage"),
        }
        if source_contract(rule)["EventID"] == 10:
            result["context"].update({"source_image": data.get("SourceImage"), "target_image": data.get("TargetImage"),
                                      "target_process_id": data.get("TargetProcessId"), "granted_access": data.get("GrantedAccess")})
        if source_contract(rule)["EventID"] == 13:
            result["context"].update({"image": data.get("Image"), "target_object": data.get("TargetObject"),
                                      "event_type": data.get("EventType"), "details": data.get("Details")})
        if rule["logsource"].get("category") == "registry_service_value":
            result["context"]["process_guid"] = data.get("ProcessGuid")
        if source_contract(rule)["EventID"] == 1102:
            result["context"].update({"channel": data.get("Channel"), "subject_user_name": data.get("SubjectUserName"),
                "subject_domain": data.get("SubjectDomainName"), "subject_sid": data.get("SubjectUserSid"),
                "subject_logon_id": data.get("SubjectLogonId")})
            result["context"]["timestamp_as_supplied"] = data.get("TimeCreated", data.get("EventTime", result["context"]["timestamp_as_supplied"]))
        if source_contract(rule)["EventID"] == 7:
            result["context"].update({"image": data.get("Image"), "image_loaded": data.get("ImageLoaded"),
                "signed": data.get("Signed"), "signature": data.get("Signature"),
                "signature_status": data.get("SignatureStatus"), "hashes": data.get("Hashes")})
        if source_contract(rule)["EventID"] in {11, 23}:
            result["context"].update({"image": data.get("Image"), "target_filename": data.get("TargetFilename"),
                "process_guid": data.get("ProcessGuid"), "creation_utc_time_as_supplied": data.get("CreationUtcTime")})
        if source_contract(rule)["EventID"] == 12:
            result["context"].update({"image": data.get("Image"), "target_object": data.get("TargetObject"),
                "event_type": data.get("EventType"), "process_guid": data.get("ProcessGuid")})
        if source_contract(rule)["EventID"] in {4656, 4663}:
            result["context"].update({"process_name": data.get("ProcessName"), "object_name": data.get("ObjectName"),
                "object_type": data.get("ObjectType"), "access_mask": data.get("AccessMask"), "handle_id": data.get("HandleId"),
                "subject_user_name": data.get("SubjectUserName"), "subject_domain": data.get("SubjectDomainName"),
                "subject_sid": data.get("SubjectUserSid"), "subject_logon_id": data.get("SubjectLogonId"), "channel": data.get("Channel")})
            result["context"]["timestamp_as_supplied"] = data.get("TimeCreated", data.get("EventTime", result["context"]["timestamp_as_supplied"]))
            if source_contract(rule)["EventID"] == 4656:
                result["context"].update({"keywords_as_supplied": data.get("Keywords"),
                    "access_reason_as_supplied": data.get("AccessReason"), "privileges_as_supplied": data.get("PrivilegeList")})
        if source_contract(rule)["EventID"] == 4688:
            result["context"].update({"new_process_name": data.get("NewProcessName"), "command_line": data.get("CommandLine"),
                "parent_image": data.get("ParentProcessName"), "process_id": data.get("NewProcessId"),
                "parent_process_id_as_supplied": data.get("ProcessId"), "token_elevation_type_as_supplied": data.get("TokenElevationType"),
                "mandatory_label_as_supplied": data.get("MandatoryLabel"), "channel": data.get("Channel"),
                "subject_user_name": data.get("SubjectUserName"), "subject_domain": data.get("SubjectDomainName"),
                "subject_sid": data.get("SubjectUserSid"), "subject_logon_id": data.get("SubjectLogonId"),
                "target_user_name": data.get("TargetUserName"), "target_domain": data.get("TargetDomainName"),
                "target_sid": data.get("TargetUserSid"), "target_logon_id": data.get("TargetLogonId")})
            result["context"]["timestamp_as_supplied"] = data.get("TimeCreated", data.get("EventTime", result["context"]["timestamp_as_supplied"]))
        if source_contract(rule)["EventID"] == 4673:
            result["context"].update({"process_name": data.get("ProcessName"), "privileges_as_supplied": data.get("PrivilegeList"),
                "service_as_supplied": data.get("Service"), "object_server_as_supplied": data.get("ObjectServer"),
                "audit_type_as_supplied": data.get("EventType"), "keywords_as_supplied": data.get("Keywords"),
                "channel": data.get("Channel"), "subject_user_name": data.get("SubjectUserName"),
                "subject_domain": data.get("SubjectDomainName"), "subject_sid": data.get("SubjectUserSid"),
                "subject_logon_id": data.get("SubjectLogonId")})
            result["context"]["timestamp_as_supplied"] = data.get("TimeCreated", data.get("EventTime", result["context"]["timestamp_as_supplied"]))
        if source_contract(rule)["EventID"] == 4703:
            result["context"].update({"process_name": data.get("ProcessName"), "channel": data.get("Channel"),
                "enabled_privileges_as_supplied": data.get("EnabledPrivilegeList"),
                "disabled_privileges_as_supplied": data.get("DisabledPrivilegeList"),
                "subject_user_name": data.get("SubjectUserName"), "subject_domain": data.get("SubjectDomainName"),
                "subject_sid": data.get("SubjectUserSid"), "subject_logon_id": data.get("SubjectLogonId"),
                "target_user_name": data.get("TargetUserName"), "target_domain": data.get("TargetDomainName"),
                "target_sid": data.get("TargetUserSid"), "target_logon_id": data.get("TargetLogonId")})
            result["context"]["timestamp_as_supplied"] = data.get("TimeCreated", data.get("EventTime", result["context"]["timestamp_as_supplied"]))
        if source_contract(rule)["EventID"] == 4103:
            result["context"].update({"payload": data.get("Payload"), "context_info": data.get("ContextInfo"),
                "activity_id": data.get("ActivityID"), "channel": data.get("Channel")})
            result["context"]["timestamp_as_supplied"] = data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))
        if source_contract(rule)["EventID"] == 22:
            result["context"].update({"image":data.get("Image"),"query_name":data.get("QueryName"),
                "query_status_as_supplied":data.get("QueryStatus"),"query_results_as_supplied":data.get("QueryResults"),
                "process_guid":data.get("ProcessGuid")})
        if source_contract(rule)["EventID"] == 9:
            result["context"].update({"image": data.get("Image"), "device_as_supplied": data.get("Device"),
                "process_guid": data.get("ProcessGuid")})
        if source_contract(rule)["EventID"] == 3:
            result["context"].update({"image": data.get("Image"), "process_guid": data.get("ProcessGuid"),
                "initiated_as_supplied": data.get("Initiated"), "protocol_as_supplied": data.get("Protocol"),
                "source_ip_as_supplied": data.get("SourceIp"), "source_port_as_supplied": data.get("SourcePort"),
                "destination_ip_as_supplied": data.get("DestinationIp"), "destination_port_as_supplied": data.get("DestinationPort"),
                "source_hostname_as_supplied": data.get("SourceHostname"), "destination_hostname_as_supplied": data.get("DestinationHostname")})
        if source_contract(rule)["EventID"] == 5156:
            result["context"].update({"application":data.get("Application"),"direction_as_supplied":data.get("Direction"),
                "protocol_as_supplied":data.get("Protocol"),"source_address":data.get("SourceAddress"),
                "source_port_as_supplied":data.get("SourcePort"),"destination_address":data.get("DestAddress"),
                "destination_port_as_supplied":data.get("DestPort"),"filter_id":data.get("FilterRTID"),"layer_name_as_supplied":data.get("LayerName")})
            result["context"]["process_id"]=data.get("ProcessId",data.get("ProcessID"))
            result["context"]["timestamp_as_supplied"]=data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))
        if source_contract(rule)["EventID"] == 5158:
            result["context"].update({"application":data.get("Application"),"source_address":data.get("SourceAddress"),
                "local_port_as_supplied":data.get("SourcePort"),"protocol_as_supplied":data.get("Protocol"),
                "filter_id":data.get("FilterRTID"),"layer_name_as_supplied":data.get("LayerName")})
            result["context"]["process_id"]=data.get("ProcessId",data.get("ProcessID"))
            result["context"]["timestamp_as_supplied"]=data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))
        result["raw_line"] = raw_lines[event["source_line"] - 1].rstrip("\n")
        result["label"] = labels.get(result["event_id"])
        result["classification"] = classify(result, result["label"])
        result["excluded_reason"] = (
            result["status"] if result["status"] != "evaluated"
            else "unlabeled" if result["label"] is None else None
        )
        result["investigation_steps"] = _next_steps(result)
        if rule["logsource"].get("service") == "detlab_final":
            result["context"].update({"process_id":None,"provider_pid_as_supplied":data.get("ExecutionProcessID"),
                "message_as_supplied":data.get("Message"),"activity_id":data.get("ActivityID"),
                "param1_as_supplied":data.get("param1"),"param2_as_supplied":data.get("param2"),
                "application_as_supplied":data.get("Application"),"source_address_as_supplied":data.get("SourceAddress"),
                "source_port_as_supplied":data.get("SourcePort"),"protocol_as_supplied":data.get("Protocol"),
                "timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review original source, literal message or listener metadata and independent approval. Ordinary console/IPC/WMI/service activity may match. Lifecycle records are context, not new attacks or payload success; English message text is untrusted. WMI provider start is not persistence registration; result code is not decoded. Console ready is not console exit. IPC thread is not remote command execution.5154 is listener permission, not external reachability, accepted connection or data transfer. System/PID4 is not attributed to another process; provider PID is kept separately. No message decoding, Base64 execution, process lookup, network operation or automatic correlation/deduplication is performed.")

        if rule["logsource"].get("category") == "scriptblock_download":
            result["context"].update({"process_id":None,"script_block_id":data.get("ScriptBlockId"),
                "script_path_as_supplied":data.get("Path"),"message_number_as_supplied":data.get("MessageNumber"),
                "message_total_as_supplied":data.get("MessageTotal"),"script_block_text_as_supplied":data.get("ScriptBlockText"),
                "timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review original script-block text and independent approval. Authorized downloads and documentation comments may match. Both markers are literal text, not AST or invocation validation; no completed transfer, payload execution or malicious intent is inferred. Fragment counters are raw, not completeness validation or reassembly; a nonmatch describes this supplied fragment only. No HTML decoding, deobfuscation, Base64 decoding, script execution, URL retrieval or automatic correlation/deduplication is performed. Provider PID is not inferred as an actor process.")

        if rule["logsource"].get("category") == "token_permissions":
            result["context"].update({"process_id":data.get("ProcessId"),"process_name":data.get("ProcessName"),
                "object_type":data.get("ObjectType"),"object_name":data.get("ObjectName"),
                "old_sd_as_supplied":data.get("OldSd"),"new_sd_as_supplied":data.get("NewSd"),
                "handle_id_as_supplied":data.get("HandleId"),"subject_user_name":data.get("SubjectUserName"),
                "subject_logon_id":data.get("SubjectLogonId"),"subject_sid":data.get("SubjectUserSid"),
                "timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review original token-object permission-change audit, process identity and independent approval. Ordinary Windows service token management may match. OldSd/NewSd are raw optional SDDL context, not decoded, validated or used to compute effective access.4670 is not4703 token privilege enablement and does not prove escalation, token theft or authorization. ObjectName '-' is not a resolved token owner. No automatic descriptor diff, SID lookup, token/ACL operations or correlation/deduplication is performed.")

        if rule["logsource"].get("category") == "admin_membership":
            result["context"].update({"process_id":None,"target_user_name":data.get("TargetUserName"),
                "target_user_sid":data.get("TargetUserSid"),"target_domain":data.get("TargetDomainName"),
                "target_logon_id":data.get("TargetLogonId"),"group_membership_as_supplied":data.get("GroupMembership"),
                "event_index_as_supplied":data.get("EventIdx"),"event_total_as_supplied":data.get("EventCountTotal"),
                "logon_type_as_supplied":data.get("LogonType"),"channel":data.get("Channel"),
                "timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review recorded Administrators SID and independent approval. Ordinary approved administrator or SYSTEM logons may match.4627 is group context at logon, not a group membership change or effective access/elevation proof. A group list may span several records; a nonmatch only describes this supplied segment, not absence from the complete session. Fragment counters are raw, not completeness validation or reassembly. Correlate4624/4672 independently with host/boot interval/logon ID; no directory lookup, SID resolution, group operations or automatic correlation/deduplication is performed.")

        if rule["logsource"].get("category") == "network_logoff":
            result["context"].update({"process_id":None,"target_user_name":data.get("TargetUserName"),
                "target_user_sid":data.get("TargetUserSid"),"target_domain":data.get("TargetDomainName"),
                "target_logon_id":data.get("TargetLogonId"),"logon_type_as_supplied":data.get("LogonType"),
                "channel":data.get("Channel"),"timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review Network session end, target account/logon ID, host/time and independent approval. Ordinary service logoffs may match.4634 does not prove user-initiated logoff, task success, authorization or that every session for the account ended. Correlate4624 independently on the same host and boot interval; logon IDs may be reused across reboots. Do not infer missing identity from another event or provider PID. No automatic duration calculation, correlation/deduplication, authentication or session termination operation is performed.")

        if rule["logsource"].get("category") == "security_script_termination":
            result["context"].update({"process_id":data.get("ProcessId"),"process_name":data.get("ProcessName"),
                "exit_status_as_supplied":data.get("Status"),"subject_user_name":data.get("SubjectUserName"),
                "subject_user_sid":data.get("SubjectUserSid"),"subject_domain":data.get("SubjectDomainName"),
                "subject_logon_id":data.get("SubjectLogonId"),"channel":data.get("Channel"),
                "timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review Security process-exit context, subject/logon and independent approval. Ordinary script exits may match. Exit Status is application-specific and retained raw; 0x0 alone does not establish task success.4689 does not identify a killer process or establish forced termination or authorization. Correlate4688 or Sysmon5 independently with host/time and PID reuse in mind; records may describe the same process exit, not extra incidents. No automatic correlation/deduplication, duration calculation, process lookup or termination operation is performed.")

        if rule["logsource"].get("category") == "network_logon":
            result["context"].update({"process_id":data.get("ProcessId"),"process_name":data.get("ProcessName"),
                "target_user_name":data.get("TargetUserName"),"target_user_sid":data.get("TargetUserSid"),
                "target_domain":data.get("TargetDomainName"),"target_logon_id":data.get("TargetLogonId"),
                "subject_user_name":data.get("SubjectUserName"),"subject_logon_id":data.get("SubjectLogonId"),
                "ip_address_as_supplied":data.get("IpAddress"),"ip_port_as_supplied":data.get("IpPort"),
                "logon_type_as_supplied":data.get("LogonType"),"authentication_package":data.get("AuthenticationPackageName"),
                "elevated_token_as_supplied":data.get("ElevatedToken"),"workstation_as_supplied":data.get("WorkstationName"),
                "timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review target account/logon ID separately from reporting subject, host/time and independent approval. Ordinary loopback and service logons may match. Network type3 does not establish remote origin, lateral movement, application access or authorization. Retain endpoint and token fields as supplied; no IP lookup or ElevatedToken decoding. Correlate4672/4634 independently with host/time/target logon ID; no automatic correlation/deduplication, authentication or network operation is performed.")

        if rule["logsource"].get("category") == "script_termination":
            result["context"].update({"image":data.get("Image"),"process_guid":data.get("ProcessGuid"),
                "process_id":data.get("ProcessId"),"rule_name_as_supplied":data.get("RuleName")})
            result["investigation_steps"].append("Review script-host termination context, recorded Image/ProcessGuid, host/time and independent approval. Ordinary script completion may match. Event5 does not identify a killer process or establish forced termination, exit status, task success, maliciousness or authorization. Correlate process creation independently using ProcessGuid and host/time; no automatic duration calculation, correlation/deduplication, process lookup or termination operation is performed.")

        if rule["logsource"].get("category") == "script_pipe_create":
            result["context"].update({"image":data.get("Image"),"pipe_name_as_supplied":data.get("PipeName"),
                "process_guid":data.get("ProcessGuid"),"event_type":data.get("EventType")})
            result["investigation_steps"].append("Review pipe creation context, process identity and independent approval. Ordinary PowerShell host IPC may match. Creation is not a client connection, impersonation, transfer or C2 proof. Anonymous placeholders stay UNKNOWN; no HTML decoding, namespace repair, pipe operations or automatic correlation/deduplication are performed.")

        if rule["logsource"].get("category") == "provider_start_encoded":
            result["context"]["process_id"]=None
            result["context"]["timestamp_as_supplied"]=data.get("EventTime",result["context"]["timestamp_as_supplied"])
            try:result["context"]["extracted_provider_context"]=provider_context(data.get("Message"))
            except ValueError:result["context"]["extracted_provider_context"]=None
            result["investigation_steps"].append("Review original English Message and HostApplication extraction line, host identifiers and independent approval. Several providers may share one host; these are not additional process launches or attacks. Recorded encoded startup does not verify Base64, payload behavior, execution success or text authenticity. No decoding, execution or automatic correlation/deduplication is performed.")

        if rule["logsource"].get("category") == "special_logon":
            result["context"].update({"process_id":None,"subject_user_name":data.get("SubjectUserName"),
                "subject_user_sid":data.get("SubjectUserSid"),"subject_domain":data.get("SubjectDomainName"),
                "subject_logon_id":data.get("SubjectLogonId"),"privilege_list_as_supplied":data.get("PrivilegeList"),
                "channel":data.get("Channel"),"audit_type_as_supplied":data.get("EventType"),
                "timestamp_as_supplied":data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))})
            result["investigation_steps"].append("Review new logon subject, logon ID, host/time and independent approval. Routine SYSTEM, service and administrator logons may match.4672 records special privileges assigned to a new logon, not token enablement, actual use, new account-right policy change or unauthorized elevation. Correlate4624/4703 independently; do not infer actor from provider PID or automatically exempt SYSTEM. No account/token operations or automatic correlation are performed.")

        if rule["logsource"].get("category") == "file_delete_script":
            result["context"].update({"archived_as_supplied":data.get("Archived"), "hashes_as_supplied":data.get("Hashes")})
            result["investigation_steps"].append("Review deletion context, process identity and independent approval. Routine policy-test cleanup may match; no filename-based exemption. Recorded Archived does not verify archive availability or recoverability. Deletion does not prove execution, anti-forensics or malicious intent. Correlate creation/deletion independently; no file operations or automatic correlation are performed.")
        if source_contract(rule)["EventID"] == 10:
            result["investigation_steps"].append("Review SourceImage, process identity, signer/hash, call trace and authorization. A granted read right does not prove memory reading or credential theft.")
        if rule["logsource"].get("category") == "registry_service_value":
            result["investigation_steps"].append("Review Image, Details, ProcessGuid, user and independent approval. SetValue supplies no prior value: a real value difference is unverified. Confirm the flattened key/value boundary and correlate original configuration, service/driver registration and execution evidence; no payload text is executed or expanded.")
        elif source_contract(rule)["EventID"] == 13:
            result["investigation_steps"].append("Review Image, TargetObject, Details, user, change approval and subsequent startup evidence. A value write does not prove program execution or malicious persistence.")
        if source_contract(rule)["EventID"] == 1102:
            result["investigation_steps"].append("Review the subject account/logon ID, host, timestamp, independent change approval and forwarded/archived evidence. Administrator/SYSTEM does not establish authorization. Missing subject fields are not inferred from Message text.")
        if source_contract(rule)["EventID"] == 7:
            result["investigation_steps"].append("Review loader process, DLL provenance/hashes, SignatureStatus, independent signature verification, actual directory ACLs and approval. Recorded unsigned status plus a candidate path does not prove side-loading or malicious code.")
        if source_contract(rule)["EventID"] == 11:
            result["investigation_steps"].append("Review creator Image/ProcessGuid, file provenance, contents/hash, directory ACLs and independent approval; correlate subsequent execution evidence. Event11 records creation or overwrite, not execution or maliciousness. Policy-test filenames can be routine PowerShell activity but are not automatically trusted or exempt; CreationUtcTime is retained as supplied, not verified file history.")
        if source_contract(rule)["EventID"] == 12:
            result["investigation_steps"].append("Review Image, ProcessGuid, user and change approval; correlate with service installation/removal, configuration and execution evidence. Drivers share this tree. A recorded key operation alone does not prove service registration, execution or maliciousness.")
        if source_contract(rule)["EventID"] == 4663:
            result["investigation_steps"].append("Review ProcessName, subject/logon, HandleId, host and independent approval.4663 records used access rights, but no queried value or recovered credentials are shown. Correlate process/object audit evidence; routine LSA queries may be authorized. Numbered control sets are monitored as recorded, without active-set inference.")
        if source_contract(rule)["EventID"] == 4656:
            result["investigation_steps"].append("Review requested rights, original audit outcome, ProcessName, subject/logon, HandleId and independent approval.4656 is a request only: grant and actual use are not inferred. Both success/failure requests are in scope. Corroborate with4663 using host, subject/logon, process, object, handle and time; no automatic correlation or incident deduplication is performed.")
        if source_contract(rule)["EventID"] == 4103:
            result["investigation_steps"].append("Review original Payload and ContextInfo, activity/process/user provenance and independent approval. A WebClient TypeName binding does not prove object creation succeeded, any download occurred, remote content executed or activity was unauthorized. Multi-invocation, aliases and expressions require richer evidence; supplied text is never executed or decoded.")
        if source_contract(rule)["EventID"] == 22:
            result["investigation_steps"].append("Review recorded image identity/hash, process tree, query/result/status, host and independent approval. DNS queries include local, cached and failed attempts; no resolution success, network connection, download or C2 is inferred. Correlate process/network evidence; basename is not binary authenticity and names are never resolved by this program.")
        if source_contract(rule)["EventID"] == 5156:
            result["investigation_steps"].append("Review Application identity/hash, ProcessId, direction, protocol, endpoints and independent approval; correlate process and network evidence. A WFP permit is not proof of completed handshake, remote acceptance, data transfer or C2. Internal and loopback destinations are in scope; no drive mapping or automatic DNS/connection correlation is performed.")
        if source_contract(rule)["EventID"] == 5158:
            result["investigation_steps"].append("Review original Application, local address/port, protocol, process identity and independent approval. A permitted wildcard bind is not proof of listening or inbound reachability: outbound clients can bind ephemeral local ports. Correlate socket/listener and5156 evidence independently; no bind, network, firewall or drive operation or automatic correlation is performed.")
        if source_contract(rule)["EventID"] == 4703:
            result["investigation_steps"].append("Review enabled versus disabled names, ProcessName/ProcessId, subject and target logons, host and independent approval. Event4703 records token privilege adjustment, not new user-right assignment, actual privilege use, token theft or successful elevation. Routine services/WMI, backup and maintenance can match; SYSTEM and svchost are not automatically trusted. Correlate process creation, logon and privilege-use evidence independently; no automatic correlation or incident deduplication is performed.")
        if source_contract(rule)["EventID"] == 3:
            result["investigation_steps"].append("Review Image identity/hash, ProcessGuid, local-initiation flag, protocol, endpoints, process tree and independent approval. Sysmon3 is recorded TCP/UDP network activity, distinct from a WFP permit; it does not establish application success, payload transfer, authorization or C2. Internal/loopback endpoints are in scope; port80 alone does not establish HTTP. Missing optional endpoint data is not reconstructed. Correlate DNS/WFP/process evidence independently; no automatic correlation or incident deduplication and no network lookup or connection is performed.")
        if source_contract(rule)["EventID"] == 9:
            result["investigation_steps"].append("Review recorded Image identity/hash/signer, native Device, ProcessGuid, process tree, user and independent backup/forensics/maintenance approval. Event9 records raw-drive reading, not recovered file content or credential theft. System pseudoimage is outside the EXE predicate, not a trusted-activity verdict; System.exe remains in scope. Device syntax is not actual drive identity. Correlate independent process/file/driver evidence; no disk read, drive mapping, executable operation or automatic correlation/deduplication is performed.")
        if source_contract(rule)["EventID"] == 4673:
            result["investigation_steps"].append("Review ProcessName identity/hash, caller ProcessId, named privileges, supplied audit outcome, Service/ObjectServer, subject/logon and independent approval. Event4673 is a privileged system service-call attempt; failed audits remain in scope and do not establish successful privilege use or elevation. This is not SCM service creation or token enablement; name syntax does not classify sensitivity. Do not equate audit failure with unauthorized intent. Correlate process/logon and4703 evidence independently; no outcome decoding, privilege operations, automatic correlation or incident deduplication is performed.")
        if source_contract(rule)["EventID"] == 4688:
            result["investigation_steps"].append("Review NewProcessName identity/hash, original CommandLine, child NewProcessId versus creator ProcessId, ParentProcessName, creator/target accounts and independent approval. Confirm Audit Process Creation and command-line collection policy when fields are absent; no policy changes are made. Process creation with an encoded startup marker does not establish valid Base64, decoded payload behavior, script success or authorization. TokenElevationType is retained without elevation inference. Cross-provider events may describe the same process: no automatic Sysmon/Security correlation or incident deduplication, and no payload decoding or execution is performed.")
        if source_contract(rule)["EventID"] == 18:
            result["context"].update({"image":data.get("Image"),"pipe_name_as_supplied":data.get("PipeName"),
                "event_type":data.get("EventType"),"process_guid":data.get("ProcessGuid")})
            result["investigation_steps"].append("Review process identity, original pipe name, peer evidence and independent approval. A recorded pipe connection does not prove impersonation, payload transfer or C2. Anonymous placeholders are UNKNOWN, never HTML-decoded into evidence. No pipe connection, lookup or automatic correlation is performed.")
        if source_contract(rule)["EventID"] == 4690:
            result["context"].update({"process_id":None,"source_process_id_as_supplied":data.get("SourceProcessId"),
                "target_process_id_as_supplied":data.get("TargetProcessId"),"source_handle_as_supplied":data.get("SourceHandleId"),
                "target_handle_as_supplied":data.get("TargetHandleId"),"subject_user_name":data.get("SubjectUserName"),
                "subject_domain":data.get("SubjectDomainName"),"subject_sid":data.get("SubjectUserSid"),
                "subject_logon_id":data.get("SubjectLogonId"),"audit_type_as_supplied":data.get("EventType"),
                "keywords_as_supplied":data.get("Keywords"),"channel":data.get("Channel")})
            result["context"]["timestamp_as_supplied"]=data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))
            result["investigation_steps"].append("Review original source/target PID and handle IDs, host/time/logon and independent approval. Numeric PID4 is not mapped to System or LSASS. Event4690 alone does not identify the object, access rights, credential theft or authorization. Ordinary IPC/debugging/services can match. Correlate independent process/object evidence with PID and handle reuse in mind; no automatic correlation, incident deduplication, process lookup or handle operation is performed.")
        if source_contract(rule)["EventID"] == 800:
            result["context"]["process_id"]=None
            try:
                ctx=host_context(data.get("Message"))
                result["context"]["extracted_host_context"]=ctx
            except ValueError as error:
                result["context"]["legacy_context_error"]=str(error)
            result["investigation_steps"].append("Review original English Message and extraction line, host/runspace/pipeline identifiers and independent approval. HostApplication is recorded text, not verified process identity or pipeline body evidence. Fragments are not reassembled; repeated pipeline records may share one host startup. No new-launch/attack count, script success or authorization is inferred. Legacy logs can be spoofed; no decoding, execution or automatic correlation/deduplication is performed.")
        if source_contract(rule)["EventID"] == 4658:
            result["context"].update({"process_id":data.get("ProcessId"),"process_name":data.get("ProcessName"),
                "handle_id_as_supplied":data.get("HandleId"),"object_server_as_supplied":data.get("ObjectServer"),
                "subject_user_name":data.get("SubjectUserName"),"subject_domain":data.get("SubjectDomainName"),
                "subject_sid":data.get("SubjectUserSid"),"subject_logon_id":data.get("SubjectLogonId"),
                "audit_type_as_supplied":data.get("EventType"),"channel":data.get("Channel")})
            result["context"]["timestamp_as_supplied"]=data.get("TimeCreated",data.get("EventTime",result["context"]["timestamp_as_supplied"]))
            result["investigation_steps"].append("Use closure as lifecycle context, not a standalone attack alert. Review original process/handle, host/time/logon and independent approval. Event4658 does not identify the object, prior read/write access, deletion or credential theft. Ordinary scripts close handles routinely. Correlate request/use/duplicate evidence independently, accounting for PID/handle reuse; no automatic correlation, incident deduplication, handle lookup or OS operation is performed.")
        results.append(result)

    return {
        "schema_version": "1.0",
        "tool": {"name": "Detection Readiness Lab", "version": __version__},
        "run": {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "unit": "one event against one rule"},
        "inputs": {"rule": rule_input, "events": events_input, "labels": labels_input},
        "rule": {"id": rule["id"], "title": rule["title"], "logsource": rule["logsource"],
                 "detection": rule["detection"], "content_sha256": rule_input["sha256"], "source_text": rule_text},
        "policy": {
            "detection_comparison": comparison_policy(rule),
            "incomplete_data": "any unknown required field blocks a final match decision, including FALSE + UNKNOWN",
            "scoring": "only evaluated events with independent ground truth are scored",
            "undefined_metrics": "null when denominator is zero",
        },
        "summary": summarize(results),
        "readiness": {
            "supported_subset": True,
            "required_fields": required_fields(rule),
            "missing_fields": dict(Counter(field for r in results for field in r["missing_fields"])),
            "invalid_fields": dict(Counter(field for r in results for field in r["invalid_fields"])),
            "source_contract": source_contract(rule),
        },
        "limitations": [
            "Metrics describe only the supplied labeled fixtures; production effectiveness is not established.",
            "A rule match is not proof of malicious activity. Ground truth is supplied independently.",
            "Field presence does not prove complete telemetry collection; this is event-level evaluation.",
            "Only the documented fixed profiles are supported; local Detlab operators are not standard Sigma modifiers. This is not a general Sigma engine.",
        ],
        "events": results,
    }


def report_targets(report: dict, directory: Path, overwrite: bool = False) -> dict[str, Path]:
    directory = directory.resolve()
    targets = {"json": directory / "report.json", "html": directory / "report.html"}
    input_paths = {Path(item["path"]).resolve() for item in report["inputs"].values() if item is not None}
    for target in targets.values():
        if target.resolve() in input_paths:
            raise ValueError(f"Refusing to replace input file: {target}")
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise ValueError(f"Report destination must be a regular file, not a symlink or directory: {target}")
        if target.exists() and not overwrite:
            raise ValueError(f"Report already exists: {target}; use --overwrite explicitly")
    return targets


def write_reports(report: dict, directory: Path, overwrite: bool = False, *, html_renderer=None) -> dict[str, Path]:
    directory = directory.resolve()
    targets = report_targets(report, directory, overwrite)

    contents = {
        "json": json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        "html": (html_renderer or render_html)(report),
    }
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".detlab-", dir=directory) as folder:
        stage = Path(folder)
        backups = {}
        for kind, target in targets.items():
            (stage / target.name).write_text(contents[kind], encoding="utf-8", newline="\n")
            if target.exists():
                backup = stage / (target.name + ".previous")
                backup.write_bytes(target.read_bytes())
                backups[kind] = backup
        published = []
        try:
            for kind, target in targets.items():
                if overwrite:
                    os.replace(stage / target.name, target)
                else:
                    # Linking a fully prepared file publishes it without replacing a concurrent writer.
                    os.link(stage / target.name, target)
                published.append(kind)
        except OSError:
            for kind in reversed(published):
                target = targets[kind]
                if kind in backups:
                    os.replace(backups[kind], target)
                else:
                    target.unlink()
            raise
    return targets
