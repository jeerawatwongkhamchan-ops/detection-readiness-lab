"""Restricted English600 context; no decoding, execution or text authenticity claim."""
import re
from detlab.powershell import encoded_switch

KEYS={'ProviderName','NewProviderState','SequenceNumber','HostName','HostVersion','HostId',
      'HostApplication','EngineVersion','RunspaceId','PipelineId','CommandName','CommandType',
      'ScriptName','CommandPath','CommandLine','UserId'}

def provider_context(value: str) -> dict:
    if not isinstance(value,str) or not value or '\x00' in value:
        raise ValueError('Message requires nonempty text without NUL')
    text=value.replace('\r\n','\n')
    if '\r' in text:raise ValueError('Bare CR is outside supported600 format')
    lines=text.split('\n')
    header=re.fullmatch(r'Provider "([A-Za-z][A-Za-z0-9]*)" is (Started|Stopped)\.[ \t]*',lines[0])
    if not header:raise ValueError('Unsupported English provider lifecycle prefix')
    if len(lines)<2:raise ValueError('Missing Details boundary')
    result={};details=False
    for n,line in enumerate(lines[1:],2):
        if not line.strip(' \t'):continue
        if line.strip(' \t')=='Details:' and not details and not result:
            details=True;continue
        m=re.fullmatch(r'\t([A-Za-z]+)=(.*)',line)
        if not details or not m or m[1] not in KEYS or m[1] in result:
            raise ValueError('Unsupported or duplicate provider metadata/boundary')
        result[m[1]]=m[2]
        if m[1]=='HostApplication':result['host_application_line']=n
    if not all(result.get(k,'').strip() for k in ['ProviderName','NewProviderState','SequenceNumber','HostName','HostApplication']):
        raise ValueError('Required provider context is incomplete')
    if (result['ProviderName'],result['NewProviderState']) != header.groups():
        raise ValueError('Provider/state header and metadata disagree')
    if not re.fullmatch(r'[1-9][0-9]{0,8}',result['SequenceNumber']):
        raise ValueError('Unsupported SequenceNumber')
    return result

def provider_check(value: str,operator: str) -> tuple[bool | None,str]:
    try:ctx=provider_context(value)
    except ValueError as error:return None,str(error)
    if operator=='provider_context':
        return ctx['NewProviderState']=='Started',f"Recorded provider state; HostApplication at Message line {ctx['host_application_line']}; text authenticity unverified"
    matched,reason=encoded_switch(ctx['HostApplication'])
    return matched,'Recorded host context only, not new process, payload behavior or success; '+reason
