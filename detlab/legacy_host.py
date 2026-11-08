"""Conservative English800 host-context extraction; never execute pipeline text."""
import re
from detlab.powershell import encoded_switch

KEYS={'DetailSequence','DetailTotal','SequenceNumber','UserId','HostName','HostVersion','HostId',
      'HostApplication','EngineVersion','RunspaceId','PipelineId','ScriptName'}
GLOBAL_KEY=re.compile(r'^[ \t]*('+'|'.join(sorted(KEYS))+r')[ \t]*=',re.I|re.ASCII)


def host_context(value) -> dict:
    if not isinstance(value,str) or not value or '\x00' in value:
        raise ValueError('Message must be nonempty text without NUL')
    text=value.replace('\r\n','\n')
    lines=text.split('\n')
    if not text.startswith('Pipeline execution details for command line:'):
        raise ValueError('Unsupported English pipeline message prefix')
    if sum(l.lstrip(' \t').startswith('Pipeline execution details for command line:') for l in lines)!=1:
        raise ValueError('Duplicate English pipeline prefix is ambiguous')
    seen=set()
    for line in lines:
        match=GLOBAL_KEY.match(line)
        if match:
            key=match[1].lower()
            if key in seen:raise ValueError('Duplicate metadata key anywhere in Message is ambiguous')
            seen.add(key)
    contexts=[i for i,l in enumerate(lines) if l.strip(' \t')=='Context Information:']
    details=[i for i,l in enumerate(lines) if l.strip(' \t')=='Details:']
    hosts=[i for i,l in enumerate(lines) if re.match(r'^[ \t]*HostApplication[ \t]*=',l,re.I|re.ASCII)]
    commands=[i for i,l in enumerate(lines) if re.match(r'^[ \t]*CommandLine[ \t]*=',l,re.I|re.ASCII)]
    if not (len(contexts)==len(details)==len(hosts)==len(commands)==1):
        raise ValueError('Require unique context/details/HostApplication/CommandLine boundaries; ambiguous text rejected')
    start,end=contexts[0],commands[0]
    if not start<hosts[0]<end<details[0]:
        raise ValueError('HostApplication must be inside metadata before CommandLine and Details')
    if '\r' in '\n'.join(lines[:details[0]+1]):
        raise ValueError('Bare CR in host metadata or boundaries is outside the supported format')
    result={}
    for line in lines[start+1:end]:
        if not line.strip(' \t'):continue
        m=re.fullmatch(r'\t([A-Za-z]+)=(.*)',line)
        if not m or m[1] not in KEYS or m[1] in result:
            raise ValueError('Unsupported or duplicate context metadata key')
        result[m[1]]=m[2]
    if not all(result.get(k,'').strip() for k in ['HostApplication','HostName','DetailSequence','DetailTotal']):
        raise ValueError('Required host context is incomplete')
    for k in ['DetailSequence','DetailTotal']:
        if not re.fullmatch(r'[1-9][0-9]{0,8}',result[k]):raise ValueError('Unsupported fragment index')
    if int(result['DetailSequence'])>int(result['DetailTotal']):raise ValueError('Fragment index exceeds total')
    result['host_application_line']=hosts[0]+1
    return result


def legacy_check(value: str,operator: str) -> tuple[bool | None,str]:
    try:ctx=host_context(value)
    except ValueError as error:return None,str(error)
    if operator=='legacy_context':
        return True,f"Unambiguous English host metadata, HostApplication at Message line {ctx['host_application_line']}; text authenticity unverified"
    matched,reason=encoded_switch(ctx['HostApplication'])
    return matched,'Recorded host startup, not pipeline body or success; '+reason
