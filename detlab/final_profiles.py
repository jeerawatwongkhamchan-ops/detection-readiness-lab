"""Six fixed, deliberately narrow profiles. No OS, network or script operations."""
import re
from detlab.powershell import encoded_switch
from detlab.wfp_events import wildcard_bind
PS='Microsoft-Windows-PowerShell'
CHANNEL='Microsoft-Windows-PowerShell/Operational'
PROFILES={
 'engine_ready_encoded':('PowerShell',400,{'selection_state':{'Message|contains':'Engine state is changed from None to Available.'},'selection_host':{'Message|engine_encoded':'EncodedCommand'}}),
 'console_start':(PS,40961,{'selection_channel':{'Channel|equals':CHANNEL},'selection_message':{'Message|equals':'PowerShell console is starting up'}}),
 'console_ready':(PS,40962,{'selection_channel':{'Channel|equals':CHANNEL},'selection_message':{'Message|equals':'PowerShell console is ready for user input'}}),
 'powershell_ipc':(PS,53504,{'selection_channel':{'Channel|equals':CHANNEL},'selection_message':{'Message|contains':'Windows PowerShell has started an IPC listening thread on process:'}}),
 'wmi_provider_start':('Microsoft-Windows-WMI-Activity',5857,{'selection_channel':{'Channel|equals':'Microsoft-Windows-WMI-Activity/Operational'},'selection_message':{'Message|contains':'provider started with result code'}}),
 'tcp_wildcard_listen':('Microsoft-Windows-Security-Auditing',5154,{'selection_channel':{'Channel|equals':'Security'},'selection_address':{'SourceAddress|listen_wildcard':'Unspecified'},'selection_protocol':{'Protocol|tcp_protocol':'TCP6'},'selection_port':{'SourcePort|listen_port':'NonzeroUInt16'}})
}

def specs(category):
    return tuple((name,*next(iter(fields)).split('|')) for name,fields in PROFILES[category][2].items())

def engine_check(value):
    text=value.replace('\r\n','\n')
    if '\r' in text or '\x00' in text or not text.startswith('Engine state is changed from None to Available.'):
        return None,'Unsupported English engine Message format'
    lines=text.split('\n');metadata={}
    if sum(l.strip()=='Details:' for l in lines)!=1:return None,'Require unique Details boundary'
    start=next(i for i,l in enumerate(lines) if l.strip()=='Details:')
    if any(l.strip() for l in lines[1:start]):return None,'Unsupported text before Details'
    for line in lines[start+1:]:
        if not line.strip(' \t'):continue
        m=re.fullmatch(r'\t([A-Za-z]+)=(.*)',line)
        if not m or m[1].lower() in metadata:return None,'Malformed or duplicate engine metadata'
        metadata[m[1].lower()]=m[2]
    if metadata.get('newenginestate')!='Available' or metadata.get('previousenginestate')!='None' or not metadata.get('hostapplication','').strip():
        return None,'Incomplete or inconsistent engine context'
    return encoded_switch(metadata['hostapplication'])

def numeric_check(value,limit,wanted):
    if type(value) is int and 0<=value<=limit:parsed=value
    elif isinstance(value,str) and re.fullmatch(r'0|[1-9][0-9]{0,9}',value) and int(value)<=limit:parsed=int(value)
    else:return None,'Require bounded integer or canonical ASCII decimal; no bool/float/whitespace coercion'
    return (parsed==6 if wanted=='tcp' else parsed>0),'Recorded TCP protocol/nonzero port syntax only; no external reachability or connection proof'

def check(operator,value):
    if operator=='tcp_protocol':return numeric_check(value,255,'tcp')
    if operator=='listen_port':return numeric_check(value,65535,'port')
    if not isinstance(value,str) or not value.strip():return None,'Expected nonempty string'
    if operator=='engine_encoded':return engine_check(value)
    result,reason=wildcard_bind(value)
    return result,'Recorded wildcard listener permission address; no external reachability, connection or transfer proof. '+reason
