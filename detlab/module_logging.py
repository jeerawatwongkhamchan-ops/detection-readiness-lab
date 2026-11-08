"""Conservative single-invocation module-log evidence; never execute supplied text."""
import re

HEADER=re.compile(r'CommandInvocation\(([A-Za-z][A-Za-z0-9-]*)\):[ \t]*"([^"\r\n]*)"',re.I|re.ASCII)
TYPENAME=re.compile(r'ParameterBinding\(New-Object\):[ \t]*name="TypeName";[ \t]*value="([^"\r\n]*)"',re.I|re.ASCII)
BINDING=re.compile(r'ParameterBinding\(New-Object\):[ \t]*name="([^"\r\n]+)";[ \t]*value="([^"\r\n]*)"',re.I|re.ASCII)

def complete_non_target_pipeline(payload):
    """Only establish absence of New-Object from a fully consumed rendering.

    Quoted binding values may contain newlines; embedded header text is data.
    Multi-invocation positives still require the existing stricter parser.
    """
    header=re.compile(r'CommandInvocation\(([A-Za-z][A-Za-z0-9-]*)\):[ \t]*"([^"\r\n]*)"',re.I|re.ASCII)
    binding=re.compile(r'ParameterBinding\(([A-Za-z][A-Za-z0-9-]*)\):[ \t]*name="([^"\r\n]+)";[ \t]*value="([^"]*)"',re.I|re.ASCII)
    pos=0;commands=[];bindings=[]
    while pos<len(payload):
        while pos<len(payload) and payload[pos] in ' \t\r\n':pos+=1
        if pos==len(payload):break
        m=header.match(payload,pos)
        if m:
            if m[1].casefold()!=m[2].casefold():return False
            commands.append(m[1].casefold())
        else:
            m=binding.match(payload,pos)
            if not m or not commands:return False
            bindings.append(m[1].casefold())
        pos=m.end()
        if pos<len(payload) and payload[pos] not in '\r\n':return False
    return len(commands)>1 and 'new-object' not in commands and all(b in commands for b in bindings)


def module_check(payload: str,operator: str,expected: str) -> tuple[bool | None,str]:
    if any((ord(c)<32 and c not in '\t\r\n') or 127<=ord(c)<=159 or c in '\u2028\u2029' for c in payload):
        return None,'Payload has unsupported control characters'
    if complete_non_target_pipeline(payload):
        return False,'Fully consumed multi-invocation rendering contains no New-Object invocation; quoted multiline bindings are data, not command headers'
    lines=[line.strip(' \t') for line in payload.splitlines() if line.strip(' \t')]
    headers=[line for line in lines if line.casefold().startswith('commandinvocation(')]
    if len(headers)!=1 or not lines or headers[0]!=lines[0]:
        return None,'Expected exactly one leading CommandInvocation; multiple/incomplete invocations need richer parsing'
    match=HEADER.fullmatch(headers[0])
    if not match or match[1].casefold()!=match[2].casefold():
        return None,'Unsupported or inconsistent CommandInvocation rendering'
    command=match[1].casefold()
    if operator=='module_command':
        return command==expected.casefold(),'Recorded cmdlet invocation only; success, network activity and authorization unverified'
    if command!='new-object':
        return False,'Recorded invocation is not New-Object; no type association inferred from argument substrings'
    if any(not BINDING.fullmatch(line) for line in lines[1:]):
        return None,'Unsupported or multiline New-Object binding; embedded markers cannot be trusted as type evidence'
    bindings=[line for line in lines[1:] if line.casefold().startswith('parameterbinding(new-object):')
              and re.search(r'\bname="TypeName"',line,re.I|re.ASCII)]
    if len(bindings)!=1:
        return None,'Missing or duplicate New-Object TypeName binding; no cross-command parameter association'
    binding=TYPENAME.fullmatch(bindings[0])
    if not binding:
        return None,'TypeName must be one supported single-line quoted binding'
    return binding[1].isascii() and binding[1].lower()==expected.lower(),'Literal ASCII supplied TypeName only; no object creation, download or execution success inferred'
