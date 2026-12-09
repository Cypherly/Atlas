"""Resolve simple classpath configuration within one Java statement block."""
import re
from pathlib import Path
from javalang import tree as T
from catalogue import ALIASES

def literal(node):
    if isinstance(node,T.Literal) and node.value.startswith('"') and node.value.endswith('"'):
        return node.value[1:-1]
    return None

def resource_name(expr):
    if not isinstance(expr,T.This) or not expr.selectors:return None
    if [getattr(s,'member',None) for s in expr.selectors]!=['getClass','getClassLoader','getResourceAsStream']:return None
    args=expr.selectors[-1].arguments
    return literal(args[0]) if len(args)==1 else None

def property_entry(root, resource, key):
    if not resource or not re.fullmatch(r'[\w./-]+\.properties',resource) or '..' in resource.split('/'):return None
    if not key or not re.fullmatch(r'[\w.-]+',key):return None
    relative=Path('src/main/resources')/resource
    p=root/relative
    if relative.is_absolute() or p.resolve()!=p or not p.is_file() or p.stat().st_size>1048576:return None
    try: lines=p.read_text().splitlines()
    except (OSError,UnicodeError):return None
    entries=[]
    for i,line in enumerate(lines,1):
        if line.lstrip().startswith(('#','!')):continue
        # Escapes and continuations can alter the key or create another assignment.
        if '\\' in line:return None
        match=re.fullmatch(r'\s*([^\s=:]+)\s*(?:[=:]\s*|\s+)(.*?)\s*',line)
        if match and match[1]==key:entries.append((i,match[2]))
    if len(entries)!=1:return None
    number,value=entries[0]
    alg=ALIASES.get(value.upper()) or ALIASES.get(value.upper().replace('/','-'))
    parts=value.upper().split('/')
    if len(parts)==3 and parts[0] in ALIASES and parts[1] in {'ECB','CBC','GCM','CTR','CCM','OFB','CFB'} and parts[2] in {'PKCS5PADDING','PKCS7PADDING','NOPADDING'}:
        alg='/'.join(parts)
    return (alg,{'path':relative.as_posix(),'line':number,'role':'Packaged configuration'}) if alg else None

def selections(unit, root, path):
    flows=[]
    imports={i.path for i in unit.imports if not i.static}
    packages={"MessageDigest":"java.security","Signature":"java.security","Cipher":"javax.crypto","Mac":"javax.crypto","KeyAgreement":"javax.crypto"}
    def api_name(qualifier):
        name=(qualifier or "").rsplit(".",1)[-1]
        package=packages.get(name)
        if package and (qualifier==package+"."+name or qualifier==name and {package,package+"."+name} & imports):
            return name
        return None
    def block(stmts):
        stores={}; values={}
        for st in stmts:
            n=st.position.line if getattr(st,'position',None) else 1
            step=lambda role:{'path':path,'line':n,'role':role}
            if isinstance(st,T.LocalVariableDeclaration):
                for d in st.declarators:
                    expr=d.initializer
                    stores.pop(d.name,None);values.pop(d.name,None)
                    if isinstance(expr,T.ClassCreator):
                        t=expr.type;parts=[]
                        while t:parts.append(t.name);t=t.sub_type
                        cls='.'.join(parts)
                        if cls=='java.util.Properties' or cls=='Properties' and ('java.util.Properties' in imports or 'java.util' in imports):
                            stores[d.name]=None
                    if isinstance(expr,T.MethodInvocation):
                        if expr.member=='getProperty' and stores.get(expr.qualifier) and expr.arguments:
                            resource,loaded=stores[expr.qualifier]
                            entry=property_entry(root,resource,literal(expr.arguments[0]))
                            if entry:values[d.name]=(entry[0],[entry[1],loaded,step('Property read')])
                        api=api_name(expr.qualifier)
                        if expr.member=='getInstance' and expr.arguments and api:
                            arg=expr.arguments[0]
                            v=values.get(arg.member) if isinstance(arg,T.MemberReference) and not arg.qualifier and not arg.selectors else None
                            if v:flows.append({'operation':api+' configuration','result':v[0],'steps':v[1]+[step('Configured algorithm selected on this path')]})
            elif isinstance(st,T.StatementExpression) and isinstance(st.expression,T.MethodInvocation):
                call=st.expression
                if call.member=='load' and call.qualifier in stores and len(call.arguments)==1:
                    resource=resource_name(call.arguments[0])
                    stores[call.qualifier]=(resource,step('Classpath resource loaded')) if resource else None
                else:
                    stores.clear();values.clear()
            else:stores.clear();values.clear()
    for _,method in unit.filter(T.MethodDeclaration):
        if method.body:block(method.body)
    for _,statement in unit.filter(T.TryStatement):block(statement.block)
    for _,statement in unit.filter(T.BlockStatement):block(statement.statements)
    return flows
