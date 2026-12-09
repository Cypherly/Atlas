"""Bounded Java source interpreter. Follows straight-line, unique calls and literal branches."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
import re

import sys
sys.path.insert(0,str(Path(__file__).with_name("parser_vendor")))
import javalang
from javalang import tree as T

@dataclass(frozen=True)
class Value:
    kind: str = "unknown"
    value: object = None
    path: tuple = ()

    def at(self, point):
        return Value(self.kind, self.value, (self.path + (point,))[-32:])

UNKNOWN = Value()

class StopPath(Exception):
    pass

class Analyzer:
    def __init__(self):
        self.methods = defaultdict(list)
        self.fields = {}
        self.owners = defaultdict(list)
        self.imports = {}
        self.flows = {}
        self.gaps = Counter()
        self.parsed = 0
        self.fuel = 450000

    def index(self, path, source, root):
        unit = javalang.parse.parse(source)
        from javaresources import selections
        for flow in selections(unit,root,path):
            self.flows[(flow["operation"],path,flow["steps"][-1]["line"])]=flow
        package = unit.package.name if unit.package else ""
        for cls in unit.types:
            if not isinstance(cls, T.ClassDeclaration):
                continue
            owner = (package, cls.name)
            self.owners[owner].append(path)
            self.imports[owner] = {i.path for i in unit.imports if not i.static}
            for field in cls.fields:
                if "final" in field.modifiers:
                    for decl in field.declarators:
                        if isinstance(decl.initializer, T.Literal):
                            self.fields[owner, decl.name] = self.literal(decl.initializer).at((path, field.position.line, "Final field"))
            for method in cls.methods:
                if method.body:
                    self.methods[owner, method.name, len(method.parameters)].append((path, method))
        self.parsed += 1

    def literal(self, node):
        raw = node.value
        if node.prefix_operators or node.postfix_operators:
            return UNKNOWN
        if raw.startswith('"'): return Value("literal", raw[1:-1])
        if re.fullmatch(r"[0-9]{1,12}", raw): return Value("number", int(raw))
        if raw in ("true","false"): return Value("boolean",raw=="true")
        return UNKNOWN

    def resolve_owner(self, owner, name):
        same = (owner[0], name)
        if same in self.owners: return same
        matches = [tuple(p.rsplit(".",1)) for p in self.imports[owner] if p.endswith("."+name)]
        return matches[0] if len(matches)==1 else None

    def emit(self, v, point, name, label):
        steps = tuple(dict.fromkeys(v.path+(point,)))
        self.flows[name,label,steps] = {"operation":name,"result":label,
            "steps":[{"path":p,"line":line,"role":role} for p,line,role in steps]}

    def call(self, owner, name, args, stack, entry=None):
        key = (owner,name,len(args))
        methods = self.methods.get(key,[])
        if (entry is None and len(methods)!=1) or len(self.owners.get(owner,[]))!=1: return UNKNOWN
        if key in stack or len(stack)>=8:
            self.gaps["Recursive or deep call"]+=1
            return UNKNOWN
        path,m = entry if entry is not None else methods[0]
        env = {p.name:v.at((path,m.position.line,"Method parameter")) for p,v in zip(m.parameters,args)}
        try:
            return self.block(m.body,owner,path,env,stack+(key,)) or UNKNOWN
        except StopPath:
            return UNKNOWN

    def spend(self):
        self.fuel -= 1
        if self.fuel<=0: raise StopPath()

    def block(self, statements,owner,path,env,stack):
        for stmt in statements:
            self.spend()
            pos=(path,stmt.position.line if stmt.position else 1)
            def evaluate(expr): return self.expr(expr,owner,path,env,stack,pos)
            if isinstance(stmt,T.LocalVariableDeclaration):
                for decl in stmt.declarators:
                    env[decl.name]=evaluate(decl.initializer).at((*pos,"Assignment"))
            elif isinstance(stmt,T.StatementExpression):
                expr=stmt.expression
                if isinstance(expr,T.Assignment):
                    lhs=expr.expressionl
                    if isinstance(lhs,T.MemberReference) and not lhs.qualifier and not lhs.selectors:
                        new=evaluate(expr.value) if expr.type=="=" else UNKNOWN
                        old=env.get(lhs.member,UNKNOWN)
                        steps=old.path if old.kind in ("Cipher","MessageDigest","KeyPairGenerator") else ()
                        env[lhs.member]=Value(new.kind,new.value,(steps+new.path)[-30:]).at((*pos,"Assignment"))
                else: evaluate(expr)
            elif isinstance(stmt,T.TryStatement) and not stmt.finally_block and not stmt.resources and all(
                len(c.block)==1 and isinstance(c.block[0],T.ThrowStatement) for c in stmt.catches):
                returned=self.block(stmt.block,owner,path,env,stack)
                if returned is not None:return returned
            elif isinstance(stmt,T.ReturnStatement):
                return evaluate(stmt.expression).at((*pos,"Return"))
            elif isinstance(stmt,T.IfStatement):
                condition=evaluate(stmt.condition)
                if condition.kind!="boolean":
                    self.gaps["Unresolved branch"]+=1
                    raise StopPath()
                branch=stmt.then_statement if condition.value else stmt.else_statement
                if branch:
                    old=dict(env)
                    for k,v in env.items(): env[k]=Value(v.kind,v.value,(v.path+condition.path+((*pos,"Branch taken"),))[-32:])
                    returned=self.block(branch.statements if isinstance(branch,T.BlockStatement) else [branch],owner,path,env,stack)
                    if returned is not None:return returned
                    for k in set(env)-set(old):env.pop(k)
            else:
                self.gaps["Unsupported control flow"]+=1
                raise StopPath()
        return None

    def expr(self,node,owner,path,env,stack,pos):
        self.spend()
        if node is None:return UNKNOWN
        line=node.position.line if getattr(node,"position",None) else pos[1]
        ref=(path,line)
        if isinstance(node,T.Literal):return self.literal(node).at((*ref,"Literal"))
        if isinstance(node,T.MemberReference):
            if node.prefix_operators or node.postfix_operators or node.selectors:
                env[node.member]=UNKNOWN
                return UNKNOWN
            if not node.qualifier and node.member in env:return env[node.member]
            target=self.resolve_owner(owner,node.qualifier) if node.qualifier else owner
            return self.fields.get((target,node.member),UNKNOWN)
        if isinstance(node,T.BinaryOperation):
            left=self.expr(node.operandl,owner,path,env,stack,pos)
            right=self.expr(node.operandr,owner,path,env,stack,pos)
            if left.kind==right.kind=="number" and node.operator in (">","<","==",">=","<=","!="):
                a,b=left.value,right.value
                return Value("boolean",{">":a>b,"<":a<b,"==":a==b,">=":a>=b,"<=":a<=b,"!=":a!=b}[node.operator],left.path+right.path)
            return UNKNOWN
        if not isinstance(node,(T.MethodInvocation,T.ClassCreator)):return UNKNOWN
        args=[self.expr(arg,owner,path,env,stack,pos).at((*ref,"Call argument")) for arg in node.arguments]
        if isinstance(node,T.ClassCreator):
            cls=node.type.name
            if cls=="URL" and self.library(owner,cls,"java.net") and args and args[0].kind=="literal" and args[0].value.lower().startswith("http://"):
                self.emit(args[0],(*ref,"URL constructed"),"URL configuration","HTTP configured · transmission unverified")
            if cls=="PBEKeySpec" and self.library(owner,cls,"javax.crypto.spec") and args and args[0].kind=="literal":
                self.emit(args[0],(*ref,"Password consumed"),"PBEKeySpec","Password derived from a source literal")
            return Value("object",self.resolve_owner(owner,cls))
        q=node.qualifier or ""
        recv=env.get(q,UNKNOWN)
        method=node.member
        value=UNKNOWN
        libs={"MessageDigest":"java.security","KeyPairGenerator":"java.security","Cipher":"javax.crypto"}
        if method=="getInstance" and args and args[0].kind=="literal" and q in libs and self.library(owner,q,libs[q]):
            raw=args[0].value
            # Only display known algorithm identifiers. Never serialize arbitrary literals.
            from catalogue import ALIASES
            algorithm=ALIASES.get(raw.upper()) or ALIASES.get(raw.upper().replace("/","-"))
            if q=="Cipher" and not algorithm:
                parts=raw.upper().split("/")
                if (len(parts)==3 and parts[0] in ALIASES and parts[1] in {"CBC","ECB","GCM","CTR","OFB","CFB","CCM"}
                    and parts[2] in {"NOPADDING","PKCS5PADDING","PKCS7PADDING"}):
                    algorithm="/".join(parts)
            if algorithm:
                value=Value(q,algorithm,args[0].path).at((*ref,"Algorithm selected"))
        elif method=="toCharArray" and recv.kind=="literal":
            value=recv
        elif recv.kind=="MessageDigest" and method in ("digest","update"):
            self.emit(recv,(*ref,"Digest operation"),"MessageDigest."+method,recv.value)
        elif recv.kind=="Cipher" and method=="init":
            self.emit(recv,(*ref,"Cipher initialization"),"Cipher.init",recv.value)
        elif recv.kind=="KeyPairGenerator" and method=="initialize" and args and args[0].kind=="number":
            self.emit(Value("number",args[0].value,recv.path+args[0].path),(*ref,"Key size consumed"),"KeyPairGenerator.initialize",f"{recv.value} · {args[0].value} bits")
        else:
            target=owner if not q else recv.value if recv.kind=="object" else self.resolve_owner(owner,q)
            if target:value=self.call(target,method,args,stack)
        for selector in node.selectors or []:
            if not isinstance(selector,T.MethodInvocation):return UNKNOWN
            if value.kind=="MessageDigest" and selector.member in ("digest","update"):
                n=selector.position.line if selector.position else line
                self.emit(value,(path,n,"Digest operation"),"MessageDigest."+selector.member,value.value)
            value=UNKNOWN
        return value

    def library(self,owner,name,package):
        return (owner[0],name) not in self.owners and bool({package,package+"."+name} & self.imports[owner])

def trace_java(root, paths):
    analyzer=Analyzer()
    skipped=[]
    for rel in paths:
        if len(skipped)+analyzer.parsed>=400:
            skipped.append({"path":rel,"reason":"Java file budget"});continue
        try: analyzer.index(rel,(Path(root)/rel).read_text(),Path(root))
        except (javalang.parser.JavaSyntaxError,javalang.tokenizer.LexerError,TypeError,RecursionError,UnicodeError,OSError):
            skipped.append({"path":rel,"reason":"Java parser could not read file"})
    for (owner,name,arity) in list(analyzer.methods):
        if analyzer.fuel<=0:
            analyzer.gaps["Analysis budget exhausted"]+=1;break
        try:
            for entry in analyzer.methods[owner,name,arity]:
                analyzer.call(owner,name,[UNKNOWN]*arity,(),entry)
        except RecursionError: analyzer.gaps["Expression depth"]+=1
        if len(analyzer.flows)>=1500:
            analyzer.gaps["Evidence trace budget"]+=1;break
    return {"parsed":analyzer.parsed,"files":len(paths),"skipped":skipped,
            "limits":dict(analyzer.gaps),"flows": list(analyzer.flows.values())[:1500]}
