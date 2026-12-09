"""Resolve common hashlib constructors through local imports and simple aliases."""
import ast

def analyze_python(path,text):
    module=ast.parse(text)
    flows=[]
    def walk(body,bindings):
        for stmt in body:
            if isinstance(stmt,ast.ClassDef):
                walk(stmt.body,bindings.copy())
                bindings.pop(stmt.name,None)
                continue
            if isinstance(stmt,ast.If):
                left,right=bindings.copy(),bindings.copy()
                walk(stmt.body,left);walk(stmt.orelse,right)
                bindings.clear()
                bindings.update({k:v for k,v in left.items() if right.get(k)==v})
                continue
            if isinstance(stmt,(ast.FunctionDef,ast.AsyncFunctionDef)):
                local=bindings.copy()
                # Any local assignment shadows an outer name even before assignment.
                for node in ast.walk(stmt):
                    if isinstance(node,ast.Name) and isinstance(node.ctx,ast.Store):local.pop(node.id,None)
                    if isinstance(node,ast.arg):local.pop(node.arg,None)
                walk(stmt.body,local)
                bindings.pop(stmt.name,None)
                continue
            if isinstance(stmt,ast.Import):
                for a in stmt.names:
                    bindings[a.asname or a.name]=(a.name,[(stmt.lineno,"Import")])
                continue
            if isinstance(stmt,ast.ImportFrom):
                for a in stmt.names:
                    bindings[a.asname or a.name]=((stmt.module or "")+"."+a.name if not stmt.level else "",[(stmt.lineno,"Import")])
                continue
            def resolve(expr):
                if isinstance(expr,ast.Name):return bindings.get(expr.id,("",[]))
                if isinstance(expr,ast.Attribute):
                    base,steps=resolve(expr.value)
                    return base+"."+expr.attr,steps
                return "",[]
            if not isinstance(stmt,(ast.Assign,ast.AnnAssign,ast.Expr,ast.Return)):
                # Unknown control flow may change bindings.
                for child in ast.walk(stmt):
                    if isinstance(child,ast.Name) and isinstance(child.ctx,(ast.Store,ast.Del)):bindings.pop(child.id,None)
                    if isinstance(child,ast.alias):bindings.pop(child.asname or child.name,None)
                continue
            expr=stmt.value
            if expr is None:continue
            for call in ast.walk(expr):
                if not isinstance(call,ast.Call):continue
                name,steps=resolve(call.func)
                if not name.startswith("hashlib."):continue
                alg=name.removeprefix("hashlib.")
                if alg=="new" and call.args and isinstance(call.args[0],ast.Constant) and isinstance(call.args[0].value,str):
                    alg=call.args[0].value
                approved={"md5":"MD5","sha1":"SHA-1","sha224":"SHA-224","sha256":"SHA-256","sha384":"SHA-384","sha512":"SHA-512","sha3_256":"SHA3-256","blake2b":"BLAKE2b","blake2s":"BLAKE2s"}
                if alg.lower() in approved:
                    flows.append({"operation":"hashlib constructor","result":approved[alg.lower()],
                        "steps":[{"path":path,"line":n,"role":role} for n,role in steps+[(call.lineno,"Constructor call")]]})
            if isinstance(stmt,(ast.Assign,ast.AnnAssign)):
                name,steps=resolve(expr)
                targets=stmt.targets if isinstance(stmt,ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target,ast.Name):bindings[target.id]=(name,(steps+[(stmt.lineno,"Local alias")])[-24:])
                    elif isinstance(target,ast.Attribute) and isinstance(target.value,ast.Name):
                        bindings.pop(target.value.id,None)
                    else:
                        for child in ast.walk(target):
                            if isinstance(child,ast.Name) and isinstance(child.ctx,ast.Store):bindings.pop(child.id,None)
    walk(module.body,{})
    return flows
