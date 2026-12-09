"""Cypherly Atlas - local repository cryptography inventory."""
import argparse, ast, csv, hashlib, io, json, os, re, stat, tokenize, uuid

from pathlib import Path


from catalogue import CATALOG, ALIASES, TOKENS as MATCH
SKIP = {".git","node_modules",".venv","__pycache__","vendor","dist","build"}
TEXT = set(".py .go .java .kt .js .ts .tsx .jsx .rs .c .h .cpp .cs .rb .php .swift .yaml .yml .json .toml .ini .conf .sh .xml .properties .scala .dart .lua .tf .m .mm .hpp .hh .csx .ex .exs .erl .hs .fs .clj .groovy .kts .pl .r .bash .ps1 .gradle .lock .sol .zig .nim .cxx .cc".split())
def context(line, ext, token):
    if re.search(r'require\(\s*\w+\s*==\s*["\']'+re.escape(token)+r'["\']\s*\)',line,re.I):
        return "Checks an algorithm label for equality only; signature verification is unobserved"
    if ext==".go":
        if re.search(r"\b"+re.escape(token)+r"\.New\s*\(",line) and token.lower() in {"md5","sha1","sha256","sha512"}:
            return "Hash constructor call"
        if re.fullmatch(r'\s*"crypto/[A-Za-z0-9_/]+"\s*',line):
            return "Library import"
    if ext == ".py":
        try: tree = ast.parse(line.strip().removeprefix("return "))
        except SyntaxError: tree = None
        if tree and any(isinstance(n,ast.keyword) and n.arg=="algorithm" and isinstance(n.value,ast.Constant) and n.value.value==token for n in ast.walk(tree)):
            return "Explicit call argument"
    if "aes.NewCipher(" in line and ext == ".go": return "Cipher constructor"
    if ext==".h": return "Header declaration or identifier; runtime use unverified"
    if line.lstrip().startswith(("import ","from ","use ")): return "Library reference; runtime use unverified"
    return "Source reference; runtime use unverified"

API_NAMES = {
    "generate_private_key": None, "RSA_generate_key_ex": "RSA",
    "EVP_aes_256_gcm": "AES-256", "EVP_sha256": "SHA256",
    "EVP_PKEY_RSA": "RSA", "NewGCM": None, "createCipheriv": None,
    "createSign": None, "getInstance": None, "NewCipher": None,
}
CALL = re.compile(r"\b("+"|".join(API_NAMES)+r")\s*\(")

def code_lines(text, suffix):
    lines=text.splitlines()
    if suffix == ".py":
        try:
            tree=ast.parse(text)
            for node in ast.walk(tree):
                if not isinstance(node,(ast.Module,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)) or not node.body:continue
                stmt=node.body[0]
                if not isinstance(stmt,ast.Expr) or not isinstance(stmt.value,ast.Constant) or not isinstance(stmt.value.value,str):continue
                v=stmt.value
                for n in range(v.lineno,v.end_lineno+1):
                    raw=lines[n-1]
                    begin=len(raw.encode()[:v.col_offset].decode()) if n==v.lineno else 0
                    end=len(raw.encode()[:v.end_col_offset].decode()) if n==v.end_lineno else len(raw)
                    lines[n-1]=raw[:begin]+" "*(end-begin)+raw[end:]
        except (SyntaxError,ValueError,RecursionError):pass
        try:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type==tokenize.COMMENT:
                    row,column=token.start
                    lines[row-1]=lines[row-1][:column]
        except (tokenize.TokenError,IndentationError): pass
        return lines
    if suffix not in {".c",".h",".cpp",".js",".ts",".java",".kt",".go",".rs",".cs"}: return lines
    pattern=re.compile(r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?(?:\*/|$)""")
    return pattern.sub(lambda m:m.group(0) if m.group(1) else re.sub(r"[^\n]"," ",m.group(0)),text).splitlines()

from references import reference
from trace import annotate

def scan(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir(): raise ValueError("Expected repository directory")
    found, gaps = [], []
    artifacts = {}
    calls = []
    go_files=[]
    java_files=[]
    python_paths=[]
    py_flows=[]
    py_skipped=[]
    scanned = 0
    source_lines = 0
    def gap(path,why): gaps.append({"path":str(path.relative_to(root)), "reason":why})
    def failed(err): gap(Path(err.filename),"Unreadable")
    for base, dirs, files in os.walk(root,onerror=failed):
        base = Path(base)
        for d in sorted(dirs.copy()):
            p = base/d
            if d in SKIP or p.is_symlink():
                dirs.remove(d); gap(p,"Excluded directory")
        dirs.sort()
        for name in sorted(files):
            p = base/name
            try:
                st = p.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_size>1024*1024 or p.suffix.lower() not in TEXT:
                    gap(p,"Unsupported, linked, or over 1 MiB"); continue
                lines = code_lines(p.read_text(encoding="utf8"),p.suffix.lower())
            except (OSError,UnicodeError): gap(p,"Unreadable text"); continue
            scanned += 1
            source_lines += len(lines)
            rel=str(p.relative_to(root))
            if p.suffix==".java": java_files.append(rel)
            if p.suffix==".py":
                from pythonflow import analyze_python
                python_paths.append(rel)
                if len(python_paths)>400 or len(py_flows)>=1500:
                    py_skipped.append(rel)
                else:
                    try: py_flows.extend(analyze_python(rel,p.read_text())[:1500-len(py_flows)])
                    except (SyntaxError,RecursionError,ValueError): py_skipped.append(rel)
            if p.suffix=='.go': go_files.append(str(p.relative_to(root)))
            for num,line in enumerate(lines,1):
                if line.lstrip().startswith(("//","/*","*")): continue
                if line.lstrip().startswith("#") and p.suffix.lower() not in {".h",".c",".cpp"}: continue
                detected_call=False
                for call in CALL.finditer(line):
                    name=call.group(1)
                    if name=="getInstance" and not re.search(r"(Cipher|Signature|MessageDigest|KeyAgreement)\.getInstance",line): continue
                    if name=="NewCipher" and "aes.NewCipher" in line: continue
                    if MATCH.search(line): continue
                    detected_call=True
                    rel=str(p.relative_to(root)); algorithm=API_NAMES[name]
                    calls.append(dict(id=hashlib.sha256(f"{rel}:{num}:call:{call.start()}".encode()).hexdigest()[:16],
                        path=rel,line=num,token=name,column=call.start(1),algorithm=algorithm or "Unresolved",
                        status=CATALOG.get(algorithm,"Needs investigation"),
                        evidence=f"API identifier {name}; confirm binding and active configuration"))
                if not detected_call and not MATCH.search(line):
                    candidate=re.search(r"\b(deriveKey|encapsulate|decapsulate|createDecipheriv|createHash|createHmac|signManifest|verifySignature|loadCipher|wrapKey|unwrapKey)\s*\(",line,re.I)
                    if candidate:
                        rel=str(p.relative_to(root))
                        calls.append(dict(id=hashlib.sha256(f"{rel}:{num}:unknown".encode()).hexdigest()[:16],
                            path=rel,line=num,token=candidate.group(1),column=candidate.start(1),algorithm="Unresolved",status="Needs investigation",
                            evidence=f"Operation {candidate.group(1)}; algorithm requires review"))
                for route in re.findall(r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.(?:json|sig|pem|crt|bin)\b",line):
                    artifacts.setdefault(route,[]).append({"path":str(p.relative_to(root)),"line":num})
                for m in MATCH.finditer(line):
                    algo=ALIASES[m.group().upper()]; path=str(p.relative_to(root))
                    found.append(dict(id=hashlib.sha256(f"{path}:{num}:{m.start()}".encode()).hexdigest()[:16],path=path,line=num,token=m.group(),column=m.start(),algorithm=algo,status=CATALOG[algo],evidence=context(line,p.suffix,m.group())))
    for f in found+calls:
        line_kind=f["evidence"]
        if f["path"].endswith("_test.go"):
            kind="Test reference"
        elif line_kind=="Hash constructor call":
            kind="Constructor call"
        elif "import" in line_kind.lower() or "library reference" in line_kind.lower():
            kind="Import"
        else:
            kind="Reference"
        f["kind"]=kind
        f["sources"]=reference(f["algorithm"])
    annotate(root,go_files,found+calls)
    from javaflow import trace_java
    java=trace_java(root,java_files)
    flow_info={"java":{k:v for k,v in java.items() if k!="flows"},
               "python":{"files":len(python_paths),"skipped":py_skipped},
               "flows":java["flows"]+py_flows}
    for flow in flow_info["flows"]:
        result=flow["result"]
        finding=None
        if result.startswith("HTTP configured"): finding="Cleartext URL configured"
        elif result.startswith("Password derived"): finding="Hardcoded password"
        elif flow["operation"]=="KeyPairGenerator.initialize" and result.startswith("RSA · ") and int(result.split()[2])<2048:
            finding="Weak RSA key size"
        elif result in {"MD2","MD4","MD5","SHA-1","RC2","RC4","Blowfish","DES"} or result.startswith("DES/"): finding="Legacy algorithm"
        elif "/ECB/" in result: finding="ECB mode"
        if finding:flow["alert"]=finding
    return dict(supportedSourceLines=source_lines,sourceFlow=flow_info,catalogue=len(CATALOG),repo=root.name,artifacts=artifacts,files=scanned,findings=found+calls,gaps=gaps,version="0.4")

def export(data,fmt):
    if fmt=="json": return json.dumps(data,indent=2)
    if fmt=="cbom":
        names=sorted({f["algorithm"] for f in data["findings"] if f["algorithm"]!="Unresolved"})
        return json.dumps({"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:"+str(uuid.uuid4()),"version":1,"components":[{"type":"cryptographic-asset","name":n,"bom-ref":n,"cryptoProperties":{"assetType":"algorithm"}} for n in names]},indent=2)
    out=io.StringIO(); w=csv.writer(out)
    if fmt=="nacsa-cbom":
        w.writerow(["No.","# (CBOM)","Sistem/Aplikasi","Fungsi Cryptographic","Algoritma yang digunakan","Library/Modul","Panjang Kunci","Tujuan/Penggunaan","Sokongan Crypto-Agility"])
        for i, finding in enumerate((f for f in data["findings"] if f["algorithm"] != "Unresolved"), 1):
            system = str(data.get("repo") or "")
            evidence = f"Source reference: {finding['path']}:{finding['line']}"
            if system.lstrip().startswith(("=", "+", "-", "@")):
                system = "'" + system
            w.writerow([i, f"CBOM #{i} ({evidence})", system, "", finding["algorithm"], "", "", "", ""])
        return out.getvalue()
    profile={"malaysia":"Malaysia / Directive 9 preparation","eu":"EU PQC roadmap preparation"}[fmt]
    w.writerow(["Working profile","Asset","Line","Algorithm","Assessment","Evidence","Owner","Business impact","Migration action","Target date"])
    for f in data["findings"]:
        vals=[profile,f["path"],f["line"],f["algorithm"],f["status"],f["evidence"],"","","",""]
        w.writerow(["'"+v if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@")) else v for v in vals])
    return out.getvalue()

if __name__=="__main__":
    parser=argparse.ArgumentParser(); parser.add_argument("repo"); parser.add_argument("--format",choices=["json","cbom","malaysia","eu","nacsa-cbom"],default="json")
    parser.add_argument("--observations"); parser.add_argument("--revision")
    args=parser.parse_args()
    inventory=scan(args.repo)
    inventory["revision"]=args.revision
    from observations import attach
    attach(inventory,args.observations)
    print(export(inventory,args.format))
