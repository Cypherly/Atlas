"""Repeatable Atlas source-flow checks. Point --sources at the pinned checkouts."""
import argparse
import json
import random
import subprocess
import tempfile
from pathlib import Path

PINS = {
    "commons": ("ae4d4f39a817fe4c14fae28f32b62d8d1f0a96d9", "src/main/java/org/apache/commons/codec/digest/DigestUtils.java",
                {469:"MD5",639:"SHA-256",1081:"SHA-512-224",1149:"SHA-512-256"}),
    "requests": ("76dfda3dbbe33933fa68700320ad889a3b97aa6a", "src/requests/auth.py",
                 {179:"MD5",187:"SHA-1",195:"SHA-256",203:"SHA-512",237:"SHA-1"}),
    "holdout": ("672971d66a2ef9f85151e53283113f33d642dabd","src/itsdangerous/signer.py",{41:None,45:"SHA-1"}),
}

def sandbox(root,image):
    args=["docker","run","--rm","--network=none","--read-only","--cap-drop=ALL","--user=65534:65534","--memory=256m","--security-opt=no-new-privileges","--pids-limit=32","--cpus=1","--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=48m","--mount",f"type=bind,src={root},dst=/source,readonly,bind-recursive=disabled","-i",image]
    r=subprocess.run(args,input='{"kind":"path"}',text=True,capture_output=True,timeout=65,check=True)
    result=json.loads(r.stdout)
    if "error" in result:raise ValueError(result["error"])
    return result

def labels(root, revision, wanted,result):
    data=result['data']
    checks=[]
    for path,line,expected in wanted:
        src=(root/path).read_text().splitlines()[line-1]
        actual=sorted({f['result'] for f in data['sourceFlow']['flows'] if (f['steps'][-1]['path'],f['steps'][-1]['line'])==(path,line)})
        correct=actual==([expected] if expected else [])
        checks.append(dict(revision=revision,path=path,line=line,source=src,expected=expected,actual=actual,passed=correct))
    return checks

def generated(root):
    rng=random.Random(12731)
    wanted=[]
    for i in range(32):
        limit=rng.randint(2,50)
        known=i%4!=0
        choice=rng.choice((limit-1,limit+1))
        path=f"Case{i}.java"
        name=f"local{rng.randrange(10000,99999)}"
        decl=str(choice) if known else 'Integer.parseInt(args[0])'
        code=f"""import java.security.MessageDigest;
class Case{i} {{
    public static void main(String[] args) throws Exception {{
        int {name} = {decl};
        MessageDigest digest = MessageDigest.getInstance("MD5");
        if ({name} > {limit}) digest = MessageDigest.getInstance("SHA-256");
        digest.digest();
    }}
}}
"""
        (root/path).write_text(code)
        wanted.append((path,7,("SHA-256" if choice>limit else "MD5") if known else None))
    for i in range(12):
        path=f"module{i}.py"
        dep="hashlib" if i%3 else "application_provider"
        (root/path).write_text(f"import {dep} as backend\nfactory = backend.sha256\nvalue = factory(b'data')\n")
        wanted.append((path,3,"SHA-256" if dep=="hashlib" else None))
    (root/"Send.java").write_text('class Send { static void send() {\nString password = "local-only-test-token";\nUse.consume(password);\n}}\n')
    (root/"Use.java").write_text('import javax.crypto.spec.PBEKeySpec;\nclass Use { static void consume(String p) {\nnew PBEKeySpec(p.toCharArray());\n}}\n')
    wanted.append(("Use.java",3,"Password derived from a source literal"))
    (root/"masked.py").write_text('password = """\nlocal-only-test-token\n"""\n')
    return wanted

def main():
    cli=argparse.ArgumentParser()
    cli.add_argument('--sources',required=True,type=Path)
    cli.add_argument('--image',required=True)
    args=cli.parse_args()
    report={}
    for name,(pin,path,expected) in PINS.items():
        root=(args.sources/name).resolve()
        head=subprocess.check_output(["git","-C",root,"rev-parse","HEAD"],text=True).strip()
        assert head==pin,(name,head)
        result=sandbox(root,args.image)
        report[name]=labels(root,pin,[(path,n,a) for n,a in expected.items()],result)
    with tempfile.TemporaryDirectory() as d:
        root=Path(d);root.chmod(0o755)
        wanted=generated(root)
        for p in root.iterdir():p.chmod(0o644)
        result=sandbox(root,args.image)
        assert "local-only-test-token" not in json.dumps(result)
        assert any('<redacted literal>' in row['text'] for row in result['sources']['Send.java'])
        report['generated']=labels(root,'generated-seed-12731',wanted,result)
    print(json.dumps(report,indent=2))
    if any(not r['passed'] for results in report.values() for r in results):raise SystemExit(1)

if __name__=='__main__':main()
