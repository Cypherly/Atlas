"""Score Atlas's legacy-hash warnings on OWASP BenchmarkJava 1.2 hash cases."""
import csv,json,tempfile,shutil,sys,subprocess
from pathlib import Path
from validate_flow import sandbox
root=Path(sys.argv[1]).resolve()
commit=subprocess.check_output(["git","-C",root,"rev-parse","HEAD"],text=True).strip()
assert commit=="cf1a3e951c25e07dee587d5d6f5474f22f81928c"
categories={'hash':{'MD2','MD4','MD5','SHA-1'},'crypto':{'DES','3DES','RC2','RC4','Blowfish'}}
cases=[(r[0],r[2]=='true',r[1]) for r in csv.reader((root/'expectedresults-1.2.csv').open()) if len(r)>=4 and r[1] in categories]
paths={p.stem:p for p in root.glob("src/main/java/**/BenchmarkTest*.java")}
report=[]
for start in range(0,len(cases),24):
    batch=cases[start:start+24]
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d);folder.chmod(0o755)
        res=folder/'src/main/resources';res.mkdir(parents=True);shutil.copyfile(root/'src/main/resources/benchmark.properties',res/'benchmark.properties')
        for name,_,_ in batch:shutil.copyfile(paths[name],folder/(name+'.java'));(folder/(name+'.java')).chmod(0o644)
        data=sandbox(folder,sys.argv[2])['data']
    for name,truth,category in batch:
        warnings=[(f['line'],f['algorithm']) for f in data['findings'] if f['path']==name+'.java' and f['algorithm'] in categories[category]]
        traces=[(f['steps'][-1]['line'],f['result']) for f in data['sourceFlow']['flows'] if f['steps'][-1]['path']==name+'.java' and f['operation'].startswith(('MessageDigest','Cipher'))]
        report.append(dict(case=name,category=category,expected=truth,warning=bool(warnings or any(a.split('/')[0] in categories[category] for _,a in traces)),legacy_references=warnings,traced_operations=traces))
print(json.dumps(dict(commit=commit,cases=report),indent=2))
