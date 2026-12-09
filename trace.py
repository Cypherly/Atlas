import json
import subprocess
from collections import defaultdict
from pathlib import Path

def annotate(root,files,findings):
    helper=Path(__file__).with_name("atlas-go-index")
    if not helper.is_file() or not files: return
    try:
        proc=subprocess.run([helper],cwd=root,env={},input=json.dumps(files),capture_output=True,text=True,check=True,timeout=30)
        index=json.loads(proc.stdout)
    except (subprocess.SubprocessError,OSError,ValueError): return
    functions=defaultdict(list)
    for fn in index["Functions"]: functions[fn["Path"]].append(fn)
    calls=defaultdict(list)
    for call in index["Calls"]: calls[call["Package"],call["Name"]].append({"path":call["Path"],"line":call["Line"]})
    for finding in findings:
        for fn in functions[finding["path"]]:
            if fn["Start"]<=finding["line"]<=fn["End"]:
                finding["function"]=fn["Name"]
                finding["directCalls"]=calls[fn["Package"],fn["Name"]]
                break
