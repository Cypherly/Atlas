import base64
import json
from pathlib import Path
import re
import os
import subprocess
import sys
import urllib.error
import urllib.request

from providers import fetch

def submit(kind,value,filename="",access="public",token=""):
    if not isinstance(value,str) or not value.strip(): raise ValueError("Enter a scan input.")
    github=revision=provider=None
    if kind=="url":
        provider,title,revision,archive=fetch(value,access,token)
        github=title if provider=="GitHub" else None
        job={"kind":"archive","value":base64.b64encode(archive).decode()}
    elif kind in ("path","code"):
        job={"kind":kind,"value":value,"filename":filename}
        title=(Path(os.environ["ATLAS_PROJECTS"]) / value).resolve().name if kind=="path" else filename
    else: raise ValueError("Select a supported scan input.")
    env = {key: os.environ[key] for key in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "XDG_RUNTIME_DIR", "ATLAS_PROJECTS") if key in os.environ}
    broker = Path(__file__).parent / "sandbox" / "broker.py"
    raw = subprocess.run([sys.executable, str(broker)], input=json.dumps(job).encode(),
                         stdout=subprocess.PIPE, env=env, check=True).stdout
    result=json.loads(raw)
    if "error" in result: raise ValueError(result["error"])
    result["data"].update(repo=title,github=github,revision=revision,provider=provider)
    return result
