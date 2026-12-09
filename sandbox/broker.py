"""Socket-activated launcher. Only this process has Docker privileges."""
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

MAX_REQUEST = 12_000_000
root = Path(os.environ["ATLAS_PROJECTS"]).resolve()
name = "atlas-scan-" + uuid.uuid4().hex
try:
    raw = sys.stdin.buffer.readline(MAX_REQUEST + 1)
    if len(raw) > MAX_REQUEST:
        raise ValueError("Input too large")
    job = json.loads(raw)
    mounts = []
    if job["kind"] == "path":
        source = (root / job["value"]).resolve(strict=True)
        if (source != root and root not in source.parents) or not (source.is_dir() or source.is_file()) or "," in str(source):
            raise ValueError("Choose a repository directory under /atlas/projects")
        destination = "/source" if source.is_dir() else "/source/" + source.name
        mounts = ["--mount", f"type=bind,src={source},dst={destination},readonly,bind-recursive=disabled"]
    command = ["docker", "run", "--rm", "-i", "--name", name, "--pull=never",
               "--network=none", "--read-only", "--user=65534:65534", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--pids-limit=32", "--cpus=1",
               "--memory=256m", "--memory-swap=256m",
               "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=48m,mode=1777",
               *mounts, "cypherly-atlas-worker:1"]
    result = subprocess.run(command, input=raw, stdout=subprocess.PIPE, timeout=65, check=True)
    sys.stdout.buffer.write(result.stdout)
except (OSError, ValueError, KeyError, subprocess.SubprocessError):
    print(json.dumps({"error":"Scan failed. Check the input path, file permissions, or scan size."}))
finally:
    subprocess.run(["docker","rm","-f",name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
