import base64
import io
import os
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

from atlas import scan, TEXT, SKIP
from source_safety import excerpt,safe_lines

def run(job):
    root = Path("/tmp/input")
    root.mkdir()
    kind = job["kind"]
    if kind == "path":
        root = Path("/source")
    elif kind == "code":
        filename = job["filename"]
        if not re.fullmatch(r"[\w.-]{1,100}", filename) or Path(filename).suffix.lower() not in TEXT:
            raise ValueError("Use a supported filename such as example.py or example.go.")
        (root / filename).write_text(job["value"])
    elif kind == "archive":
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(job["value"],validate=True))) as archive:
            files = archive.infolist()
            if len(files)>10000 or sum(f.file_size for f in files)>32_000_000:
                raise ValueError("Repository exceeds 10,000 entries or 32 MB unpacked.")
            for entry in files:
                parts = entry.filename.rstrip("/").split("/")
                if any(p in ("",".","..") for p in parts):
                    raise ValueError("Invalid archive path")
                if len(parts)==1 or entry.is_dir(): continue
                path = root.joinpath(*parts[1:])
                path.parent.mkdir(parents=True,exist_ok=True)
                if stat.S_ISLNK(entry.external_attr >> 16):
                    path.symlink_to("/nonexistent-repository-link")
                else:
                    path.write_bytes(archive.read(entry))
    else:
        raise ValueError("Unknown input type")
    data = scan(root)
    if len(data["findings"])>4000:
        raise ValueError("More than 4,000 findings. Select a smaller directory.")
    previews = {}
    size = 0
    centers = {}
    for f in data["findings"]:
        centers.setdefault(f["path"],set()).add(f["line"])
    for path, numbers in centers.items():
        lines=list(safe_lines((root/path).read_text().splitlines()))
        for center in sorted(numbers):
            rows=[{"line":i,"text":lines[i-1]} for i in range(max(1,center-15),min(len(lines),center+15)+1)]
            size+=len(json.dumps(rows))
            if size>7000000:raise ValueError("Source preview limit reached. Select a smaller directory.")
            previews[path+":"+str(center)]=rows
    sources = {}
    remaining = 1500000
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(base)/d).is_symlink())
        for name in sorted(files):
            path = Path(base)/name
            if path.suffix.lower() not in TEXT or path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576: continue
            try: lines = path.read_text().splitlines()
            except (OSError, UnicodeError): continue
            rows = []
            for i, line in enumerate(safe_lines(lines)):
                row = {"line": i+1, "text": line[:240]}
                cost = len(json.dumps(row))
                if cost > remaining: break
                rows.append(row)
                remaining -= cost
            if rows: sources[str(path.relative_to(root))] = rows
            if remaining < 48: break
        if remaining < 48: break
    data["reviewCoverage"]={"filesWithSavedLines":len(sources),"storedLines":sum(len(rows) for rows in sources.values()),"lineStorageBudget":1500000,"limitReached":sum(len(rows) for rows in sources.values())<data["supportedSourceLines"]}
    by_path={}
    for flow in data["sourceFlow"]["flows"]:
        for step in flow["steps"]:
            by_path.setdefault(step["path"],[]).append(step)
    for path,steps in by_path.items():
        lines=list(safe_lines((root/path).read_text().splitlines()))
        for step in steps:step["text"]=lines[step["line"]-1]
    return {"data":data,"previews":previews,"sources":sources}

try:
    result = run(json.load(sys.stdin))
    output = json.dumps(result)
    if len(output)>14_000_000: raise ValueError("Result too large. Select a smaller directory.")
    print(output)
except (ValueError,OSError,KeyError,zipfile.BadZipFile) as error:
    print(json.dumps({"error":str(error)}))
