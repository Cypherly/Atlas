"""Conservative rendering of repository source before it is stored for review."""
import re
from pathlib import Path

SENSITIVE = re.compile(r"""(?ix)\b[\w$]*(?:password|passwd|api_?key|access_?token|secret)[\w$]*["']?\s*[:=]""")
DECLARATION = re.compile(r"""^(\s*(?:(?:public|private|protected|static|final|const|let|var|String|str|char\[\])\s+)*[\w$]*(?:password|passwd|api_?key|access_?token|secret)[\w$]*\s*=\s*)(["'])(?:\\.|(?!\2).)*\2\s*(;?)\s*$""", re.I)
TOKEN = re.compile(r"PRIVATE KEY|sk-[a-z0-9_-]{12,}|gh[pousr]_[a-z0-9]{15,}|glpat-[a-z0-9_-]{12,}",re.I)

def safe_lines(lines):
    in_key=False
    multiline=None
    for line in lines:
        if multiline:
            if multiline in line:multiline=None
            yield "[redacted]"
            continue
        if "-----BEGIN " in line and "PRIVATE KEY-----" in line: in_key=True
        if in_key:
            if "-----END " in line and "PRIVATE KEY-----" in line: in_key=False
            yield "[redacted]"
        elif SENSITIVE.search(line):
            for marker in (chr(34)*3,chr(39)*3):
                if line.count(marker)%2:
                    multiline=marker
                    break
            match=DECLARATION.fullmatch(line)
            yield (match[1]+'"<redacted literal>"'+match[3])[:240] if match else "[redacted]"
        elif TOKEN.search(line):
            yield "[redacted]"
        else: yield line[:240]

def excerpt(root,finding,radius=5):
    base=Path(root).resolve()
    path=(base/finding["path"]).resolve(strict=True)
    path.relative_to(base)
    if path.stat().st_size>1048576: raise ValueError("File changed")
    lines=list(safe_lines(path.read_text().splitlines()))
    center=finding["line"]
    return [{"line":n,"text":lines[n-1]} for n in range(max(1,center-radius),min(len(lines),center+radius)+1)]
