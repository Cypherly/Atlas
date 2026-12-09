"""Fetch pinned archives. Only provider API hosts receive credentials."""
import json
import os
from pathlib import Path
import re
from urllib import error, parse, request

class Redirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target=parse.urlsplit(newurl)
        if (target.scheme, target.netloc) != ("https","codeload.github.com") or parse.urlsplit(req.full_url).netloc!="api.github.com":
            raise ValueError("Unexpected provider redirect.")
        return request.Request(newurl,headers={"User-Agent":"Cypherly-Atlas"})

def read(url, token, limit):
    headers={"User-Agent":"Cypherly-Atlas"}
    if token: headers["Authorization"]="Bearer "+token
    try:
        with request.build_opener(Redirect()).open(request.Request(url,headers=headers),timeout=20) as response:
            content=response.read(limit+1)
    except error.HTTPError as exc:
        raise ValueError(f"Repository provider returned HTTP {exc.code}. Check the URL, token access and rate limits.") from None
    except OSError:
        raise ValueError("Repository provider unavailable.") from None
    if len(content)>limit: raise ValueError("Repository download exceeds the scan size limit.")
    return content

def fetch(value,access,token):
    url=parse.urlsplit(value.strip())
    hosts={"github.com":"GitHub","gitlab.com":"GitLab"}
    if url.scheme!="https" or url.netloc not in hosts or url.query or url.fragment:
        raise ValueError("Use an HTTPS repository URL on github.com or gitlab.com.")
    provider=hosts[url.netloc]
    slug=url.path.strip("/").removesuffix(".git")
    parts=slug.split("/")
    if len(parts)<2 or (provider=="GitHub" and len(parts)!=2) or any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*",p) for p in parts):
        raise ValueError("Enter the repository root URL, including its owner or group.")
    if access=="saved":
        directory=os.getenv("CREDENTIALS_DIRECTORY")
        file=Path(directory or "/nonexistent")/(provider.lower()+"-repo")
        if not file.is_file(): raise ValueError(f"No saved {provider} credential configured. Select one-time token.")
        token=file.read_text().strip()
    elif access=="public": token=""
    elif access!="token": raise ValueError("Unknown access mode.")
    if access!="public" and (not isinstance(token,str) or not re.fullmatch(r"[!-~]{1,4096}",token)):
        raise ValueError("Enter a valid repository token.")
    if provider=="GitHub":
        base=f"https://api.github.com/repos/{slug}"
        commit=json.loads(read(base+"/commits/HEAD",token,1_000_000))["sha"]
    else:
        base="https://gitlab.com/api/v4/projects/"+parse.quote(slug,safe="")
        commit=json.loads(read(base+"/repository/commits/HEAD",token,1_000_000))["id"]
    if not re.fullmatch("[0-9a-f]{40}",commit): raise ValueError("Invalid provider revision.")
    archive=base+(f"/zipball/{commit}" if provider=="GitHub" else f"/repository/archive.zip?sha={commit}")
    return provider,slug,commit,read(archive,token,8_000_000)
