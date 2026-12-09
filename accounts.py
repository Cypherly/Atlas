"""Optional shared-workspace authentication for loopback deployments over SSH."""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
from pathlib import Path

def derive(password,salt):
    return hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1).hex()

def create(path,name,password):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}",name) or len(password)<12:
        raise ValueError("Use a valid account name and a password of at least 12 characters")
    import fcntl
    with open(str(path)+".lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        db=json.loads(path.read_text()) if path.exists() else {}
        salt=secrets.token_bytes(16)
        db[name]=[salt.hex(),derive(password,salt)]
        with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,delete=False) as temp:
            json.dump(db,temp)
        os.replace(temp.name,path)

def authenticate(path,header):
    if not header.startswith("Basic ") or len(header)>4096:return False
    try:
        auth=base64.b64decode(header[6:],validate=True).decode()
        name,password=auth.split(":",1)
        db=json.loads(Path(path).read_text())
        salt,expected=db.get(name,["0"*32,"0"*64])
        return hmac.compare_digest(derive(password,bytes.fromhex(salt)),expected) and name in db
    except (OSError,ValueError,UnicodeError,TypeError):return False

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("file",type=Path);p.add_argument("username")
    args=p.parse_args();create(args.file,args.username,getpass.getpass("Workspace password: "))
