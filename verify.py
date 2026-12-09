"""Integration checks using a private fixture and disposable credentials."""
import base64
import csv
import io
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from accounts import create
from atlas import scan,export
from references import CATALOG,reference

def run():
    assert all(reference(n)["definition"].startswith("https://") and reference(n)["assessment"] for n in CATALOG)
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp);repo=base/"fixture";repo.mkdir()
        (repo/"entry.go").write_text('package app\nimport "crypto/md5"\nfunc Hash() { md5.New() }\n')
        (repo/"use.go").write_text('package app\nfunc Caller(){ Hash() }\n')
        result=scan(repo)
        selected=next(f for f in result["findings"] if f["line"]==3)
        assert selected["directCalls"]==[{"path":"use.go","line":2}]
        assert len(next(csv.reader(io.StringIO(export(result,"nacsa-cbom")))))==9
        db=base/"accounts";pw=secrets.token_urlsafe(30);create(db,"reviewer",pw)
        observation=base/"observations.json"
        data={"repo":"fixture","revision":"test","observations":[{"finding":selected["id"],"environment":"fixture","source":"test record","observed_at":"2026-01-01T08:00:00Z","algorithm":"MD5"}]}
        observation.write_text(json.dumps(data))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        with subprocess.Popen([sys.executable,str(Path(__file__).with_name("server.py")),str(repo),"--port",str(port),"--accounts",str(db),"--observations",str(observation),"--revision","test"],stderr=subprocess.DEVNULL,env={**os.environ,"STATE_DIRECTORY":str(base/"state")}) as proc:
            try:
                def get(path,auth=True):
                    headers={"Authorization":"Basic "+base64.b64encode(f"reviewer:{pw}".encode()).decode()} if auth else {}
                    return urllib.request.urlopen(urllib.request.Request(f"http://localhost:{port}"+path,headers=headers),timeout=4)
                for _ in range(50):
                    try: get("/").close();break
                    except urllib.error.URLError:time.sleep(.05)
                for path in ("/","/inventory","/export/json","/catalogue.json"):
                    try:get(path,False)
                    except urllib.error.HTTPError as e:assert e.code==401
                    else:raise AssertionError("Authentication bypass")
                live=json.load(get("/inventory"))
                f=next(f for f in live["findings"] if f["line"]==3)
                assert f["reportedObservations"][0]["environment"]=="fixture"
                data["revision"]="wrong";observation.write_text(json.dumps(data))
                try:get("/inventory")
                except urllib.error.HTTPError as e:assert e.code==422
                else:raise AssertionError("Revision mismatch accepted")
            finally:proc.terminate()
    print("Catalogue, caller trace, NACSA columns, login, observation import and revision rejection passed.")
if __name__=="__main__":run()
