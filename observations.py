"""Offline deployment observations; provenance remains distinct from source evidence."""
import json
from datetime import datetime
from pathlib import Path

def attach(data,filename):
    if not filename:return
    path=Path(filename)
    if path.stat().st_size>2_000_000:raise ValueError("Observation file exceeds 2 MB")
    doc=json.loads(path.read_text())
    if doc.get("repo")!=data["repo"] or not data.get("revision") or doc.get("revision")!=data["revision"]:
        raise ValueError("Observations must match repository and revision")
    rows=doc.get("observations")
    if not isinstance(rows,list):raise ValueError("Expected observations array")
    ids={f["id"]:f for f in data["findings"]}
    for row in rows:
        fields=("finding","environment","source","observed_at","algorithm")
        if not isinstance(row,dict) or not all(isinstance(row.get(k),str) and 0<len(row[k])<=500 for k in fields):
            raise ValueError("Incomplete observation")
        dt=datetime.fromisoformat(row["observed_at"].replace("Z","+00:00"))
        if dt.tzinfo is None:raise ValueError("Observation requires a timezone")
        if row["finding"] not in ids:raise ValueError("Observation finding missing from scan")
        ids[row["finding"]].setdefault("reportedObservations",[]).append({k:row[k] for k in fields if k!="finding"})
