#!/usr/bin/env python3
"""Offline parser for the authored auth.log fixture; standard library only."""
import re
from collections import Counter
from pathlib import Path
LINE=re.compile(r"^Dec 25 (?P<time>\d\d:\d\d:\d\d) (?P<host>\S+) sshd\[(?P<pid>\d+)\]: (?P<msg>.*)$")
FAILED=re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED=re.compile(r"Accepted password for (?P<user>\S+) from (?P<ip>[\d.]+)")
def analyse(path):
    events=[]
    for line in Path(path).read_text().splitlines():
        if not line or line.startswith("#"): continue
        m=LINE.match(line)
        if not m: continue
        d=m.groupdict()
        for kind,pattern in (("failed",FAILED),("accepted",ACCEPTED)):
            hit=pattern.search(d["msg"])
            if hit: events.append({**d,**hit.groupdict(),"kind":kind}); break
    failures=Counter((e["host"],e["ip"]) for e in events if e["kind"]=="failed")
    successes={(e["host"],e["ip"],e["user"]) for e in events if e["kind"]=="accepted"}
    candidates=sorted((h,ip,n,sorted(u for sh,si,u in successes if sh==h and si==ip)) for (h,ip),n in failures.items() if n>=5)
    return events,candidates
if __name__=="__main__":
    events,candidates=analyse(Path(__file__).parent/"evidence/auth.log")
    print(f"Parsed authentication events: {len(events)}")
    for h,ip,n,users in candidates: print(f"{h} {ip}: failed={n}; same-source accepted users={','.join(users) or 'none'}")
    assert len(events)==30
    assert len(candidates)==3
    assert candidates[0][0]=="app-01" and candidates[0][3]==["analyst"]
    assert candidates[1][0]=="app-02" and candidates[1][2]==20 and not candidates[1][3]
    assert candidates[2][0]=="app-03" and candidates[2][2]==5
    print("PASS: parser, thresholds, success correlation and comparison cases")
