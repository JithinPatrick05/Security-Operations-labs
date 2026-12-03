import csv
from pathlib import Path
from datetime import datetime, timedelta
ROOT = Path(__file__).parent
def load(name):
    with (ROOT / "evidence" / name).open() as f:
        return list(csv.DictReader(f))
def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))
def approved(e, approvals):
    return any(e["ticket"] == a["ticket"] and all(e[k] == a[k] for k in ("actor","target","role")) and ts(a["start"]) <= ts(e["time"]) <= ts(a["end"]) for a in approvals)
def investigate(events, approvals):
    candidates = [e for e in events if e["operation"] == "Add member to role" and e["role"] == "Global Administrator" and e["result"] == "success"]
    hits = [e for e in candidates if not approved(e, approvals)]
    sessions = [(e["id"], s["id"]) for e in hits for s in events if s["operation"] == "Sign-in" and s["result"] == "success" and s["actor"] == e["target"] and ts(e["time"]) <= ts(s["time"]) <= ts(e["time"]) + timedelta(minutes=15)]
    return candidates, hits, sessions
if __name__ == "__main__":
    events, approvals = load("events.csv"), load("approvals.csv")
    candidates, hits, sessions = investigate(events, approvals)
    assert len(candidates) == 3
    assert [e["id"] for e in hits] == ["role-01", "role-06"]
    assert sessions == [("role-01", "auth-01")]
    assert not approved(dict(candidates[1], target="other"), approvals)
    assert not approved(dict(candidates[1], time="2026-12-04T01:00:00Z"), approvals)
    print("Candidates:", len(candidates))
    print("Unapproved events:", [e["id"] for e in hits])
    print("Subsequent sign-ins:", sessions)
    print("All assertions passed")
