import csv
from collections import defaultdict
from datetime import datetime
from pathlib import Path

def ts(row):
    return datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")).timestamp()

with (Path(__file__).parent / "evidence" / "events.csv").open(newline="") as f:
    rows = list(csv.DictReader(f))

groups = defaultdict(list)
for row in rows:
    if row["source"] == "endpoint_dns":
        groups[(row["host"], row["process"], row["domain"])].append(ts(row))

print("DNS timing review (offline exercise)")
for key, times in sorted(groups.items()):
    times.sort()
    gaps = [b-a for a,b in zip(times, times[1:])]
    if not gaps:
        continue
    mean = sum(gaps)/len(gaps)
    deviation = max(abs(g-mean) for g in gaps)
    candidate = len(times)>=6 and 45<=mean<=90 and deviation<=5
    print(f"{' | '.join(key)}: queries={len(times)}; mean_gap={mean:.2f}s; max_deviation={deviation:.2f}s; candidate={str(candidate).lower()}")

matches = [
    r for r in rows if r["source"] == "endpoint_dns" and any(
        f["source"] == "firewall" and f["host"] == r["host"]
        and f["ip"] == r["ip"] and 0 <= ts(f)-ts(r) <= 5
        for f in rows
    )
]
print(f"DNS queries with matching firewall connection within 5s: {len(matches)}")
