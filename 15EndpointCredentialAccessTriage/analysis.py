#!/usr/bin/env python3
"""Offline triage of explicitly synthetic endpoint credential-access telemetry."""
import csv
from collections import defaultdict
from pathlib import Path

DATA = Path(__file__).parent / "evidence" / "events.csv"

def proc_hash(events):
    return next((e["sha256"] for e in events if e["event_source"] == "Sysmon" and e["event_id"] == "10"), "")

def main():
    with DATA.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    by_guid = defaultdict(list)
    for row in rows:
        by_guid[row["process_guid"]].append(row)

    chains = []
    for guid, events in by_guid.items():
        access = [e for e in events if e["event_source"] == "Sysmon" and e["event_id"] == "10" and e["target_process"].lower() == "lsass.exe"]
        if not access:
            continue
        starts = [e for e in events if e["event_source"] == "Sysmon" and e["event_id"] == "1"]
        detections = [e for e in events if e["event_source"] == "Defender" and e["event_id"] == "1116"]
        remediations = [e for e in rows if e["event_source"] == "Defender" and e["event_id"] == "1117" and e["host"] == events[0]["host"] and e["sha256"] == proc_hash(events)]
        proc = access[0]
        candidate = proc["signature_status"] != "Microsoft-signed" and bool(detections)
        chains.append((proc["host"], proc["process_name"], candidate, len(starts), len(detections), len(remediations)))

    candidates = [c for c in chains if c[2]]
    assert len(rows) == 8, f"expected 8 records, got {len(rows)}"
    assert len(chains) == 3, f"expected 3 LSASS access chains, got {len(chains)}"
    assert len(candidates) == 1, f"expected 1 candidate, got {len(candidates)}"
    assert candidates[0][0] == "FIN-WS17"
    assert candidates[0][4:] == (1, 1)
    assert all(not c[2] for c in chains if c[0] != "FIN-WS17")

    print("Offline endpoint credential-access triage")
    print(f"records={len(rows)} lsass_access_chains={len(chains)} suspicious_candidates={len(candidates)}")
    for host, process, candidate, starts, detections, remediations in chains:
        print(f"{host} | {process} | candidate={str(candidate).lower()} | starts={starts} | Defender_1116={detections} | Defender_1117={remediations}")
    print("PASS: one candidate and two benign comparison chains classified as expected.")

if __name__ == "__main__":
    main()
