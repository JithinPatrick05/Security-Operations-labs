# Investigation 12 | DNS Beaconing and Suspicious Outbound Connections

**Case:** 012 | **Severity:** Medium, escalate to High if execution is confirmed unauthorised | **Environment:** Offline SOC exercise

## Alert

A workstation in the operations subnet repeatedly resolved the same unfamiliar domain and connected to the returned address on TCP 443. The DNS requests were close to one minute apart. I wanted to establish whether the timing was enough to justify escalating the alert and whether the traffic could be linked to a specific process.

The evidence in this exercise is a controlled, authored telemetry fixture, not an export from a live Sentinel or Defender tenant. The domain names use .test and the public addresses are reserved for documentation. The timing calculations below were run against the included dataset. No live DNS requests or endpoint containment were performed.

## Investigation

### 1. Validate the alert

The first query returned eight DNS requests on OPSWS014, all attributed to ReportSync.exe (PID 4180). The first was at 00:10:12 UTC and the last at 00:17:12 UTC. Each resolved sync-status.test to 192.0.2.44.

The intervals were 60, 61, 59, 60, 61, 59 and 60 seconds. The consistency was worth investigating, but the same pattern can occur with legitimate health checks.

### 2. Pivot to endpoint activity

The process creation record placed ReportSync.exe under the user's AppData Local Temp directory, launched from explorer.exe at 00:10:01 UTC. The fixture records the executable as unsigned. Neither the filename nor an unsigned binary is sufficient on its own to establish malicious execution.

I would check the file hash, prevalence, signer, parent process and download origin in Defender before making a final decision. A PID is only meaningful in the context of the host and process lifetime.

### 3. Correlate DNS and firewall activity

Each of the eight queries on OPSWS014 was followed by an allowed outbound TCP 443 connection to the returned address one second later. The firewall fixture records 320 outbound bytes and 510 inbound bytes for each connection.

This supports a repeated network communication pattern, but it does not prove command and control. The firewall record does not contain a process identifier or decrypted application data. It also does not establish data theft.

### 4. Check a benign comparison

OPSWS021 also made eight DNS requests at exactly sixty second intervals. Its process was CorpHealthAgent.exe, launched by services.exe from Program Files and recorded as an approved baseline application in the exercise.

Both hosts matched the timing rule. The second host is a useful example of why a periodicity rule needs endpoint context, software inventory and a carefully maintained allowlist.

## Timeline (UTC)

| Time | Event |
|---|---|
| 00:10:01 | ReportSync.exe process creation on OPSWS014 |
| 00:10:12 | First DNS query to sync-status.test |
| 00:10:13 | First matching outbound firewall connection |
| 00:11:12–00:17:12 | Seven further DNS requests with matching connections |
| 00:18:00 | Simulated response marker |

## Analysis output

```text
DNS timing review (offline exercise)
OPSWS014 | ReportSync.exe | sync-status.test: queries=8; mean_gap=60.00s; max_deviation=1.00s; candidate=true
OPSWS021 | CorpHealthAgent.exe | health.corp.test: queries=8; mean_gap=60.00s; max_deviation=0.00s; candidate=true
DNS queries with matching firewall connection within 5s: 8
```

The timing rule identifies both candidates. Only OPSWS014 has a matching firewall connection in the supplied data. This is not proof that OPSWS021 had no network traffic; the evidence set is limited.

## MITRE ATT&CK

- T1071.001 (Web Protocols): suspected only, based on repeated TCP 443 activity. Application protocol and C2 remain unverified.
- T1071.004 (DNS): investigated but not confirmed. Ordinary DNS lookups do not demonstrate DNS tunnelling or DNS-based C2.

## SOC decision and handover

**Verdict:** Suspicious outbound activity requiring endpoint validation; not a confirmed compromise.

**Priority:** Medium pending file reputation and ownership checks. Escalate if the executable is unauthorised, the destination is malicious, or additional execution and persistence evidence is found.

**Recommended response:** Preserve endpoint telemetry and file metadata, check the user's recent activity, search for the same file and domain across endpoints, review proxy/TLS metadata, and confirm software ownership. If evidence warrants isolation, coordinate with the incident lead and record the action in the ticket. Block verified malicious indicators only after assessing business impact. The isolation marker is an exercise record, not evidence of an actual Defender action.

**Validation:** After containment, check fresh DNS, endpoint and firewall logs for recurrence and confirm telemetry is still arriving. The fixture ends at the response marker, so containment effectiveness cannot be established here.

## Evidence and reproducibility

- [Normalised endpoint, DNS and firewall records](./evidence/events.csv)
- [Timing and correlation output](./evidence/analysis.txt)
- [Offline Python analysis](./analysis.py)
- [Defender XDR hunting query and Wireshark filter notes](./queries.kql)

Run `python analysis.py` from this folder. No third-party packages or internet access are required. The KQL is a proposed hunting query for a connected Defender environment, not a query executed during this offline exercise.
