# Investigation 15 | Endpoint Credential Access Triage

**Case:** 015 | **Priority:** High candidate on FIN-WS17 | **Environment:** Offline controlled exercise  
**Focus:** Windows endpoint alert triage, process lineage, LSASS access, Defender alert validation and Tier 1 escalation.

## Alert and scope

At 00:10 UTC on 22 December 2026, a process launched from a user-writable Downloads directory accesses lsass.exe. Defender detection and remediation markers follow. This exercise asks whether the evidence supports a credential-access escalation and how to separate it from expected endpoint process access.

All records are authored, fictional and timestamped UTC. Hashes and identities are placeholders. They are not live endpoint exports, public threat intelligence or evidence of a real compromise.

## Investigation

Start with Sysmon Event ID 10 and pivot to Event ID 1 using ProcessGuid. Confirm process path, parent, user, signer and hash. Then review Defender Event IDs 1116 and 1117 for detection and action status. Do not infer credential extraction from LSASS access alone.

| Time UTC | Host | Evidence | Assessment |
|---|---|---|---|
| 00:10:00 | FIN-WS17 | Unsigned procdump64.exe created from Public Downloads | Unusual provenance |
| 00:10:02 | FIN-WS17 | Sysmon 10 access to lsass.exe | Credential-access lead |
| 00:10:04 | FIN-WS17 | Defender 1116 detection marker | Corroborating signal |
| 00:10:05 | FIN-WS17 | Defender 1117 remediation marker | Validate actual action state |
| 00:14:03 | FIN-WS17 | Signed Taskmgr.exe accesses LSASS | Benign comparison |
| 00:18:02 | HR-WS04 | Signed securityhealthservice.exe accesses LSASS | Baseline comparison |

The offline script correlates records by ProcessGuid. Expected output: eight records, three LSASS access chains and one suspicious candidate. The candidate is FIN-WS17; two signed process comparisons are not promoted by the simple rule.

## False-positive checks

Confirm binary signer, hash reputation, prevalence, approved diagnostic activity and process ancestry. Review the Defender detection name and remediation result. Validate Sysmon Event ID 10 collection and field mappings. Interpret GrantedAccess in context; do not alert on a single access mask or filename alone. Use ProcessGuid where available because PIDs can be reused.

## Severity and response

**High priority for Tier 2 review** because an unsigned process from a user-writable location accessed LSASS and has a matching Defender detection marker. The fixture does not prove credential dumping or successful credential theft. Preserve raw evidence, verify Defender remediation, check whether the process remains active, and search the fleet for the hash and process lineage. Endpoint isolation and credential resets are proposed only if live evidence and incident policy justify them. No live response action was taken.

## MITRE ATT&CK

- [T1003.001 – OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/): investigation hypothesis; LSASS access is not proof of memory dumping.
- No PowerShell mapping is applied because no PowerShell activity exists in the evidence.

## Reproduction

From this directory run:

~~~bash
python3 analysis.py
~~~

The script uses Python's standard library and includes regression assertions. Review [controlled evidence](evidence/events.csv), [proposed KQL](queries.kql) and the [incident handover](incident_report.md). KQL was not run against a live workspace; validate schemas and connector configuration before operational use.

## Analyst learning points

- ProcessGuid provides stronger process correlation than PID alone.
- LSASS access requires context, not an automatic malicious verdict.
- Defender detection and remediation events should be checked independently.
- A successful remediation marker does not remove the need to assess possible exposure.
- Separate observed fixture facts, analyst hypotheses and proposed response actions in the ticket.
