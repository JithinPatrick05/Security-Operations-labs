# SOC Incident Note | Case 015

**Scenario time:** 22 December 2026, 00:20 UTC  
**Asset:** FIN-WS17  
**Priority:** High (controlled exercise)  
**Disposition:** Suspected credential-access attempt; no production compromise asserted.

## Executive summary

Authored endpoint records show an unsigned procdump64.exe process launched from a user-writable Downloads directory, followed two seconds later by Sysmon Event ID 10 access to lsass.exe. Defender Event ID 1116 and 1117 markers follow. This combination warrants escalation because LSASS access can be associated with credential dumping. The fixture does not prove credentials were extracted or that the tool was malicious in a real environment.

## Evidence timeline (UTC)

| Time | Evidence | Analyst interpretation |
|---|---|---|
| 00:10:00 | Sysmon 1, FIN-WS17, PID 4412 | Unsigned process launched from Public Downloads |
| 00:10:02 | Sysmon 10, same ProcessGuid, target lsass.exe | Process access to LSASS |
| 00:10:04 | Defender 1116 | Controlled detection marker |
| 00:10:05 | Defender 1117 | Controlled remediation marker; verify action state |
| 00:14:03 | Taskmgr.exe Sysmon 10 | Benign comparison; signed process |
| 00:18:02 | securityhealthservice.exe Sysmon 10 | Approved baseline comparison |

The offline analysis joins process start, access and Defender records by ProcessGuid. It expects one suspicious candidate and two benign comparison chains. This is a rule-based exercise outcome, not a malware verdict.

## Severity and rationale

**High priority for Tier 2 review.** LSASS is a sensitive credential process. The process provenance, unsigned status, access event and Defender detection together increase concern. Defender Event 1117 indicates a remediation action in the authored fixture; confirm the actual action result and current file/process state in a real environment before claiming containment.

## False-positive and validation checks

- Verify binary hash, signer, prevalence, parent process, path and software owner.
- Check whether an approved diagnostic or support workflow accessed LSASS.
- Review Defender alert name, detection source, action status and device timeline.
- Validate Sysmon configuration and whether Event ID 10 filtering is enabled.
- Interpret GrantedAccess in context; a mask alone is not a reliable maliciousness verdict.
- Confirm timestamps and correlate by ProcessGuid; PIDs can be reused.
- Compare with approved endpoint security and administrative tools, not a broad filename-only allowlist.

## MITRE ATT&CK

- **T1003.001 – OS Credential Dumping: LSASS Memory**: relevant investigation hypothesis. The fixture shows LSASS process access, not proof of memory dumping or credential recovery.
- No PowerShell mapping is applied; no PowerShell activity is present.

## Recommended response

1. Preserve the device timeline, raw Sysmon records, Defender alert metadata and file hash.
2. Confirm whether Defender blocked or quarantined the file and whether the process remains active.
3. Escalate to endpoint and identity responders; assess whether credentials may have been exposed.
4. If live evidence supports compromise, isolate the endpoint under incident policy and assess credential reset scope with identity owners.
5. Hunt for the hash, filename, process lineage and LSASS access across the fleet.
6. Verify endpoint health and telemetry after remediation; document any missing evidence.

No live isolation, process termination, quarantine or credential reset was performed in this lab.

## Tier 2 handover

**Host:** FIN-WS17  
**User:** CONTOSO\\j.smith  
**Process:** procdump64.exe, PID 4412  
**ProcessGuid:** {11111111-1111-1111-1111-111111111111}  
**SHA-256:** aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa (fictional fixture value)  
**Key events:** Sysmon 1 at 00:10:00Z; Sysmon 10 at 00:10:02Z; Defender 1116/1117 at 00:10:04Z/00:10:05Z.  
**Pending:** Validate alert metadata and remediation state, identify binary provenance, determine whether credential material was accessed, and scope related endpoints.

## Reproduction and limitations

Run python3 analysis.py with Python 3. The script uses only the standard library and asserts eight authored records, three LSASS access chains and one candidate. The KQL is proposed hunting logic only; it was not executed against Sentinel or Defender. Event schemas and field names vary by connector configuration. All identities, hashes and timestamps are fictional controlled training evidence; no public dataset or production logs are used.
