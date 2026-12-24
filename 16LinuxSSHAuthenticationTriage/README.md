# Investigation 16 | Linux SSH Authentication Triage

**Case:** 016 | **Environment:** Offline controlled exercise | **Focus:** Linux authentication logs, SSH password guessing, success-after-failure correlation and Tier 1 escalation.

## Alert and scope

Three fictional Linux hosts show repeated SSH authentication failures. One host records an accepted password from the same source after the failures. The exercise separates a possible password-guessing pattern from sustained unsuccessful attempts and service-account credential drift.

All records are authored, fictional and timestamped UTC. IPs use RFC 5737 documentation ranges. This is not a production export or public dataset.

## Evidence and findings

The fixture contains **30 SSH authentication events: 29 failures and one accepted password**.

| Host | Evidence | Assessment |
|---|---|---|
| app-01 | Four failures, then accepted password for analyst from same source | High-priority validation: success after failures |
| app-02 | Twenty failed root-password attempts; no success in fixture | Medium: sustained guessing signal |
| app-03 | Five failures for svc-backup | Low/Medium pending backup automation check |

Five failures is a lab threshold, not a universal production setting. The app-01 success does not prove a guessed password or malicious session.

## Reproduction

Requires Python 3 and standard library only:

```bash
python3 analysis.py
```

Expected: 30 parsed events, three host/source candidates and same-source success correlation for app-01. Assertions cover all three cases.

## Proposed SIEM query

See [queries.kql](queries.kql). Proposed for a Sentinel workspace with compatible Syslog schema; not executed against a live workspace. Validate field mappings and ingestion delay before use.

## MITRE ATT&CK

[T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/) is a behaviour hypothesis. No successful compromise or follow-on technique is established.

## False positives, severity and response

Check bastion/NAT aggregation, approved scanners, backup automation, stale service credentials, host baselines, maintenance, clock accuracy, log completeness and PAM/SSH configuration. Do not block documentation IPs.

See [incident_report.md](incident_report.md) for host-by-host severity, response conditions, unknowns and Tier 2 handover. All containment steps are recommendations only.

## Files

- [Controlled auth.log fixture](evidence/auth.log)
- [Offline Python analysis and assertions](analysis.py)
- [Proposed Sentinel KQL](queries.kql)
- [Incident report and handover](incident_report.md)
