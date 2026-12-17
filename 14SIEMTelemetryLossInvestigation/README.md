# Investigation 14 | SIEM Telemetry Loss and Detection Coverage

**Case:** 014 | **Priority:** High for FIN01; Medium for unexplained collection gaps | **Environment:** Offline controlled exercise

## Alert and scope
At 00:20 UTC on 18 December 2026, a monitoring rule flags missing Windows Security events on four fictional monitored servers (including a healthy comparison). The supplied CSV is authored, normalized evidence, not a live export. Event and arrival timestamps are separate. The fixed inventory expects frequent security events and heartbeats; the ten-minute security and five-minute heartbeat thresholds are lab assumptions, not universal production defaults.

## Investigation
Use only records that arrived by the assessment time. Compare latest event time by source, then inspect independent heartbeat, maintenance and audit-clear context.

| Host | Evidence at 00:20 UTC | Decision |
|---|---|---|
| FIN01 | Security 1102 at 00:04; heartbeat 00:19; 16-minute security gap | High: possible defense impairment |
| OPS02 | Both sources stale; approved maintenance 00:05–00:30 | Verify recovery with change owner |
| OPS03 | Security 00:18 and heartbeat 00:19 | Healthy comparison |
| OPS04 | Security 00:03; heartbeat 00:19 | Medium: selective gap, investigate collector |

OPS04's 00:18 event arrives at 00:24, so it cannot explain away the initial alert using hindsight. At 00:25 it is fresh; at 00:30 it is stale again. FIN01 resumes security telemetry at 00:26, but recovery does not close the audit-clear incident. OPS02's maintenance expires at 00:30 with no fresh data; escalate to operations. The fixture does not establish why logs were cleared or whether an attacker was present.

## False-positive checks
Confirm host inventory, expected event volume, UTC clock synchronization, DCR assignment and recent changes, agent health, workspace routing and ingestion delay. Check maintenance scope and expiry rather than permanently suppressing the host. A heartbeat is not proof that every channel is collecting. Compare local event records and independent EDR telemetry with SIEM records; do not assume a quiet server is compromised. Validate thresholds against historical per-host volume and account for newly onboarded or retired assets.

## ATT&CK
[T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) maps to the modeled 1102 behavior, not confirmed adversary intent. [T1685.001 Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001/) is a hypothesis only; absence of telemetry does not prove logging was disabled. These are current ATT&CK identifiers rather than the older T1562.002 mapping.

## Response and handover
High / FIN01 / evidence IDs 2 and 3. Preserve audit records and independent endpoint telemetry; ask Tier 2 to identify the actor and verify change authorization, local event history and potential related activity. Notify platform operations of the monitoring gap. Do not restart agents or isolate a business-critical server without authorization and impact review. For OPS04, compare arrival lag and collection configuration; for OPS02, verify restoration with the maintenance owner. Reassess coverage using fresh events across multiple expected intervals, document any unrecoverable gap, and keep the security investigation open until the log-clear activity is explained. No live actions were taken.

## Reproduction
Run `node analysis.js` from this folder (Node.js 18+, standard library). [Evidence](evidence/events.csv), [analysis](analysis.js), [proposed KQL](queries.kql). The script checks initial classification, delayed arrival, maintenance expiry and resumed telemetry. The KQL is a proposed live workspace pivot, not executed here. It intentionally returns coverage signals rather than reproducing maintenance decisions; integrate an authoritative inventory and scoped change records before deployment. The offline script's fresh status is a coverage state, not an incident closure.

Reference: [Microsoft Sentinel Windows event sets](https://learn.microsoft.com/azure/sentinel/windows-security-event-id-reference).
