# Cloud Privilege Change Investigation

## Scope and alert

Controlled tabletop lab using authored, normalized Entra-style audit and sign-in fixtures, not captured production telemetry. All IPs are documentation ranges and identities are fictional. Scenario timestamps are UTC. The alert is a successful Global Administrator role assignment by a release service identity. The exercise tests whether a Tier 1 analyst can distinguish an unexpected grant from a legitimate time-limited administrative change.

## Investigation

I would first preserve the audit event ID, initiating principal and target object ID, then confirm whether the operation succeeded. A role grant alone is not proof of account compromise. The normalized fixture contains eight events and two scoped approvals. In the scenario, the release identity has no matching approval.

| UTC | Evidence | Interpretation |
|---|---|---|
| 00:01 | role-01 | Successful grant to ops-build by svc-release |
| 00:02 | auth-01 | Successful target sign-in after the grant; not proof of privileged activity |
| 00:04 | role-02 | Approved lower privilege change |
| 00:05 | role-03 | Failed grant; no successful assignment established |
| 00:06 | role-04 | Approved Global Administrator grant |
| 00:08 | role-05 | Removal of approved grant |
| 00:09 | role-06 | Second successful grant event for same suspicious target; verify whether retry or distinct change |

Expected result: three successful Global Administrator grant events, two unmatched by approvals, one distinct suspicious target and one subsequent sign-in correlation. Do not count repeated audit events as separate compromised accounts.

## False-positive checks

Match approval by actor, target, role and time window, not merely a ticket number. Check PIM activation records, change owner confirmation, service principal object ID and role assignment history. The approved backup account grant is a negative control. The failed grant is not a successful elevation. A matching source IP is supporting context only.

## Severity and response

High priority in this scenario because a tenant-wide privileged role was granted without a matching approval. Escalate to Tier 2 and identity administrators immediately. Preserve audit records and confirm current role membership, sign-in details, app credential changes and downstream privileged operations. With authorization, remove the unauthorized role assignment, revoke affected sessions and review the initiating identity's credentials and dependencies. Avoid disabling a release service blindly. Verify removal and monitor for re-grants. No live containment was performed.

## MITRE ATT&CK

[T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) is the primary behavioral mapping. [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) is a hypothesis only; the fixture does not establish credential theft or adversary use.

## Reproduction

Run `python3 analysis.py` from this directory. The script uses only the standard library and asserts candidate counts, approval matching and subsequent sign-in correlation. See [events](evidence/events.csv), [approvals](evidence/approvals.csv) and [proposed Sentinel queries](queries.kql). The KQL is not executed against a tenant; audit schemas and role labels must be validated before deployment.

## Handover

High / suspected unauthorized privilege change. Scope: svc-release and ops-build, audit IDs role-01 and role-06, sign-in auth-01. Pending: independent approval confirmation, current assignment state, actor authentication context and downstream audit review. No evidence establishes data access or exfiltration. Keep the case open until the identity team confirms scope and containment.
