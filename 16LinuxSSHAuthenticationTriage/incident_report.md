# Case 016 — Linux SSH authentication triage

**Environment:** Offline controlled exercise. All hosts, accounts, IPs and records are fictional. Timestamps are UTC. IPs use RFC 5737 documentation ranges.

## Analyst assessment

The fixture contains 30 SSH authentication events: 29 failures and one accepted password.

- **app-01:** four failures across usernames followed by an accepted password for `analyst` from the same source. High-priority Tier 2 validation. This does not prove the password was guessed or the session was malicious.
- **app-02:** twenty failed root-password attempts; no accepted login in the supplied window. Medium priority.
- **app-03:** five failures for `svc-backup`. Check approved backup automation and credential drift before assigning malicious intent.

The offline parser identifies three host/source pairs meeting the five-failure lab threshold and correlates the app-01 success. The threshold is not a production baseline.

## Severity and false-positive checks

Validate source ownership, NAT/bastion aggregation, approved scanners, backup jobs, maintenance, per-host baselines, clock accuracy, log completeness, PAM/SSH configuration and SIEM ingestion delay. A shared egress IP may represent multiple users. Confirm accepted-login session activity and account ownership out of band.

## MITRE ATT&CK

[T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/) is a behaviour hypothesis for repeated failures. No actor, automated tooling, credential theft or follow-on technique is established.

## Response recommendations

For app-01 preserve auth and journal/PAM records, validate the login with the account owner, and inspect session activity, sudo, key changes and subsequent network activity. If unauthorized access is corroborated, follow incident-lead approval for credential rotation, session termination or source restriction. For app-02 notify the platform owner and review SSH exposure/root-login policy. For app-03 verify the backup job and service owner.

Do not disable accounts or block the documentation IPs based solely on this fixture.

## Tier 2 handover

**Primary:** app-01, source 198.51.100.77, user analyst. Four failures from 00:03:01–00:03:26 UTC; accepted password at 00:03:34 UTC. Confirm source ownership, account legitimacy, session activity and privileged actions.

**Related:** app-02 has twenty failed root attempts from 192.0.2.80; app-03 has five failed svc-backup attempts from 203.0.113.25.

**Unknowns:** source ownership, MFA/PAM outcome, session activity, asset criticality and log completeness. No live system was accessed and no containment was performed.
