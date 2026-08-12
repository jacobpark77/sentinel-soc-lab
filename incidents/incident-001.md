# Incident 001 — Credential Attack Followed by Suspicious PowerShell

## Summary

Synthetic lab telemetry shows six failed logons from `203.0.113.50` against several accounts over roughly three minutes. Four minutes later, encoded PowerShell executes on `WIN-ANALYST`. The dataset does not prove the two events share a common actor, but their temporal proximity warrants correlation and escalation.

## Severity

**High** — suspicious script execution occurring shortly after a credential-attack pattern.

## Evidence

- Windows Event ID 4625: six failed authentication attempts from one source IP.
- Targeted accounts include `administrator`, `svc_backup`, `jpark`, and `helpdesk`.
- Windows Event ID 4688: PowerShell launched with `-EncodedCommand`.
- Host: `WIN-ANALYST`.

## Analyst assessment

The authentication pattern resembles password spraying because one source targets multiple identities. Encoded PowerShell is not inherently malicious, but it is frequently used to obscure script content. With both signals close in time, the recommended response is to validate whether any successful authentication occurred from the source, decode the command in an isolated analysis context, and inspect endpoint/network telemetry for follow-on activity.

## Recommended response

1. Block or challenge the source IP if confirmed unauthorized.
2. Review successful logons around the same window.
3. Reset credentials for any account shown to be compromised.
4. Isolate the endpoint if malicious execution is confirmed.
5. Collect PowerShell, process-tree, network, and persistence artifacts.

## ATT&CK mapping

- T1110 — Brute Force
- T1059.001 — PowerShell
