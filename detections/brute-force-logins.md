# Detection: Repeated Failed Logons

**Objective:** Identify password spraying or brute-force behavior using Windows Event ID 4625.

**Logic:** Group failed logons by source IP and host in a five-minute window. Alert when at least five failures occur. Multiple targeted accounts increase suspicion of password spraying.

**Triage questions**

1. Is the source IP internal, VPN, or external?
2. Were multiple accounts targeted?
3. Did a successful logon follow the failures?
4. Is the source associated with a known scanner, jump host, or help-desk workflow?
5. Are the targeted accounts privileged?

**False positives:** stale service credentials, misconfigured scheduled tasks, users repeatedly entering an old password, vulnerability scanners.

**ATT&CK:** T1110 — Brute Force.
