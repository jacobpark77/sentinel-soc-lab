# MITRE ATT&CK Mapping

| Observed behavior | Technique | Why it maps |
|---|---|---|
| Repeated authentication failures against several identities | T1110 — Brute Force | Attempts to obtain account access through repeated credential guesses. |
| PowerShell with encoded arguments | T1059.001 — PowerShell | PowerShell is used as a command/scripting interpreter; encoding can obscure payload content. |
| Creation of a local account | T1136.001 — Local Account | A new local identity can provide persistence. |
| Adding the new identity to Administrators | T1098 — Account Manipulation | Privilege or access is modified through account/group changes. |

ATT&CK mappings describe behavior, not proof of malicious intent. Analyst validation is still required.
