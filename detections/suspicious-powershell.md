# Detection: Encoded PowerShell

**Objective:** Surface PowerShell process creation containing encoded or Base64-decoding indicators.

**Logic:** Review Event ID 4688 process creation where the executable is PowerShell/pwsh and the command line includes `-enc`, `-EncodedCommand`, or `FromBase64String`.

**Triage questions**

1. Which user and parent process launched PowerShell?
2. Is the command expected from enterprise management tooling?
3. Can the encoded payload be safely decoded for inspection?
4. Did the process make network connections or create persistence?
5. Are there adjacent authentication or account-change events?

**False positives:** legitimate automation and endpoint-management scripts that encode arguments.

**ATT&CK:** T1059.001 — PowerShell.
