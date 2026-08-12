# Detection: New Account Added to Administrators

**Objective:** Detect rapid creation of a local account followed by privilege assignment.

**Logic:** Correlate Event ID 4720 (account created) with Event ID 4732 (member added to a local security-enabled group) within 30 minutes, focusing on the Administrators group.

**Triage questions**

1. Was the account creation tied to an approved ticket or provisioning workflow?
2. Which actor created the account and granted membership?
3. Has the new account logged on yet?
4. Did the account execute PowerShell, remote-management tools, or credential-access behavior?
5. Should the account be disabled pending validation?

**False positives:** authorized local-support account provisioning or lab setup.

**ATT&CK:** T1136.001 — Local Account; T1098 — Account Manipulation.
