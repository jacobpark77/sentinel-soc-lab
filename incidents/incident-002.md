# Incident 002 — New Local Administrator Persistence

## Summary

Synthetic telemetry shows local account `svc_patch` created on `WIN-ANALYST`, then added to the `Administrators` group seven minutes later.

## Severity

**High** until an approved administrative purpose is confirmed.

## Evidence

- Event ID 4720 at 13:20Z: account `svc_patch` created.
- Event ID 4732 at 13:27Z: `svc_patch` added to `Administrators`.
- Same endpoint: `WIN-ANALYST`.

## Analyst assessment

Rapid account creation followed by privileged group membership is a common persistence pattern, but it can also reflect legitimate provisioning. The correct analyst action is to validate the change against an approved request and then review logon/process activity for the new identity.

## Recommended response

1. Verify change approval and account owner.
2. Disable the account if unauthorized.
3. Review all activity performed by the account.
4. Audit other recent group-membership and account-creation events.
5. Rotate credentials or secrets exposed to the account if compromise is confirmed.

## ATT&CK mapping

- T1136.001 — Create Account: Local Account
- T1098 — Account Manipulation
