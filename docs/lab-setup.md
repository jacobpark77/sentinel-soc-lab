# Optional Microsoft Sentinel Lab Setup

This repository works locally with synthetic events. To turn it into a stronger hands-on portfolio artifact, reproduce the detections in a personal Azure environment.

## Suggested topology

- Azure subscription
- Log Analytics workspace
- Microsoft Sentinel enabled on the workspace
- One disposable Windows VM
- Windows Security Events connector / Azure Monitor Agent as appropriate for the current Sentinel configuration
- Process creation auditing with command-line logging enabled for Event ID 4688
- Optional Sysmon for richer endpoint telemetry

## Validation sequence

1. Connect the Windows VM to the workspace.
2. Confirm security events are arriving.
3. Run the KQL files manually and validate field names against your workspace schema.
4. Create analytics rules from the validated queries.
5. Generate benign test activity in the disposable lab only.
6. Capture screenshots of the query, alert, and incident timeline.
7. Add sanitized screenshots under an `evidence/` directory.
8. Update the README with the exact data connector and rule configuration you actually used.

## Important portfolio rule

Only claim tooling or outcomes you personally reproduced. Until the Azure portion is completed, describe this repository as a **synthetic SOC detection lab** rather than a deployed Microsoft Sentinel environment.
