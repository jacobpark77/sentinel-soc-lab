# Sentinel SOC Lab

A hands-on security operations portfolio project demonstrating log analysis, detection engineering, incident triage, KQL, MITRE ATT&CK mapping, and basic automation.

> **Portfolio status:** This repository contains a reproducible synthetic lab and detection content. It does **not** claim production SOC employment or access to a real organization's telemetry.

## What this demonstrates

- Windows security-event analysis
- Microsoft Sentinel-style KQL detections
- Detection logic for credential attacks, suspicious PowerShell, and account persistence
- Python-based log triage and alert generation
- Incident documentation and analyst reasoning
- MITRE ATT&CK technique mapping
- Reproducible tests in GitHub Actions

## Architecture

```mermaid
flowchart LR
    A[Windows / Sysmon telemetry] --> B[Microsoft Sentinel / Log Analytics]
    B --> C[KQL analytics rules]
    C --> D[Incidents]
    D --> E[Analyst triage]
    E --> F[MITRE ATT&CK mapping]

    G[Synthetic CSV events] --> H[Python triage script]
    H --> I[Detection findings]
```

## Repository map

```text
sentinel-soc-lab/
├── .github/workflows/test.yml
├── docs/lab-setup.md
├── detections/
├── incidents/
├── kql/
├── sample-logs/security_events.csv
├── scripts/log_analysis.py
├── tests/test_log_analysis.py
└── MITRE-ATTACK-MAPPING.md
```

## Run the local detector

Requires Python 3.10+ and no third-party packages.

```bash
python scripts/log_analysis.py sample-logs/security_events.csv
```

Expected detections include:

- Password spray / repeated failed logons
- Suspicious encoded PowerShell execution
- New local administrator persistence

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Detection content

| Detection | Data source | ATT&CK | Files |
|---|---|---|---|
| Repeated failed logons | Windows Security 4625 | T1110 Brute Force | `kql/brute-force-logins.kql`, `detections/brute-force-logins.md` |
| Encoded PowerShell | Windows Security 4688 | T1059.001 PowerShell | `kql/suspicious-powershell.kql`, `detections/suspicious-powershell.md` |
| New administrator persistence | Windows Security 4720/4732 | T1136.001 / T1098 | `kql/new-admin-account.kql`, `detections/new-admin-account.md` |

## Analyst workflow represented here

1. Ingest or review endpoint telemetry.
2. Query for suspicious behavior.
3. Validate whether the event is expected or anomalous.
4. Correlate identity, host, process, and source-IP evidence.
5. Map observed behavior to ATT&CK.
6. Record severity, evidence, conclusion, and remediation recommendations.

## Next expansion

The next meaningful step is to deploy the same detections in a personal Azure lab using Microsoft Sentinel, generate test telemetry from a Windows VM, capture screenshots of the resulting incidents, and add them under `evidence/`. That converts this reproducible portfolio project into demonstrated hands-on Sentinel experience.
