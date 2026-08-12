#!/usr/bin/env python3
"""Simple SOC triage engine for synthetic Windows security events.

The goal is to make detection logic inspectable and reproducible without requiring
an Azure subscription. It intentionally uses only Python's standard library.
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
import json
from pathlib import Path
from typing import Iterable


TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    event_id: int
    computer: str
    account: str
    source_ip: str
    process: str
    command_line: str
    target_group: str
    action: str


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    entity: str
    evidence: str
    attack: str


def load_events(path: str | Path) -> list[Event]:
    events: list[Event] = []
    with Path(path).open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            events.append(
                Event(
                    timestamp=datetime.strptime(row["timestamp"], TIME_FORMAT),
                    event_id=int(row["event_id"]),
                    computer=row["computer"],
                    account=row["account"],
                    source_ip=row["source_ip"],
                    process=row["process"],
                    command_line=row["command_line"],
                    target_group=row["target_group"],
                    action=row["action"],
                )
            )
    return sorted(events, key=lambda e: e.timestamp)


def detect_failed_logon_burst(
    events: Iterable[Event], threshold: int = 5, window_minutes: int = 5
) -> list[Finding]:
    failures: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.event_id == 4625 and event.source_ip:
            failures[event.source_ip].append(event)

    findings: list[Finding] = []
    window = timedelta(minutes=window_minutes)
    for source_ip, source_events in failures.items():
        left = 0
        for right, event in enumerate(source_events):
            while event.timestamp - source_events[left].timestamp > window:
                left += 1
            current = source_events[left : right + 1]
            if len(current) >= threshold:
                accounts = sorted({e.account for e in current})
                findings.append(
                    Finding(
                        rule="Repeated failed logons",
                        severity="medium",
                        entity=source_ip,
                        evidence=(
                            f"{len(current)} failures within {window_minutes} minutes; "
                            f"accounts={','.join(accounts)}"
                        ),
                        attack="T1110 Brute Force",
                    )
                )
                break
    return findings


def detect_encoded_powershell(events: Iterable[Event]) -> list[Finding]:
    suspicious_tokens = ("-enc", "-encodedcommand", "frombase64string")
    findings: list[Finding] = []
    for event in events:
        command = event.command_line.lower()
        process = event.process.lower()
        if event.event_id == 4688 and "powershell" in process and any(
            token in command for token in suspicious_tokens
        ):
            findings.append(
                Finding(
                    rule="Encoded PowerShell",
                    severity="high",
                    entity=event.computer,
                    evidence=f"account={event.account}; command={event.command_line}",
                    attack="T1059.001 PowerShell",
                )
            )
    return findings


def detect_new_admin_persistence(events: Iterable[Event]) -> list[Finding]:
    created_accounts: dict[str, Event] = {}
    findings: list[Finding] = []

    for event in events:
        if event.event_id == 4720:
            created_accounts[event.account] = event
        elif (
            event.event_id == 4732
            and event.target_group.lower() == "administrators"
            and event.account in created_accounts
        ):
            created = created_accounts[event.account]
            elapsed = event.timestamp - created.timestamp
            if timedelta(0) <= elapsed <= timedelta(minutes=30):
                findings.append(
                    Finding(
                        rule="New account added to Administrators",
                        severity="high",
                        entity=event.account,
                        evidence=(
                            f"account created on {created.computer} then added to "
                            f"Administrators after {int(elapsed.total_seconds() // 60)} minutes"
                        ),
                        attack="T1136.001 Local Account / T1098 Account Manipulation",
                    )
                )
    return findings


def summarize(events: Iterable[Event]) -> dict[str, object]:
    events = list(events)
    return {
        "events": len(events),
        "event_ids": dict(Counter(str(e.event_id) for e in events)),
        "computers": sorted({e.computer for e in events}),
        "accounts": sorted({e.account for e in events if e.account}),
    }


def analyze(events: list[Event]) -> list[Finding]:
    return (
        detect_failed_logon_burst(events)
        + detect_encoded_powershell(events)
        + detect_new_admin_persistence(events)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze synthetic Windows security logs")
    parser.add_argument("csv_path", help="Path to security_events.csv")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    events = load_events(args.csv_path)
    findings = analyze(events)

    if args.json:
        print(
            json.dumps(
                {"summary": summarize(events), "findings": [asdict(f) for f in findings]},
                indent=2,
            )
        )
    else:
        print(f"Loaded {len(events)} events")
        print(f"Detections: {len(findings)}")
        for finding in findings:
            print(
                f"[{finding.severity.upper()}] {finding.rule} | {finding.entity} | "
                f"{finding.attack}\n  {finding.evidence}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
