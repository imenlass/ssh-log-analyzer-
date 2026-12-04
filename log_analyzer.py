#!/usr/bin/env python3
"""
SSH Log Analyzer - detects suspicious SSH activity in Linux auth logs
and maps each detection to MITRE ATT&CK techniques.

Author: Imen Lassoued
Usage:  python log_analyzer.py samples/auth.log
        python log_analyzer.py /var/log/auth.log --threshold 3 --json report.json
"""

import argparse
import json
import re
import sys
from collections import defaultdict

# --- Regex patterns for common sshd / sudo events ---------------------------
FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]+).*sshd\[\d+\]: Failed password for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
ACCEPTED = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]+).*sshd\[\d+\]: Accepted \w+ for "
    r"(?P<user>\S+) from (?P<ip>[\d.]+)"
)
SUDO = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]+).*sudo:\s+(?P<user>\S+) : .*USER=root ; COMMAND=(?P<cmd>.+)$"
)

# --- MITRE ATT&CK mapping ----------------------------------------------------
MITRE = {
    "BRUTE_FORCE": ("T1110.001", "Brute Force: Password Guessing"),
    "USER_ENUM": ("T1110.003", "Brute Force: Password Spraying"),
    "SUCCESS_AFTER_FAIL": ("T1078", "Valid Accounts"),
    "PRIV_ESC": ("T1548.003", "Abuse Elevation Control: Sudo"),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def is_private(ip: str) -> bool:
    """Return True for RFC 1918 private addresses."""
    a, b = (int(x) for x in ip.split(".")[:2])
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def parse(path: str):
    """Parse the log file and collect events per IP and per user."""
    failures = defaultdict(list)       # ip -> [(ts, user, invalid)]
    successes = defaultdict(list)      # ip -> [(ts, user)]
    sudo_root = []                     # [(ts, user, cmd)]

    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if m := FAILED.search(line):
                failures[m["ip"]].append((m["ts"], m["user"], bool(m["invalid"])))
            elif m := ACCEPTED.search(line):
                successes[m["ip"]].append((m["ts"], m["user"]))
            elif m := SUDO.search(line):
                sudo_root.append((m["ts"], m["user"], m["cmd"].strip()))
    return failures, successes, sudo_root


def detect(failures, successes, sudo_root, threshold: int):
    """Apply detection rules and return a list of alerts."""
    alerts = []
    compromised_users = set()

    for ip, events in failures.items():
        users = {u for _, u, _ in events}
        invalid = sum(1 for *_, inv in events if inv)

        # Rule 1: many failures against several / invalid users -> spraying
        if len(users) >= 3 or invalid >= threshold:
            alerts.append(make_alert("USER_ENUM", "HIGH", ip, events[0][0],
                f"{len(events)} failed logins on {len(users)} different accounts "
                f"({invalid} invalid users)"))
        # Rule 2: many failures against the same account -> brute force
        elif len(events) >= threshold:
            alerts.append(make_alert("BRUTE_FORCE", "MEDIUM", ip, events[0][0],
                f"{len(events)} failed logins for user '{events[0][1]}'"))

        # Rule 3: success after a burst of failures -> likely compromise
        for ts, user in successes.get(ip, []):
            if len(events) >= threshold:
                sev = "MEDIUM" if is_private(ip) else "CRITICAL"
                alerts.append(make_alert("SUCCESS_AFTER_FAIL", sev, ip, ts,
                    f"Successful login as '{user}' after {len(events)} failures"))
                compromised_users.add(user)

    # Rule 4: root shell via sudo by an account flagged as compromised
    for ts, user, cmd in sudo_root:
        if user in compromised_users:
            alerts.append(make_alert("PRIV_ESC", "CRITICAL", "-", ts,
                f"User '{user}' (possibly compromised) ran '{cmd}' as root"))

    return sorted(alerts, key=lambda a: SEVERITY_ORDER[a["severity"]])


def make_alert(rule, severity, ip, ts, details):
    tid, tname = MITRE[rule]
    return {"rule": rule, "severity": severity, "source_ip": ip, "timestamp": ts,
            "details": details, "mitre_id": tid, "mitre_technique": tname}


def print_report(alerts, failures, successes):
    total_fail = sum(len(v) for v in failures.values())
    total_ok = sum(len(v) for v in successes.values())
    print("=" * 70)
    print(" SSH LOG ANALYSIS REPORT")
    print("=" * 70)
    print(f" Failed logins     : {total_fail}")
    print(f" Successful logins : {total_ok}")
    print(f" Unique source IPs : {len(set(failures) | set(successes))}")
    print(f" Alerts raised     : {len(alerts)}")
    print("-" * 70)
    if not alerts:
        print(" No suspicious activity detected.")
    for a in alerts:
        print(f" [{a['severity']:<8}] {a['timestamp']}  {a['source_ip']}")
        print(f"   {a['details']}")
        print(f"   MITRE ATT&CK: {a['mitre_id']} - {a['mitre_technique']}\n")
    print("=" * 70)


def main():
    p = argparse.ArgumentParser(description="Detect suspicious SSH activity and map it to MITRE ATT&CK.")
    p.add_argument("logfile", help="Path to auth.log / secure log file")
    p.add_argument("-t", "--threshold", type=int, default=5,
                   help="Failed attempts before raising an alert (default: 5)")
    p.add_argument("--json", metavar="FILE", help="Also export alerts to a JSON file")
    args = p.parse_args()

    try:
        failures, successes, sudo_root = parse(args.logfile)
    except FileNotFoundError:
        sys.exit(f"Error: file not found: {args.logfile}")

    alerts = detect(failures, successes, sudo_root, args.threshold)
    print_report(alerts, failures, successes)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(alerts, f, indent=2)
        print(f" Alerts exported to {args.json}")


if __name__ == "__main__":
    main()
